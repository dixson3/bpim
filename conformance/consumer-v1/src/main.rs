//! Test-only, single-flight JSON Lines adapter. All business facts come from the provider.
use bpim::definitions::{Definition, portable};
use bpim::{Case, CaseId, CasefileClient, Client, GuardedCommand, Provision, Reference, Resource};
use serde_json::{Value as V, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, BufReader};
use uuid::Uuid;
mod cuts;
mod delivery;
mod inventory;
mod lifecycle;
mod occupancy;
mod offline;
mod views;
mod work;
const ACTIVE: &str = "workflow/active-plan";
const POLICY: &str = "workflow/policy";
type R<T = V> = Result<T, &'static str>;
fn check(test: bool, reason: &'static str) -> R<()> {
    if test { Ok(()) } else { Err(reason) }
}
fn word(v: &V) -> R<&str> {
    v.as_str().filter(|s| !s.is_empty()).ok_or("invalid_args")
}
fn sha(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn pinned(v: &V) -> R<&str> {
    word(&v["id"])
}
fn heads(pins: &[&V]) -> R {
    let mut m = json!({});
    for p in pins {
        m[pinned(p)?] = p["rev"].clone();
    }
    Ok(m)
}
fn refusal(e: bpim::Error) -> &'static str {
    match e {
        bpim::Error::Invalid => "invalid_args",
        bpim::Error::Conflict => "conflict",
        bpim::Error::Missing => "not_found",
        bpim::Error::Guard(s) | bpim::Error::Refused(s) | bpim::Error::Parameter(s) => s,
        _ => "provider_error",
    }
}
fn cmd(c: &Case, expected: V, input: V) -> GuardedCommand {
    GuardedCommand {
        case: c.clone(),
        expected,
        input,
    }
}
async fn write(
    api: &CasefileClient<'_>,
    c: &Case,
    name: &str,
    key: &str,
    expected: V,
    args: V,
) -> R {
    Ok(api
        .guarded(name, key, &cmd(c, expected, args))
        .await
        .map_err(refusal)?
        .value)
}
async fn show(api: &CasefileClient<'_>, c: &Case, id: &str) -> R<Resource> {
    api.show(c, id, None).await.map_err(refusal)
}
async fn resolve(api: &CasefileClient<'_>, c: &Case, p: &V) -> R<Resource> {
    let rev = serde_json::from_value(p["rev"].clone()).map_err(|_| "invalid_pin")?;
    api.show(c, pinned(p)?, Some(rev)).await.map_err(refusal)
}
fn private(path: &Path, v: &V) -> R<()> {
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "locator_exists")?;
    f.write_all(v.to_string().as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|_| "locator_error")
}
struct Live {
    http: Client,
    worker: Client,
    submitter: Client,
    human: Client,
    case: Option<Case>,
    admitted: bool,
    root: PathBuf,
    locator: Option<PathBuf>,
}
impl Live {
    fn new() -> R<Self> {
        let base = env::var("BPIM_BASE_URL").map_err(|_| "configuration")?;
        let client = |env_key: &str| {
            Client::new(&base, env::var(env_key).map_err(|_| "configuration")?).map_err(refusal)
        };
        Ok(Self {
            http: client("BPIM_TOKEN")?,
            worker: client("STORY_WORKER")?,
            submitter: client("STORY_SUBMITTER")?,
            human: client("STORY_REVIEWER")?,
            case: None,
            admitted: false,
            root: PathBuf::from(env::var_os("STORY_INPUTS").ok_or("configuration")?)
                .canonicalize()
                .map_err(|_| "configuration")?,
            locator: None,
        })
    }
    async fn probe(&mut self) -> R {
        self.admitted = false;
        let api = self.http.casefile().await.map_err(refusal)?;
        let pkg = api.catalog();
        let members = pkg["members"].as_array().ok_or("incompatible")?;
        for name in [
            "publish-definition",
            "validate-definition",
            "invoke-definition",
            "process-result",
            "process-checkpoint",
            "claim",
            "complete",
            "case-recovery",
            "recover-start",
            "case-evidence",
            "export",
            "decide-plan",
            "enable-guard",
            "seal-guard",
            "answer-request",
            "owner-status",
            "authorize-run",
            "create-occurrence",
            "add-dependency",
        ] {
            check(
                members
                    .iter()
                    .any(|m| m["name"] == name && m["rev"].is_string()),
                "incompatible",
            )?;
        }
        let peer = sha(pkg.to_string().as_bytes());
        if let Ok(pin) = env::var("STORY_REQUIRE_REVISION") {
            check(pin == peer, "incompatible")?;
        }
        self.admitted = true;
        Ok(
            json!({"driver_version":env!("CARGO_PKG_VERSION"),"backend_version":pkg["version"],"source_revision":peer,"manifest":pkg,"binding_features":pkg["mounted"],"provider":"bpim.casefile"}),
        )
    }
    async fn dispatch(&mut self, op: &str, a: &V) -> R {
        if op == "probe" {
            return self.probe().await;
        }
        if op == "close" {
            self.case = None;
            self.locator = None;
            return Ok(json!({}));
        }
        check(self.admitted, "incompatible")?;
        let api = self.http.casefile().await.map_err(refusal)?;
        if op == "installed_ownership" {
            return self.installed_ownership().await;
        }
        if op == "installed_activation" || op == "installed_retirement" {
            return self.installed_move(op == "installed_activation").await;
        }
        if op == "installed_cut" {
            return self.installed_cut().await;
        }
        if op == "open" {
            check(self.case.is_none(), "already_open")?;
            let file = PathBuf::from(word(&a["locator"])?);
            check(file.is_absolute(), "invalid_locator")?;
            let c = match word(&a["mode"])? {
                "create" => {
                    check(!file.exists(), "store_exists")?;
                    let key = sha(file.as_os_str().as_encoded_bytes());
                    let c = self
                        .http
                        .provision(&Provision {
                            key: key.clone(),
                            title: "Consumer rehearsal".into(),
                        })
                        .await
                        .map_err(refusal)?;
                    self.http
                        .workflow(&c, "grant-worker", "allow", json!({"worker":env::var("STORY_ACTOR").unwrap_or_else(|_|"worker".to_string())}))
                        .await
                        .map_err(refusal)?;
                    self.http
                        .workflow(&c, "grant-worker", "submit", json!({"worker":"outsider"}))
                        .await
                        .map_err(refusal)?;
                    write(
                        &api,
                        &c,
                        "enroll",
                        "enroll",
                        api.guard_state(&c).await.map_err(refusal)?,
                        json!({}),
                    )
                    .await?;
                    let reviewer =
                        env::var("STORY_VOTER").unwrap_or_else(|_| "reviewer".to_owned());
                    write(&api,&c,"configure-policy","policy",json!({(ACTIVE):null,(POLICY):null}),json!({"gates":{"review":{"required":false,"approvers":[reviewer,"second"]}},"plan_gate":"review","legacy_base":null})).await?;
                    private(
                        &file,
                        &json!({"case":c.id,"address":c.address,"generation":c.generation}),
                    )?;
                    c
                }
                "live" => {
                    check(
                        fs::symlink_metadata(&file)
                            .is_ok_and(|s| s.is_file() && s.permissions().mode() & 0o077 == 0),
                        "locator_permissions",
                    )?;
                    let loc: V = serde_json::from_slice(&fs::read(&file).map_err(|_| "not_found")?)
                        .map_err(|_| "bad_locator")?;
                    let id: CaseId =
                        serde_json::from_value(loc["case"].clone()).map_err(|_| "bad_locator")?;
                    let current = api.open(&id).await.map_err(refusal)?;
                    check(
                        loc["address"] == current.address
                            && loc["generation"] == current.generation,
                        "stale_generation",
                    )?;
                    current
                }
                _ => return Err("unsupported"),
            };
            let profile = api.definition_profile(&c).await.map_err(refusal)?;
            check(
                portable::supports_casefile(&profile["casefile"], &c.address),
                "incompatible",
            )?;
            self.case = Some(c.clone());
            self.locator = Some(file);
            return Ok(
                json!({"store":c.id,"read_only":false,"profile":profile["casefile"],"generation":c.generation}),
            );
        }
        let c = self.case.as_ref().ok_or("not_open")?;
        match op {
            "interrupt_next" | "interrupt_prepare" | "interrupt_resume" | "interrupt_status"
            | "interrupt_summary" | "interrupt_close" | "interrupt_advance" | "interrupt_stage" => {
                self.interruption(op, a).await
            }
            "delivery_story" => self.delivery_story(word(&a["route"])?).await,
            "recovered" => self
                .worker
                .casefile()
                .await
                .map_err(refusal)?
                .recover_case(&c.id)
                .await
                .map_err(refusal),
            "cursor" => {
                let position = api.process_checkpoint(c).await.map_err(refusal)?;
                Ok(json!({"store":c.id,"head":position["heads"],"seq":position["cursor"]}))
            }
            "record" | "mount" | "mounts" | "describe" | "create_owner" | "invoke" | "caller"
            | "ready" | "claim" | "submit" | "outcome" => self.work(op, a).await,
            _ => self.lifecycle(op, a).await,
        }
    }
}
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let mut offline = match args.as_slice() {
        [flag, path] if flag == "--verify-inputs" => {
            if let Err(reason) = inventory::verify(Path::new(path)) {
                eprintln!("{reason}");
                std::process::exit(1);
            }
            return;
        }
        [] => None,
        [flag, path] if flag == "--offline" => Some(offline::Offline::new(path.into())),
        _ => std::process::exit(2),
    };
    let mut session = if offline.is_none() {
        Live::new().ok()
    } else {
        None
    };
    let mut input = BufReader::new(tokio::io::stdin()).lines();
    let mut output = io::stdout().lock();
    let mut last = None;
    while let Ok(Some(line)) = input.next_line().await {
        let q: V = serde_json::from_str(&line).unwrap_or_default();
        let id = q["id"].as_i64();
        let op = q["op"].as_str().unwrap_or_default();
        let valid = q["version"].as_u64() == Some(1)
            && id.is_some_and(|n| n >= 0 && last.is_none_or(|m| n > m))
            && q["args"].is_object()
            && q.as_object().is_some_and(|m| m.len() == 4)
            && !op.is_empty();
        let result = if !valid {
            Err("invalid_request")
        } else if let Some(reader) = offline.as_mut() {
            last = id;
            reader.dispatch(op, &q["args"])
        } else if let Some(s) = session.as_mut() {
            last = id;
            // The compatibility fixture combines setup and all child and parent calls
            // in one frame. Leave single-operation deadlines intact.
            let budget = if matches!(
                op,
                "delivery_story" | "installed_cut" | "installed_ownership"
            ) {
                150
            } else {
                15
            };
            tokio::time::timeout(Duration::from_secs(budget), s.dispatch(op, &q["args"]))
                .await
                .unwrap_or(Err("timeout"))
        } else {
            Err("configuration")
        };
        let reply = match result {
            Ok(v) => json!({"version":1,"id":id,"ok":true,"result":v}),
            Err(code) => {
                json!({"version":1,"id":id,"ok":false,"error":{"code":code,"message":code,"details":{"operation":op}}})
            }
        };
        if writeln!(output, "{reply}")
            .and_then(|_| output.flush())
            .is_err()
            || op == "close" && valid
        {
            break;
        }
    }
}
