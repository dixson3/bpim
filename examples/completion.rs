//! Run with a configured bpimd. All case operations cross the public HTTP boundary.
use bpim::{Case, Client, Pin, Provision, Reference};
use serde_json::{Value, json};
use std::{
    env, fs,
    path::Path,
    process::{Command, Output},
};
use uuid::Uuid;
type Any<T> = Result<T, Box<dyn std::error::Error>>;

fn git(dir: &Path, args: &[&str]) -> Any<String> {
    let out = Command::new("git").current_dir(dir).args(args).output()?;
    if !out.status.success() {
        return Err("fixture git operation failed".into());
    }
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}
fn commit(dir: &Path, answer: i32) -> Any<String> {
    fs::write(
        dir.join("check.rs"),
        format!("fn main() {{assert_eq!({answer},42);}}\n"),
    )?;
    git(dir, &["add", "check.rs"])?;
    git(
        dir,
        &["commit", "-q", "-m", &format!("Set answer to {answer}")],
    )?;
    git(dir, &["rev-parse", "HEAD"])
}
fn test(dir: &Path) -> Any<Output> {
    let build = Command::new("rustc")
        .current_dir(dir)
        .args(["check.rs", "-o", "check"])
        .output()?;
    if !build.status.success() {
        return Err("fixture failed to compile".into());
    }
    Ok(Command::new(dir.join("check")).current_dir(dir).output()?)
}
fn submission(tested: &str, result: &Output) -> Value {
    json!({"verdict":if result.status.success(){"passed"}else{"failed"},"commit":tested,
 "evidence":{"command":["./check"],"exit_code":result.status.code(),"stdout":String::from_utf8_lossy(&result.stdout),"stderr":String::from_utf8_lossy(&result.stderr)},"refs":[],"amendment":null})
}
async fn acquire(worker: &Client, case: &Case, expected: &str) -> Any<Value> {
    let ready = worker.ready(case).await?.ready;
    if ready.len() != 1 || ready[0].id != expected {
        return Err("unexpected ready set".into());
    }
    Ok(worker
        .workflow(
            case,
            "claim",
            &format!("claim-{expected}"),
            json!({"occurrence":ready[0],"duration_seconds":60}),
        )
        .await?)
}
async fn complete(
    worker: &Client,
    case: &Case,
    id: &str,
    grant: &Value,
    report: &Value,
    key: &str,
) -> Any<Value> {
    Ok(worker.workflow(case,"complete",key,json!({"occurrence_id":id,"attempt_id":grant["attempt"]["id"],"token":grant["token"],"submission":report})).await?)
}
async fn read(client: &Client, case: &Case, pin: &Value) -> Any<Value> {
    let pin: Reference = serde_json::from_value(pin.clone())?;
    Ok(client.resolve(case, &pin).await?.body)
}
#[tokio::main]
async fn main() -> Any<()> {
    let base = env::var("BPIM_BASE_URL")?;
    let owner = Client::new(&base, env::var("BPIM_EXAMPLE_OWNER_TOKEN")?)?;
    let worker = Client::new(&base, env::var("BPIM_EXAMPLE_WORKER_TOKEN")?)?;
    let human = Client::new(&base, env::var("BPIM_EXAMPLE_REVIEWER_TOKEN")?)?;
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    git(path, &["init", "-q"])?;
    git(path, &["config", "user.name", "bpim example"])?;
    git(
        path,
        &["config", "user.email", "bpim-example@example.invalid"],
    )?;
    let broken = commit(path, 41)?;
    let failing = test(path)?;
    assert!(!failing.status.success());
    let case = owner
        .provision(&Provision {
            key: Uuid::new_v4().to_string(),
            title: "Git evidence and amendment".into(),
        })
        .await?;
    owner
        .workflow(
            &case,
            "grant-worker",
            "worker",
            json!({"worker":"example-worker"}),
        )
        .await?;
    let policy=owner.workflow(&case,"configure-policy","policy",json!({"gates":{"review":{"required":true,"approvers":["example-reviewer"]}},"plan_gate":"review","legacy_base":null})).await?;
    let original = owner
        .workflow(
            &case,
            "put-revision",
            "plan-1",
            json!({"id":"plan","kind":"plan","body":{"steps":["test"]}}),
        )
        .await?;
    let proposal = owner
        .workflow(
            &case,
            "propose-plan",
            "start",
            json!({"base":policy["active"],"plan":original}),
        )
        .await?;
    let active = human
        .workflow(
            &case,
            "decide-plan",
            "start",
            json!({"base":policy["active"],"proposal":proposal["proposal"],"decision":"approve"}),
        )
        .await?;
    owner
        .workflow(
            &case,
            "create-occurrence",
            "test",
            json!({"id":"test","plan":original,"inputs":[],"guidance":[]}),
        )
        .await?;
    let grant = acquire(&worker, &case, "test").await?;
    let next = owner
        .workflow(
            &case,
            "put-revision",
            "plan-2",
            json!({"id":"plan","kind":"plan","body":{"steps":["fix","retest"]}}),
        )
        .await?;
    let mut report = submission(&broken, &failing);
    report["amendment"] = json!({"plan":next,"fix":"fix","retest":"retest"});
    let failure = complete(&worker, &case, "test", &grant, &report, "failed").await?;
    assert_eq!(
        failure,
        complete(&worker, &case, "test", &grant, &report, "recover").await?
    );
    let approved = human
        .workflow(
            &case,
            "decide-plan",
            "remedy",
            json!({"base":active["active"],"proposal":failure["proposal"],"decision":"approve"}),
        )
        .await?;
    let grant = acquire(&worker, &case, "fix").await?;
    let repaired = commit(path, 42)?;
    let fix=complete(&worker,&case,"fix",&grant,&json!({"verdict":"passed","commit":repaired,"evidence":{"change":"Corrected return value"},"refs":[],"amendment":null}),"fixed").await?;
    let lease = acquire(&worker, &case, "retest").await?;
    let snapshot = read(&worker, &case, &lease["attempt"]).await?;
    assert_eq!(snapshot["expected_commit"], repaired);
    assert_eq!(snapshot["fix_outcome"], fix["outcome"]);
    let passing = test(path)?;
    assert!(passing.status.success());
    let checked = git(path, &["rev-parse", "HEAD"])?;
    let verified = complete(
        &worker,
        &case,
        "retest",
        &lease,
        &submission(&checked, &passing),
        "retested",
    )
    .await?;
    let first = read(&worker, &case, &failure["evidence"]).await?;
    let last = read(&worker, &case, &verified["evidence"]).await?;
    assert_eq!(first["commit"], broken);
    assert_eq!(last["commit"], repaired);
    let active_pin: Pin = serde_json::from_value(approved["active"].clone())?;
    println!(
        "{}",
        json!({"case":case.id,"active":active_pin,"failed_commit":first["commit"],"fixed_commit":last["commit"],"failure":failure["evidence"],"retest":verified["evidence"],"verdict":last["verdict"]})
    );
    Ok(())
}
