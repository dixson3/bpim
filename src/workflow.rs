//! Case-scoped work. Every mutation uses one registry lock and one commit.
use super::*;
use crate::definitions::{self, Definition};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::json;
use sqlx::Transaction;
use std::collections::{BTreeMap, BTreeSet};
mod commands;
pub(crate) mod guards;
pub use guards::{CommittedCall, GuardedCommand};
mod children;
// Uses existing submission and decision transactions for both delivery routes.
mod continuation;
pub(crate) mod decisions;
mod execution;
pub(crate) mod generations;
mod instances;
pub(crate) mod ownership;
mod plans;

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct Acquisition {
    pub attempt: Pin,
    pub token: String,
    pub deadline: DateTime<Utc>,
}
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Discovery {
    pub case: Case,
    pub ready: Vec<Pin>,
}
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Gate {
    pub required: bool,
    pub approvers: Vec<String>,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Submission {
    pub verdict: String,
    pub commit: String,
    pub evidence: Value,
    pub refs: Vec<Reference>,
    pub amendment: Option<Amendment>,
}
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Amendment {
    pub plan: Reference,
    pub fix: String,
    pub retest: String,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Completion {
    pub occurrence: Pin,
    pub evidence: Pin,
    pub outcome: Pin,
    pub proposal: Option<Pin>,
    pub decision: Option<Pin>,
    pub active: Option<Pin>,
}

/// A grant binds its occurrence id to a revision-specific attempt. The token is
/// consumed as a bearer proof and excluded from Debug output.
impl Acquisition {
    fn proof(&self, occurrence: &str) -> Value {
        json!({"occurrence_id":occurrence,"attempt_id":self.attempt.id,"token":self.token})
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Invocation {
    pub definition: Reference,
    pub plan: Reference,
    pub target: String,
    pub bindings: BTreeMap<String, String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InvocationStep {
    pub occurrence: Pin,
    pub input: Pin,
    pub state: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InvocationResult {
    pub invocation: Pin,
    pub target: String,
    pub template: Option<Pin>,
    pub run: Option<Pin>,
    pub steps: BTreeMap<String, InvocationStep>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Renewal {
    pub attempt_id: String,
    pub deadline: DateTime<Utc>,
}
fn typed<T: serde::de::DeserializeOwned>(v: Value) -> Result<T> {
    serde_json::from_value(v).map_err(|_| Error::Malformed)
}

// Both transports receive exactly the same command envelope. Authorization and
// transaction handling stay in Session::workflow.
macro_rules! transport_methods {
    ($endpoint:ty) => {
        impl $endpoint {
            pub async fn claim(
                &self,
                case: &Case,
                key: &str,
                occurrence: &Pin,
                duration_seconds: u32,
            ) -> Result<Acquisition> {
                typed(
                    self.workflow(
                        case,
                        "claim",
                        key,
                        json!({"occurrence":occurrence,"duration_seconds":duration_seconds}),
                    )
                    .await?,
                )
            }
            pub async fn heartbeat(
                &self,
                case: &Case,
                key: &str,
                id: &str,
                grant: &Acquisition,
                seconds: u32,
            ) -> Result<Renewal> {
                let mut arguments = grant.proof(id);
                arguments["duration_seconds"] = json!(seconds);
                typed(self.workflow(case, "heartbeat", key, arguments).await?)
            }
            pub async fn release(
                &self,
                case: &Case,
                key: &str,
                id: &str,
                grant: &Acquisition,
            ) -> Result<()> {
                let reply = self.workflow(case, "release", key, grant.proof(id)).await?;
                if reply["released"] != true || reply["attempt_id"] != grant.attempt.id {
                    return Err(Error::Malformed);
                }
                Ok(())
            }
            pub async fn complete(
                &self,
                case: &Case,
                key: &str,
                id: &str,
                grant: &Acquisition,
                submission: &Submission,
            ) -> Result<Completion> {
                let mut arguments = grant.proof(id);
                arguments["submission"] = serde_json::to_value(submission).map_err(|_| Error::Invalid)?;
                typed(self.workflow(case, "complete", key, arguments).await?)
            }
            pub async fn invoke_definition(
                &self,
                case: &Case,
                key: &str,
                invocation: &Invocation,
            ) -> Result<InvocationResult> {
                let args = serde_json::to_value(invocation).map_err(|_| Error::Invalid)?;
                typed(self.workflow(case, "invoke-definition", key, args).await?)
            }
        }
    };
}
transport_methods!(Session);
transport_methods!(Client);

const ACTIVE: &str = "workflow/active-plan";
const POLICY: &str = "workflow/policy";
fn fresh(prefix: &str) -> String {
    format!("{prefix}/{}", Uuid::new_v4())
}
fn hash(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}
fn string(v: &Value) -> Result<&str> {
    v.as_str().ok_or(Error::Invalid)
}
fn array(v: &Value) -> Result<&[Value]> {
    v.as_array().map(Vec::as_slice).ok_or(Error::Invalid)
}
fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Guard(code)) }
}
fn pin(row: &Resource) -> Value {
    json!(row.id)
}
fn flag(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Invalid) }
}

#[derive(Clone)]
struct Lease {
    principal: String,
    attempt: String,
    proof: String,
    deadline: DateTime<Utc>,
}
// A private staging area. Dropping it on any error discards all intermediate
// revisions, including auto-approval and generated fix/retest work.
struct Work<'a> {
    session: &'a Session,
    case: Case,
    owner: bool,
    worker: bool,
    now: DateTime<Utc>,
    heads: BTreeMap<String, Resource>,
    history: HashMap<(String, Uuid), Resource>,
    leases: HashMap<String, Lease>,
    writes: Vec<Resource>,
    eligible_humans: Option<BTreeSet<String>>,
}
impl Work<'_> {
    fn write(&mut self, id: &str, kind: &str, body: Value) -> Value {
        let row = Resource {
            id: Pin {
                id: id.to_owned(),
                rev: Uuid::new_v4(),
            },
            kind: format!("bpim/{kind}"),
            body,
        };
        let key = pin(&row);
        self.heads.insert(id.to_owned(), row.clone());
        self.writes.push(row);
        key
    }
    fn head(&self, id: &str, kind: &str) -> Result<&Resource> {
        self.heads
            .get(id)
            .filter(|r| r.kind == format!("bpim/{kind}"))
            .ok_or(Error::Missing)
    }
    fn pinned(&self, reference: &Value, kind: &str) -> Result<&Resource> {
        let id = string(&reference["id"])?;
        let revision = string(&reference["rev"])?
            .parse()
            .map_err(|_| Error::Missing)?;
        self.history
            .get(&(id.into(), revision))
            .filter(|r| kind.is_empty() || r.kind == format!("bpim/{kind}"))
            .ok_or(Error::Missing)
    }
    fn active(&self) -> Option<&Resource> {
        self.heads.get(ACTIVE)
    }
    fn check_plan(&self, plan: &Value) -> Result<()> {
        require(
            self.active().is_none_or(|r| r.body["plan"] == *plan),
            "plan-not-active",
        )
    }
    fn occurrence(&self, id: &str) -> Result<&Resource> {
        self.head(id, "occurrence")
    }
    fn blocked(&self, row: &Resource) -> bool {
        row.body["dependencies"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|ref_| {
                let Ok(edge) = self.pinned(ref_, "dependency") else {
                    return true;
                };
                let Some(id) = edge.body["prerequisite"].as_str() else {
                    return true;
                };
                !self
                    .occurrence(id)
                    .is_ok_and(|r| r.body["state"] == "completed")
            })
    }
    fn eligible(&self, row: &Resource) -> bool {
        row.body["state"] == "open"
            && !self.blocked(row)
            && self.check_plan(&row.body["plan"]).is_ok()
            && self
                .leases
                .get(&row.id.id)
                .is_none_or(|l| l.deadline <= self.now)
    }
    fn discover(&self) -> Result<Discovery> {
        if !self.worker {
            return Err(Error::Refused("worker-required"));
        }
        let ready = self
            .heads
            .values()
            .filter(|r| {
                self.case.state == "active" && r.kind == "bpim/occurrence" && self.eligible(r)
            })
            .map(|r| r.id.clone())
            .collect();
        Ok(Discovery {
            case: self.case.clone(),
            ready,
        })
    }
    // Read current principal capabilities before looking at any private receipt.
    fn authorize(&self, op: &str, args: &Value) -> Result<()> {
        match op {
            "claim" | "heartbeat" | "release" | "complete" => {
                if !self.worker {
                    return Err(Error::Refused("worker-required"));
                }
            }
            "decide-plan" => {
                let proposal = self.pinned(&args["proposal"], "proposal")?;
                require(
                    proposal.body["generation"] == self.case.generation,
                    "stale-generation",
                )?;
                let gate = &proposal.body["gate"];
                if self.worker
                    || !self
                        .session
                        .provider
                        .0
                        .humans
                        .contains(&self.session.principal)
                    || gate["required"] != true
                    || !array(&gate["approvers"])?
                        .iter()
                        .any(|p| p == &self.session.principal)
                {
                    return Err(Error::Refused("approver-required"));
                }
            }
            _ if !self.owner => return Err(Error::Refused("owner-required")),
            _ => {}
        }
        if op == "configure-policy" {
            for gate in args["gates"].as_object().ok_or(Error::Invalid)?.values() {
                for principal in array(&gate["approvers"])? {
                    if !self.session.provider.0.humans.contains(string(principal)?) {
                        return Err(Error::Parameter("unknown-approver"));
                    }
                }
            }
        }
        Ok(())
    }
    fn execute(&mut self, op: &str, a: &Value) -> Result<Value> {
        match op {
            "grant-worker" => {
                if !self
                    .session
                    .provider
                    .0
                    .credentials
                    .iter()
                    .any(|(name, _)| a["worker"] == *name)
                {
                    return Err(Error::Parameter("unknown-worker"));
                }
                Ok(a.clone())
            }
            "put-revision" => self.put(a),
            "create-occurrence" => self.create(a),
            "add-dependency" => self.depend(a),
            "configure-policy" => self.configure(a),
            "propose-plan" => self.propose(
                &a["base"],
                &a["plan"],
                &Value::Null,
                &Value::Null,
                &Value::Null,
            ),
            "decide-plan" => self.decide_plan(a),
            "claim" => self.claim(a),
            "heartbeat" | "release" | "complete" => self.finish(op, a),
            "publish-definition" => self.publish(a, false),
            "invoke-definition" => self.invoke(a, false),
            _ => Err(Error::Invalid),
        }
    }
}
type Tx<'a> = Transaction<'a, sqlx::Postgres>;
impl Session {
    pub(crate) async fn descriptor(
        &self,
        tx: &mut Tx<'_>,
        id: &CaseId,
    ) -> Result<(Case, String, bool, bool)> {
        let case_id = id.0.to_string();
        let sql = format!(
            "SELECT a.*, c.owner_id=$1 AS owner,EXISTS(SELECT FROM bpim.workers WHERE case_id=c.id AND principal=$1) AS member FROM ({VISIBLE}) a JOIN bpim.cases c USING(id) WHERE a.id=$3"
        );
        let descriptor = self
            .visible(&sql)
            .bind(&case_id)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(Error::Missing)?;
        let owner = descriptor.get("owner");
        let worker = descriptor.get("member");
        let scope: String = descriptor.get("scope");
        let case = self.case(descriptor)?;
        Ok((case, scope, owner, worker))
    }
    async fn load_work(
        &self,
        tx: &mut Tx<'_>,
        id: &CaseId,
        discovery_only: bool,
    ) -> Result<Work<'_>> {
        let (case, scope, owner, worker) = self.descriptor(tx, id).await?;
        // Once intent commits only the retained descriptor and archive controls
        // remain available. Never assemble a partial cut during reclamation.
        if matches!(case.state.as_str(), "retiring" | "retired") {
            return Err(Error::Missing);
        }
        let case_id = case.id.0.to_string();
        let mut heads = BTreeMap::new();
        let mut history = HashMap::new();
        let revisions = sqlx::query(
            "SELECT r.*,r.rev=h.rev AS head
             FROM bpim.revisions r JOIN bpim.current_resource h USING(scope,id)
             WHERE r.scope=$1 AND (NOT $2 OR (r.rev=h.rev AND r.kind IN ('bpim/occurrence','bpim/dependency','bpim/active-plan')))",
        )
        .bind(scope)
        .bind(discovery_only)
        .fetch_all(&mut **tx)
        .await?;
        for row in revisions {
            let id: String = row.get("id");
            let rev = row
                .get::<String, _>("rev")
                .parse()
                .map_err(|_| Error::Installation)?;
            let resource = Resource {
                id: Pin {
                    id: id.clone(),
                    rev,
                },
                kind: row.get("kind"),
                body: row.get("body"),
            };
            if row.get("head") {
                heads.insert(id.clone(), resource.clone());
            }
            history.insert((id, rev), resource);
        }
        let mut leases = HashMap::new();
        let acquisitions = sqlx::query(
            "SELECT occurrence_id,principal,attempt_id,proof,
                    (extract(epoch FROM deadline)*1000000)::bigint AS micros
             FROM bpim.leases WHERE case_id=$1 AND generation=$2",
        )
        .bind(&case_id)
        .bind(case.generation)
        .fetch_all(&mut **tx)
        .await?;
        for r in acquisitions {
            leases.insert(
                r.get("occurrence_id"),
                Lease {
                    principal: r.get("principal"),
                    attempt: r.get("attempt_id"),
                    proof: r.get("proof"),
                    deadline: DateTime::from_timestamp_micros(r.get("micros"))
                        .ok_or(Error::Installation)?,
                },
            );
        }
        let micros =
            sqlx::query_scalar("SELECT (extract(epoch FROM clock_timestamp())*1000000)::bigint")
                .fetch_one(&mut **tx)
                .await?;
        Ok(Work {
            session: self,
            case,
            owner,
            worker,
            heads,
            history,
            leases,
            writes: vec![],
            eligible_humans: None,
            now: DateTime::from_timestamp_micros(micros).ok_or(Error::Installation)?,
        })
    }
    pub(crate) async fn locked(&self, id: &CaseId) -> Result<Tx<'static>> {
        let mut tx = self.provider.0.pool.begin().await?;
        sqlx::query("SELECT bpim.lock_case($1)")
            .bind(id.0.to_string())
            .execute(&mut *tx)
            .await?;
        Ok(tx)
    }
    pub async fn submission_context(
        &self,
        case: &Case,
        attempt: &Pin,
        head: &Pin,
    ) -> Result<Value> {
        let mut tx = self.locked(&case.id).await?;
        let work = self.load_work(&mut tx, &case.id, false).await?;
        work.bind_case(case, "submission-context")?;
        let row = work.head(&attempt.id, "attempt")?;
        require(row.id == *attempt, "stale-acquisition")?;
        let observed = work.submission_authority(row, &json!(head))?;
        tx.commit().await?;
        Ok(observed)
    }
    pub async fn ready(&self, id: &CaseId) -> Result<Discovery> {
        let mut tx = self.locked(id).await?;
        let out = self.load_work(&mut tx, id, true).await?.discover()?;
        tx.commit().await?;
        Ok(out)
    }
    pub async fn candidates(&self) -> Result<Vec<Discovery>> {
        let mut tx = self.provider.0.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;
        let cases = sqlx::query_scalar::<_, String>(
            "SELECT c.id FROM bpim.cases c
             JOIN bpim.workers w ON w.case_id=c.id
             WHERE w.principal=$1 AND c.state='active' ORDER BY c.id",
        )
        .bind(&self.principal)
        .fetch_all(&mut *tx)
        .await?;
        let mut result = vec![];
        for id in cases {
            let id = CaseId(id.parse().map_err(|_| Error::Installation)?);
            let entry = self.load_work(&mut tx, &id, true).await?.discover()?;
            if !entry.ready.is_empty() {
                result.push(entry)
            }
        }
        tx.commit().await?;
        Ok(result)
    }
    pub async fn definition_profile(&self, id: &CaseId) -> Result<Value> {
        let case = self.open(id).await?;
        if !matches!(case.state.as_str(), "active" | "replay-only") {
            return Err(Error::Missing);
        }
        Ok(definitions::profile(&case.address))
    }
    pub async fn validate_definition(&self, case: &Case, args: &Definition) -> Result<Value> {
        let mut tx = self.locked(&case.id).await?;
        let (current, _, owner, _) = self.descriptor(&mut tx, &case.id).await?;
        if !owner {
            return Err(Error::Refused("owner-required"));
        }
        require(current.generation == case.generation, "stale-generation")?;
        require(current.state == "active", "case-immutable")?;
        tx.commit().await?;
        definitions::validate(args)
    }
    /// An acknowledged operation and all revisions it produced commit together.
    pub async fn workflow(
        &self,
        case: &Case,
        operation: &str,
        key: &str,
        arguments: Value,
    ) -> Result<Value> {
        commands::validate_key(key)?;
        if arguments.get("expected").is_some() {
            let mut input = arguments;
            let fields = input.as_object_mut().ok_or(Error::Invalid)?;
            let expected = fields.remove("expected").ok_or(Error::Invalid)?;
            flag(fields.remove("scope") == Some(json!(case.address)))?;
            return Ok(self
                .guarded(
                    operation,
                    key,
                    &GuardedCommand {
                        case: case.clone(),
                        expected,
                        input,
                    },
                )
                .await?
                .value);
        }
        let mut tx = self.locked(&case.id).await?;
        // The enrollment mode is private. Apply native visibility before consulting it.
        let (visible, _, _, _) = self.descriptor(&mut tx, &case.id).await?;
        flag(visible.address == case.address && case.generation > 0)?;
        let (managed, _) = self.fence(&mut tx, case, operation, key).await?;
        if managed
            && (crate::archive::handles(operation)
                || matches!(operation, "restore-status" | "activate"))
        {
            return Err(Error::Guard("guard-required"));
        }
        if matches!(operation, "restore-status" | "activate") {
            return self
                .restore_action(tx, case, operation, key, arguments)
                .await;
        }
        if crate::archive::handles(operation) {
            return self
                .archive_operation(tx, case, operation, key, arguments, None)
                .await;
        }
        let mut work = self.load_work(&mut tx, &case.id, false).await?;
        require(work.case.generation == case.generation, "stale-generation")?;
        require(
            work.case.state == "active"
                || work.case.state == "replay-only"
                || (work.case.state == "closed"
                    && ((operation == "put-revision" && arguments["kind"] == "input")
                        || (operation == "complete"
                            && arguments["submission"]["amendment"].is_null()))),
            "case-immutable",
        )?;
        let installed = self
            .provider
            .0
            .provenance
            .as_ref()
            .filter(|p| p.ticket.case_id == case.id.0);
        let original =
            installed.map(|p| format!("{}/scopes/{}/", p.ticket.origin, p.ticket.scope_id));
        let mut args = commands::normalize(
            operation,
            arguments,
            (&work.case.address, original.as_deref()),
        )?;
        work.authorize(operation, &args)?;
        if matches!(operation, "propose-plan" | "complete") {
            work.review_pool(&mut tx).await?;
        }
        if !managed
            && operation == "put-revision"
            && work
                .heads
                .get(string(&args["id"])?)
                .is_some_and(|h| h.kind == "bpim/tombstone")
        {
            return Err(Error::Guard("retired-identity"));
        }
        let id = case.id.0.to_string();
        let generation = case.generation;
        if let Some(p) = installed
            && generation > p.ticket.generation
        {
            let reserved: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT FROM bpim.receipt($1,$2,$3,$4,$5,$6))")
                    .bind(&id)
                    .bind(p.ticket.generation)
                    .bind(&self.principal)
                    .bind(operation)
                    .bind(key)
                    .bind(args["attempt_id"].as_str())
                    .fetch_one(&mut *tx)
                    .await?;
            if reserved {
                return Err(Error::Guard("stale-generation"));
            }
        }
        if let Some(token) = args.get("token") {
            args["token"] = json!(hash(string(token)?))
        }
        let previous =
            sqlx::query("SELECT args,result,key_match FROM bpim.receipt($1,$2,$3,$4,$5,$6)")
                .bind(&id)
                .bind(generation)
                .bind(&self.principal)
                .bind(operation)
                .bind(key)
                .bind(args["attempt_id"].as_str())
                .fetch_optional(&mut *tx)
                .await?;
        if managed {
            // Retain authenticated historical recovery. Never create a new native
            // key alias, synthesize missing guards, or reinterpret a managed receipt.
            let old = previous.ok_or(Error::Guard("guard-required"))?;
            let original: Value = old.get("args");
            require(
                old.get::<bool, _>("key_match") && original.get("_casefile").is_none(),
                "guard-required",
            )?;
            if original != args {
                return Err(Error::Conflict);
            }
            return Ok(old.get("result"));
        }
        let result = if let Some(row) = previous {
            let stored: Value = row.get("args");
            if stored != args {
                if operation == "complete" && stored["attempt_id"] == args["attempt_id"] {
                    if stored["occurrence_id"] != args["occurrence_id"]
                        || !proof_matches(&stored["token"], &args["token"])
                    {
                        return Err(Error::Guard("stale-acquisition"));
                    }
                    return Err(Error::Guard("submission-conflict"));
                }
                return Err(Error::Conflict);
            }
            let receipt = row.get("result");
            if work.case.state == "replay-only" && !row.get::<bool, _>("key_match") {
                return Err(Error::Guard("replay-only"));
            }
            if row.get::<bool, _>("key_match") {
                tx.commit().await?;
                return Ok(receipt);
            }
            // The original completion won under a different request key. Reserve
            // this key too, without writing evidence or touching another lease.
            receipt
        } else {
            if work.case.state == "replay-only" {
                return Err(Error::Guard("replay-only"));
            }
            work.execute(operation, &args)?
        };
        sqlx::query("SELECT bpim.commit_work($1,$2,$3,$4,$5,$6,$7,$8)")
            .bind(id)
            .bind(generation)
            .bind(&self.principal)
            .bind(operation)
            .bind(key)
            .bind(args)
            .bind(&result)
            .bind(sqlx::types::Json(&work.writes))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(result)
    }
}
fn proof_matches(a: &Value, b: &Value) -> bool {
    match (a.as_str(), b.as_str()) {
        (Some(x), Some(y)) => bool::from(x.as_bytes().ct_eq(y.as_bytes())),
        _ => false,
    }
}
