//! Shared managed-case entry point. All comparisons occur after lock_case, in the
//! same transaction that appends the native journal frame and private receipt.
use super::*;

pub(crate) const WRITES: &[&str] = &[
    "publish-definition",
    "activate",
    "start-child",
    "tombstone",
    "register-blob",
    "close",
    "seal",
    "export",
    "verify",
    "retire",
    "invoke-definition",
    "enable-guard",
    "seal-guard",
    "answer-request",
    "claim-observer",
    "submit-observer",
    "close-occurrence",
    "reopen-occurrence",
    "enroll",
    "configure-policy",
    "propose-plan",
    "decide-plan",
    "complete",
    "grant-worker",
    "put-revision",
    "create-occurrence",
    "add-dependency",
    "authorize-run",
    "revoke-run",
    "claim",
    "heartbeat",
    "release",
    "handoff",
    "redeem",
    "cancel-handoff",
    "expire",
];
pub(crate) const READS: &[&str] = &["guard-state", "history", "status", "restore-status"];

/// The negotiated contract describes the same condition checked by normalize and compare.
pub(crate) fn description(name: &str) -> Value {
    if name == "retire" {
        return json!({"role":"installed source owner","expected":"empty map, exact case, scope, generation, cut, handle, locator, both digests and verified restore permit","replay":"same request key resumes committed intent and returns the original retirement receipt"});
    }
    if name == "activate" {
        return json!({"role":"installed case owner","expected":"empty map, exact replay generation, destination, cut and private digest, post-commit verifier permit","receipt":"single installation transition and immutable principal-bound acknowledgment"});
    }
    if crate::archive::ARCHIVE_WRITES.contains(&name) {
        return json!({"role":"case owner","expected":"exact case generation; tombstone guards the current input revision, other commands use an empty map; publish by sealed sequence","receipt":"private owner identity, exact operation, key, arguments and context; publication replay reopens both profiles"});
    }
    if generations::WRITES.contains(&name) {
        return json!({"role":if generations::HUMAN.contains(&name){"named non-worker human"}else{"owner"},"subject":"owner guard head and cycle; seal and reopen also observe the active plan; enable expects absent workflow/guard/{owner} and both current occurrences","receipt":"private key with exact arguments and guards"});
    }
    if matches!(name, "publish-definition" | "invoke-definition") {
        return json!({"role":"owner","subject":"observed name or active plan and exact authorized formula","scope":"canonical case address","generation":"current","receipt":"private key and intent"});
    }
    if decisions::WRITES.contains(&name) {
        return decisions::describe(name);
    }
    let target = match name {
        "start-child" => {
            return json!({"role":"assigned parent worker","subject":"scope, parent invocation, owner occurrence, hook, selected plan and cycle","expected":"active plan, occurrence and acquisition heads","receipt":"original actor and key only, same edition and input digest, no lease extension"});
        }
        "enroll" => "owner-observed heads and sorted workers, once",
        "grant-worker" => "named worker must be unassigned",
        "put-revision" => "input.id: exact head revision or explicit null for absence",
        "create-occurrence" => {
            "new input.id, observed workflow/active-plan head or explicit absence, exact plan, input and guidance pins"
        }
        "add-dependency" => "exact dependent and prerequisite heads, topology compared under lock",
        name if ownership::OPS.contains(&name) => {
            return json!({
                "role": if ownership::WORKER_OPS.contains(&name){"authenticated worker in pinned run"}else if matches!(name,"cancel-handoff"|"expire"){"owner or named worker"}else{"owner"},
                "subject":"exact occurrence, case, generation, run and ownership revisions under lock",
                "expected":"map the occurrence ID and workflow/run/{run} to their observed revisions. authorize-run requires absent run. Other calls include workflow/ownership/{occurrence}, null only on initial claim. Include target run for handoff and exact attempt revision for token commands.",
                "clock":"database after lock; live iff deadline > now; durations 1 through 3600 integer seconds",
                "disclosure":"an acquired token is private to the authenticated holder; replay never reacquires"
            });
        }
        _ => return Value::Null,
    };
    json!({"target":target,"generation":"positive observed generation","scope":"canonical local case address","role":"owner","receipt":"case, generation and key reserve operation, proof and actor; replay with original key"})
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardedCommand {
    pub case: Case,
    pub expected: Value,
    pub input: Value,
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CommittedCall {
    pub call_id: Uuid,
    pub cause: String,
    pub transaction: Uuid,
    pub value: Value,
}

impl std::fmt::Debug for GuardedCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardedCommand")
            .field("case", &self.case.id)
            .finish_non_exhaustive()
    }
}
impl std::fmt::Debug for CommittedCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommittedCall")
            .field("call_id", &self.call_id)
            .field("transaction", &self.transaction)
            .finish_non_exhaustive()
    }
}

pub(super) fn exact_keys(v: &Value, keys: &BTreeSet<String>) -> Result<()> {
    flag(
        v.as_object()
            .is_some_and(|m| m.len() == keys.len() && m.keys().all(|k| keys.contains(k))),
    )
}
pub(super) fn observed(v: &Value) -> Result<()> {
    flag(
        v.is_null()
            || v.as_str().is_some_and(|s| {
                Uuid::parse_str(s).is_ok_and(|id| !id.is_nil() && id.to_string() == s)
            }),
    )
}
impl GuardedCommand {
    pub(crate) fn normalize(&self, name: &str) -> Result<Value> {
        flag(self.case.generation > 0 && WRITES.contains(&name))?;
        commands::clean(&self.expected)?;
        if name == "activate" {
            exact_keys(
                &self.input,
                &BTreeSet::from(["cut".into(), "private_digest".into(), "permit".into()]),
            )?;
            flag(
                self.expected == json!({})
                    && self.input["cut"].as_i64().is_some_and(|v| v > 0)
                    && string(&self.input["private_digest"])?.len() == 64
                    && string(&self.input["permit"])?.len() == 64,
            )?;
            return Ok(self.input.clone());
        }
        if crate::archive::ARCHIVE_WRITES.contains(&name) {
            return crate::archive::validate_operation(name, self);
        }
        if name == "start-child" {
            return children::normalize(self);
        }
        if generations::WRITES.contains(&name) {
            return generations::normalize(name, self);
        }
        if decisions::WRITES.contains(&name) {
            return decisions::normalize(self, name);
        }
        if ownership::OPS.contains(&name) {
            return ownership::normalize(self, name);
        }
        if name == "enroll" {
            flag(self.input == json!({}))?;
            exact_keys(
                &self.expected,
                &BTreeSet::from(["heads".into(), "workers".into()]),
            )?;
            for v in self.expected["heads"]
                .as_object()
                .ok_or(Error::Invalid)?
                .values()
            {
                observed(v)?;
                flag(!v.is_null())?;
            }
            for worker in array(&self.expected["workers"])? {
                string(worker)?;
            }
            return Ok(json!({}));
        }
        let args = commands::normalize(name, self.input.clone(), (&self.case.address, None))?;
        if name == "grant-worker" {
            flag(self.expected == json!({"assigned":false}))?;
            return Ok(args);
        }
        let mut ids = BTreeSet::new();
        match name {
            "publish-definition" => {
                ids.insert(format!("definition/{}", string(&args["name"])?));
            }
            "invoke-definition" => {
                ids.insert(ACTIVE.into());
            }
            "put-revision" => {
                if args["kind"] == "plan"
                    && let Some(mount) = args["body"].get("mounted_plan")
                {
                    let plan: Definition =
                        serde_json::from_value(mount.clone()).map_err(|_| Error::Invalid)?;
                    let parsed = definitions::portable::validate(&plan)?;
                    if plan.format == definitions::portable::CASEFILE_PLAN {
                        let body = &args["body"];
                        let edge = &parsed["graph"]["dependency"];
                        let work = &body["work_binding"];
                        flag(
                            edge["owner"] == body["subject"]
                                && edge["dependent"] == body["dependent"]
                                && work["hook"] == body["hook"]
                                && work["hook"].as_str().is_some_and(|v| !v.is_empty())
                                && work["selector"].as_str().is_some_and(|v| !v.is_empty())
                                && body["formula_pins"]
                                    .as_array()
                                    .is_some_and(|pins| pins.contains(&work["definition"])),
                        )?;
                    } else {
                        flag(plan.format == definitions::portable::PLAN)?;
                        let issue = &parsed["graph"]["issues"][string(&args["body"]["subject"])?];
                        flag(!issue.is_null() && issue["hook"] == args["body"]["hook"])?;
                    }
                }
                ids.insert(string(&args["id"])?.to_owned());
            }
            "create-occurrence" => {
                ids.insert(string(&args["id"])?.to_owned());
                ids.insert(ACTIVE.into());
                flag(self.expected[&args["id"].as_str().ok_or(Error::Invalid)?].is_null())?;
            }
            "add-dependency" => {
                for role in ["dependent", "prerequisite"] {
                    ids.insert(string(&args[role])?.to_owned());
                }
                flag(ids.len() == 2)?;
            }
            _ => return Err(Error::Invalid),
        }
        exact_keys(&self.expected, &ids)?;
        for id in ids {
            observed(&self.expected[&id])?;
        }
        Ok(args)
    }
}
impl Work<'_> {
    pub(super) fn bind_case(&self, target: &Case, operation: &str) -> Result<()> {
        flag(
            self.case.id == target.id
                && target.address == self.case.address
                && target.generation > 0,
        )?;
        require(
            self.case.generation == target.generation,
            "stale-generation",
        )?;
        if !self.owner
            && !generations::HUMAN.contains(&operation)
            && operation != "start-child"
            && !ownership::OPS.contains(&operation)
            && operation != "submission-context"
            && !matches!(operation, "complete" | "decide-plan")
        {
            return Err(Error::Refused("owner-required"));
        }
        Ok(())
    }
    async fn baseline(&self, tx: &mut Tx<'_>) -> Result<Value> {
        let workers: Vec<String> = sqlx::query_scalar(
            "SELECT principal FROM bpim.workers WHERE case_id=$1 ORDER BY principal",
        )
        .bind(self.case.id.0.to_string())
        .fetch_all(&mut **tx)
        .await?;
        let heads = self
            .heads
            .iter()
            .map(|(name, r)| (name.clone(), r.id.rev))
            .collect::<BTreeMap<_, _>>();
        Ok(json!({"heads":heads,"workers":workers}))
    }
    async fn compare(
        &self,
        tx: &mut Tx<'_>,
        name: &str,
        args: &Value,
        expected: &Value,
    ) -> Result<()> {
        match name {
            "enroll" => require(self.baseline(tx).await? == *expected, "stale-head"),
            "grant-worker" => {
                let present: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT FROM bpim.workers WHERE case_id=$1 AND principal=$2)",
                )
                .bind(self.case.id.0.to_string())
                .bind(string(&args["worker"])?)
                .fetch_one(&mut **tx)
                .await?;
                require(!present, "stale-head")
            }
            _ => {
                for (id, expected_rev) in expected.as_object().ok_or(Error::Invalid)? {
                    let actual = json!(self.heads.get(id).map(|r| r.id.rev));
                    require(actual == *expected_rev, "stale-head")?;
                }
                Ok(())
            }
        }
    }
}
impl Session {
    /// Capture the journal cut and process heads under the same lock as settlement.
    pub async fn process_checkpoint(&self, case: &Case) -> Result<Value> {
        let mut tx = self.locked(&case.id).await?;
        let work = self.load_work(&mut tx, &case.id, false).await?;
        work.bind_case(case, "history")?;
        let cursor: i64 =
            sqlx::query_scalar("SELECT coalesce(max(seq),0) FROM bpim.journal WHERE case_id=$1")
                .bind(case.id.0.to_string())
                .fetch_one(&mut *tx)
                .await?;
        let heads = work
            .heads
            .values()
            .filter(|r| {
                matches!(
                    r.kind.as_str(),
                    "bpim/workflow-definition"
                        | "bpim/process-definition"
                        | "bpim/invocation"
                        | "bpim/process-run"
                        | "bpim/submission"
                )
            })
            .map(pin)
            .collect::<Vec<_>>();
        let cut = json!({"store":work.case.address,"case":work.case.id,"generation":work.case.generation,"cursor":cursor,"heads":heads});
        tx.commit().await?;
        Ok(cut)
    }
    pub async fn guard_state(&self, case: &Case) -> Result<Value> {
        self.guard_read(case, None).await
    }
    pub async fn history(&self, case: &Case, id: &str) -> Result<Vec<Resource>> {
        typed(self.guard_read(case, Some(id)).await?)
    }
    async fn guard_read(&self, case: &Case, id: Option<&str>) -> Result<Value> {
        let mut tx = self.locked(&case.id).await?;
        let work = self.load_work(&mut tx, &case.id, false).await?;
        work.bind_case(case, "history")?;
        let result = if let Some(id) = id {
            validate_id(id)?;
            require(work.heads.contains_key(id), "unknown-head")?;
            let history: Value = sqlx::query_scalar("SELECT bpim.history($1)")
                .bind(case.id.0.to_string())
                .fetch_one(&mut *tx)
                .await?;
            let mut resources = vec![];
            for row in array(&history["revisions"])? {
                if row["id"] == id {
                    let rev = typed(row["rev"].clone())?;
                    resources.push(
                        work.history
                            .get(&(id.to_owned(), rev))
                            .ok_or(Error::Installation)?,
                    );
                }
            }
            json!(resources)
        } else {
            work.baseline(&mut tx).await?
        };
        tx.commit().await?;
        Ok(result)
    }
    pub async fn guarded(
        &self,
        name: &str,
        key: &str,
        command: &GuardedCommand,
    ) -> Result<CommittedCall> {
        self.guarded_call(
            name,
            key,
            command,
            json!({"cause":null,"calledBy":null,"metadata":null,"provenance":{}}),
        )
        .await
    }
    pub(crate) async fn guarded_call(
        &self,
        name: &str,
        key: &str,
        command: &GuardedCommand,
        context: Value,
    ) -> Result<CommittedCall> {
        if name == "activate" {
            commands::validate_key(key)?;
            let tx = self.locked(&command.case.id).await?;
            return self.managed_activation(tx, command, key, context).await;
        }
        if crate::archive::ARCHIVE_WRITES.contains(&name) {
            commands::validate_key(key)?;
            let tx = self.locked(&command.case.id).await?;
            return typed(
                self.managed_archive(tx, &command.case, name, key, Some((command, context)))
                    .await?,
            );
        }
        let mut tx = self.locked(&command.case.id).await?;
        let result = self
            .commit_guard(&mut tx, name, key, command, context)
            .await?;
        tx.commit().await?;
        Ok(result)
    }
    pub(crate) async fn initialize_guards(&self, tx: &mut Tx<'_>, case: &Case) -> Result<()> {
        let work = self.load_work(tx, &case.id, false).await?;
        let command = GuardedCommand {
            case: case.clone(),
            expected: work.baseline(tx).await?,
            input: json!({}),
        };
        self.commit_guard(tx, "enroll", "initial-enrollment", &command, Value::Null)
            .await?;
        Ok(())
    }
    async fn commit_guard(
        &self,
        tx: &mut Tx<'_>,
        name: &str,
        key: &str,
        command: &GuardedCommand,
        context: Value,
    ) -> Result<CommittedCall> {
        commands::validate_key(key)?;
        let case = &command.case;
        let id = case.id.0.to_string();
        let mut work = self.load_work(tx, &case.id, false).await?;
        // Authorization uses pinned subjects, before receipt recovery and before any mutable head comparison.
        work.bind_case(case, name)?;
        let mut args = command.normalize(name)?;
        if name == "start-child" {
            work.authorize_child(&args)?;
        } else if generations::WRITES.contains(&name) {
            work.generation_role(name, &args)?;
        } else if decisions::WRITES.contains(&name) {
            work.decision_access(name, &args)?;
        } else if ownership::OPS.contains(&name) {
            work.ownership_role(tx, name, &args).await?;
        } else if name != "enroll" {
            work.authorize(name, &args)?;
        }
        let (managed, occupied) = self.fence(tx, case, name, key).await?;
        if occupied {
            return Err(Error::Conflict);
        }
        let identity = json!({"id":id,"generation":case.generation,"scope":case.address,"actor":self.principal,"operation":name,"key":key,"expected":command.expected,"context":context});
        // A historical key can only describe its original operation. In
        // particular, it cannot authorize the next installation generation.
        let source = self
            .provider
            .0
            .provenance
            .as_ref()
            .map(|v| &v.ticket)
            .filter(|t| t.case_id == case.id.0);
        let prior: Option<(Value, Value)> =
            sqlx::query_as("SELECT args,result FROM bpim.receipt($1,$2,$3,$4,$5,$6)")
                .bind(&id)
                .bind(case.generation)
                .bind(&self.principal)
                .bind(name)
                .bind(key)
                .bind(args["attempt_id"].as_str())
                .fetch_optional(&mut **tx)
                .await?;
        if let Some((mut stored, result)) = prior {
            let metadata = stored
                .as_object_mut()
                .and_then(|m| m.remove("_casefile"))
                .ok_or(Error::Conflict)?;
            let mut replay = identity.clone();
            if let Some(ticket) = source
                .filter(|t| t.generation == case.generation && work.case.state == "replay-only")
            {
                replay["scope"] = json!(ticket.address(&ticket.origin));
            }
            if name == "complete" {
                replay["key"] = metadata["identity"]["key"].clone();
            }
            if stored != args || metadata["identity"] != replay {
                return Err(Error::Conflict);
            }
            let mut reply = metadata["reply"].clone();
            reply["value"] = result;
            return typed(reply);
        }
        require(managed == (name != "enroll"), "enrollment-required")?;
        require(
            work.case.state == "active"
                || work.case.state == "closed"
                    && (name == "complete"
                        && args["submission"]["amendment"].is_null()
                        && args["submission"]["evidence"].get("hold").is_none()
                        || name == "put-revision" && args["kind"] == "input"),
            "case-immutable",
        )?;
        if decisions::WRITES.contains(&name) {
            work.decision_guards(name, &args, &command.expected)?;
        }
        work.compare(tx, name, &args, &command.expected).await?;
        if matches!(name, "heartbeat" | "release" | "handoff") {
            let attempt = string(&args["attempt_id"])?;
            require(work.head(attempt, "attempt").is_ok(), "stale-acquisition")?;
        }
        if matches!(
            name,
            "propose-plan" | "complete" | "seal-guard" | "reopen-occurrence"
        ) {
            work.review_pool(tx).await?;
        }
        let value = if generations::WRITES.contains(&name) {
            work.owner_guard(name, &args)?
        } else if name == "publish-definition" {
            work.publish(&args, true)?
        } else if name == "start-child" {
            work.start_child(&args)?
        } else if name == "invoke-definition" {
            require(work.active().is_some(), "plan-not-active")?;
            work.invoke(&args, true)?
        } else if decisions::WRITES.contains(&name) {
            work.adjudicate(name, &args)?
        } else if ownership::OPS.contains(&name) {
            work.transition(name, &args)?
        } else if name == "enroll" {
            json!({"managed":true})
        } else {
            work.execute(name, &args)?
        };
        let call_id = Uuid::new_v4();
        let reply = CommittedCall {
            call_id,
            cause: context["cause"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| call_id.to_string()),
            transaction: Uuid::new_v4(),
            value,
        };
        let mut binding = identity.clone();
        if name == "start-child" {
            work.link_child_receipt(&reply)?;
        }
        binding["identity"] = identity;
        binding["call"] = json!(reply.call_id);
        binding["transaction"] = json!(reply.transaction);
        binding["reply"] =
            json!({"callId":reply.call_id,"cause":reply.cause,"transaction":reply.transaction});
        args["_casefile"] = binding;
        sqlx::query("SELECT bpim.commit_work($1,$2,$3,$4,$5,$6,$7,$8)")
            .bind(id)
            .bind(case.generation)
            .bind(&self.principal)
            .bind(name)
            .bind(key)
            .bind(args)
            .bind(&reply.value)
            .bind(sqlx::types::Json(&work.writes))
            .execute(&mut **tx)
            .await?;
        Ok(reply)
    }
    pub(crate) async fn fence(
        &self,
        tx: &mut Tx<'_>,
        case: &Case,
        op: &str,
        key: &str,
    ) -> Result<(bool, bool)> {
        if WRITES.contains(&op)
            && let Some(origin) = self
                .provider
                .0
                .provenance
                .as_ref()
                .map(|p| &p.ticket)
                .filter(|t| t.case_id == case.id.0 && t.generation < case.generation)
        {
            let saved:bool=sqlx::query_scalar("SELECT occupied OR EXISTS(SELECT FROM bpim.receipt($1,$2,$3,$4,$5,NULL)) OR EXISTS(SELECT FROM bpim.restored WHERE case_id=$1 AND activation->>'key'=$5) FROM bpim.case_guard($1,$2,$3,$4,$5)").bind(case.id.0.to_string()).bind(origin.generation).bind(&self.principal).bind(op).bind(key).fetch_one(&mut **tx).await?;
            require(!saved, "stale-generation")?;
        }
        Ok(
            sqlx::query_as("SELECT managed,occupied FROM bpim.case_guard($1,$2,$3,$4,$5)")
                .bind(case.id.0.to_string())
                .bind(case.generation)
                .bind(&self.principal)
                .bind(op)
                .bind(key)
                .fetch_one(&mut **tx)
                .await?,
        )
    }
}
