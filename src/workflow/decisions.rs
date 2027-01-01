//! One authority and guard grammar for the managed policy and acceptance operations.
pub(crate) mod contract;
use super::ownership::slot_id;
use super::*;

pub(crate) const WRITES: &[&str] = &[
    "configure-policy",
    "propose-plan",
    "decide-plan",
    "complete",
];
pub(crate) const READS: &[&str] = &[
    "submission",
    "evidence",
    "outcome",
    "proposal",
    "decision",
    "audit",
    "failed-submissions",
];

pub(crate) fn describe(name: &str) -> Value {
    let (role, subject) = match name {
        "configure-policy" => (
            "owner",
            "exact policy and active heads or explicit absence, no pending review",
        ),
        "propose-plan" => (
            "owner",
            "observed active and policy heads plus exact candidate plan",
        ),
        "decide-plan" => (
            "named configured human outside execution and submission roles",
            "frozen proposal, base and obligation revisions",
        ),
        "complete" => (
            "authenticated submitter of current dispatch",
            "exact occurrence, attempt, ownership and run; observed active head for managed work; policy and absent obligations for amendments; process head for generated steps",
        ),
        _ => return Value::Null,
    };
    json!({"role":role,"subject":subject,"generation":"positive installation generation","scope":"canonical case address","receipt":"private principal-bound command, including proof and normalized references; one outcome per acquisition"})
}

impl Session {
    /// Historical views are scoped, authenticated reads. They never return proof material or receipt keys.
    pub async fn decision_record(
        &self,
        case: &Case,
        member: &str,
        reference: &Reference,
    ) -> Result<Resource> {
        flag(
            READS.contains(&member)
                && reference.rev.is_some()
                && reference.scope.as_ref().is_none_or(|s| s == &case.address),
        )?;
        let actual = self.open(&case.id).await?;
        flag(case.address == actual.address && case.generation > 0)?;
        require(case.generation == actual.generation, "stale-generation")?;
        let row = self.resolve(case, reference).await?;
        let expected = match member {
            "failed-submissions" => "submission",
            _ => member,
        };
        if row.kind != format!("bpim/{expected}")
            || (member == "failed-submissions" && row.body["submission"]["verdict"] != "failed")
        {
            return Err(Error::Missing);
        }
        Ok(row)
    }
}
fn add_pin(expected: &Value, p: &Value, ids: &mut BTreeSet<String>) -> Result<()> {
    let id = string(&p["id"])?;
    flag(expected[id] == p["rev"] && ids.insert(id.into()))
}
fn completion(cmd: &GuardedCommand) -> Result<Value> {
    let mut a = cmd.input.clone();
    let local = (&*cmd.case.address, None);
    let fields = BTreeSet::from(
        [
            "attempt",
            "occurrence",
            "head",
            "run",
            "token",
            "submission",
            "base",
        ]
        .map(str::to_owned),
    );
    guards::exact_keys(&a, &fields)?;
    for name in ["attempt", "occurrence", "head", "run", "base"] {
        if !a[name].is_null() {
            let subject = &mut a[name];
            if let Some(scope) = subject.as_object_mut().and_then(|m| m.remove("scope")) {
                flag(scope == local.0)?;
            }
            guards::exact_keys(subject, &BTreeSet::from(["id".into(), "rev".into()]))?;
            flag(valid(string(&subject["id"])?, 200))?;
            guards::observed(&subject["rev"])?;
            flag(!subject["rev"].is_null())?;
        }
    }
    commands::validate_submission(&mut a["submission"], local)?;
    let task = string(&a["occurrence"]["id"])?.to_owned();
    let attempt = string(&a["attempt"]["id"])?.to_owned();
    flag(attempt.starts_with("attempt/") && a["run"].is_null() == a["head"].is_null())?;
    if !a["run"].is_null() {
        flag(
            a["head"]["id"] == slot_id(&task)
                && string(&a["run"]["id"])?.starts_with("workflow/run/"),
        )?;
    }
    if !a["base"].is_null() {
        flag(a["base"]["id"] == ACTIVE)?;
    }
    if !a["token"].is_null() {
        let secret = string(&a["token"])?;
        flag(valid(secret, 200))?;
        a["token"] = json!(hash(secret));
    }
    a["attempt_id"] = json!(attempt);
    a["occurrence_id"] = json!(task);
    Ok(a)
}

pub(super) fn normalize(command: &GuardedCommand, name: &str) -> Result<Value> {
    let bounds = (&*command.case.address, None);
    let mut args = if name == "complete" {
        completion(command)?
    } else {
        let mut input = command.input.clone();
        let subject = if name == "decide-plan" {
            input
                .as_object_mut()
                .ok_or(Error::Invalid)?
                .remove("continuation")
        } else {
            None
        };
        let mut normalized = commands::normalize(name, input, bounds)?;
        if let Some(subject) = subject {
            flag(string(&subject)?.len() == 64)?;
            normalized["continuation"] = subject;
        }
        normalized
    };
    let observed = &command.expected;
    let mut ids = BTreeSet::new();
    match name {
        "configure-policy" => {
            ids.extend([ACTIVE.to_owned(), POLICY.to_owned()]);
        }
        "propose-plan" | "decide-plan" => {
            flag(args["base"]["id"] == ACTIVE)?;
            add_pin(observed, &args["base"], &mut ids)?;
            if name == "propose-plan" {
                ids.insert(POLICY.into());
            } else {
                add_pin(observed, &args["proposal"], &mut ids)?;
            }
        }
        "complete" => {
            for k in ["attempt", "occurrence", "run", "head", "base"] {
                if !args[k].is_null() {
                    add_pin(observed, &args[k], &mut ids)?;
                }
            }
            if !args["run"].is_null() {
                ids.insert(ACTIVE.into());
                flag(observed[ACTIVE] == args["base"]["rev"])?;
            }
            if !args["submission"]["amendment"].is_null() {
                flag(!args["base"].is_null())?;
                ids.insert(POLICY.into());
                for field in ["fix", "retest"] {
                    let id = string(&args["submission"]["amendment"][field])?;
                    flag(ids.insert(id.into()) && observed[id].is_null())?;
                }
            }
        }
        _ => return Err(Error::Invalid),
    }
    let supplied = observed.as_object().ok_or(Error::Invalid)?;
    let room = match name {
        "complete" => 1,
        "decide-plan" => 2,
        _ => 0,
    };
    flag(ids.iter().all(|id| supplied.contains_key(id)) && supplied.len() <= ids.len() + room)?;
    for rev in supplied.values() {
        guards::observed(rev)?;
    }
    if name == "complete" {
        commands::clean(&args)?;
    }
    Ok(args.take())
}
impl Work<'_> {
    /// The caller has already locked the case. A later worker enrollment can remove
    /// eligibility at decision time but cannot add a reviewer to a frozen gate.
    pub(super) async fn review_pool(&mut self, tx: &mut Tx<'_>) -> Result<()> {
        let members: Vec<String> =
            sqlx::query_scalar("SELECT principal FROM bpim.workers WHERE case_id=$1")
                .bind(self.case.id.0.to_string())
                .fetch_all(&mut **tx)
                .await?;
        let registry = &self.session.provider.0;
        self.eligible_humans = Some(
            registry
                .humans
                .iter()
                .filter(|p| {
                    !members.contains(p)
                        && registry.credentials.iter().any(|(actor, _)| actor == *p)
                })
                .cloned()
                .collect(),
        );
        Ok(())
    }
    /// These permissions are rechecked before inspecting the caller's receipt. A
    /// lease can have ended as a result of the very command being recovered.
    pub(super) fn decision_access(&self, name: &str, a: &Value) -> Result<()> {
        self.authorize(name, a)?;
        let who = &self.session.principal;
        if name == "complete" {
            let attempt = self.pinned(&a["attempt"], "attempt")?;
            let submitter = attempt
                .body
                .get("submitter")
                .unwrap_or(&attempt.body["worker"]);
            if submitter != who || self.session.provider.0.humans.contains(who) {
                return Err(Error::Refused("submitter-required"));
            }
            require(
                attempt.body["generation"] == self.case.generation,
                "stale-generation",
            )?;
        }
        if name == "decide-plan" {
            let proposal = self.pinned(&a["proposal"], "proposal")?;
            if proposal.body["proposer"] == *who
                || proposal.body["worker"] == *who
                || proposal.body["submitter"] == *who
                || proposal
                    .body
                    .get("eligible")
                    .is_some_and(|v| !v.as_array().is_some_and(|a| a.contains(&json!(who))))
            {
                return Err(Error::Refused("approver-required"));
            }
        }
        Ok(())
    }
    pub(super) fn decision_guards(&self, name: &str, a: &Value, expected: &Value) -> Result<()> {
        let mut ids = BTreeSet::new();
        if name == "decide-plan" {
            let pending = self.pinned(&a["proposal"], "proposal")?;
            require(
                self.active().is_some_and(|r| pin(r) == a["base"])
                    && pending.body["generation"] == self.case.generation
                    && pending.body["base"] == a["base"],
                "stale-base",
            )?;
            require(
                pin(self.head(POLICY, "policy")?) == pending.body["policy"],
                "stale-policy",
            )?;
            ids.extend([ACTIVE.into(), string(&a["proposal"]["id"])?.into()]);
            for o in array(&pending.body["obligations"])? {
                add_pin(expected, o, &mut ids)?;
            }
        } else if name == "complete" {
            let task = self.pinned(&a["occurrence"], "occurrence")?;
            let attempt = self.pinned(&a["attempt"], "attempt")?;
            let managed = attempt.body.get("run").is_some();
            require(
                attempt.body["occurrence"] == a["occurrence"] && attempt.body["run"] == a["run"],
                "stale-acquisition",
            )?;
            for key in ["attempt", "occurrence", "run", "head", "base"] {
                if !a[key].is_null() {
                    ids.insert(string(&a[key]["id"])?.to_owned());
                }
            }
            if managed || !a["submission"]["amendment"].is_null() {
                ids.insert(ACTIVE.into());
                require(
                    attempt.body["active"] == a["base"]
                        && self.active().map(pin).unwrap_or(Value::Null) == a["base"],
                    "stale-base",
                )?;
            } else {
                flag(a["base"].is_null())?;
            }
            if !a["submission"]["amendment"].is_null() {
                ids.insert(POLICY.into());
                for role in ["fix", "retest"] {
                    ids.insert(string(&a["submission"]["amendment"][role])?.to_owned());
                }
            }
            if let Some(run) = task.body["dispatch"]["run"].as_str() {
                ids.insert(run.into());
            }
        } else {
            return Ok(());
        }
        guards::exact_keys(expected, &ids)
    }
    fn admission(&self, a: &Value) -> Result<()> {
        let acquired = self.pinned(&a["attempt"], "attempt")?;
        let id = string(&a["occurrence_id"])?;
        let row = self.occurrence(id)?;
        require(
            row.body["state"] == "open" && !self.blocked(row),
            "not-ready",
        )?;
        let lease = self
            .leases
            .get(id)
            .ok_or(Error::Guard("stale-acquisition"))?;
        require(
            lease.deadline > self.now
                && lease.attempt == acquired.id.id
                && lease.principal == acquired.body["worker"],
            "stale-acquisition",
        )?;
        if !a["run"].is_null() {
            self.submission_authority(acquired, &a["head"])?;
            self.check_plan(&acquired.body["plan"])?;
        }
        if acquired
            .body
            .get("submitter")
            .is_none_or(|p| p == &acquired.body["worker"])
        {
            require(
                proof_matches(&json!(lease.proof), &a["token"]),
                "stale-acquisition",
            )?;
        } else {
            flag(a["token"].is_null())?;
        }
        for (field, kind) in [
            ("plan", "plan"),
            ("inputs", "input"),
            ("guidance", "guidance"),
        ] {
            require(acquired.body[field] == row.body[field], "stale-dispatch")?;
            if field == "plan" {
                self.pinned(&row.body[field], kind)?;
            } else {
                for item in array(&row.body[field])? {
                    self.pinned(item, kind)?;
                }
            }
        }
        if let Some(commit) = acquired.body.get("expected_commit") {
            require(a["submission"]["commit"] == *commit, "commit-mismatch")?;
            let fix = self.occurrence(string(&row.body["fix"])?)?;
            require(
                fix.body["state"] == "completed"
                    && fix.body["outcome"] == acquired.body["fix_outcome"],
                "not-ready",
            )?;
        }
        Ok(())
    }
    pub(super) fn adjudicate(&mut self, name: &str, a: &Value) -> Result<Value> {
        let actor = self.session.principal.clone();
        let mut result = if name == "complete" {
            self.admission(a)?;
            self.check_projection(
                self.occurrence(string(&a["occurrence_id"])?)?,
                &a["submission"],
            )?;
            let successor = self.settlement(a)?;
            let id = string(&a["occurrence_id"])?;
            let attempt = string(&a["attempt_id"])?;
            let mut value = self.complete(id, attempt, &a["submission"], true)?;
            if let Some(next) = successor {
                require(
                    self.eligible(self.occurrence(string(&next["id"])?)?),
                    "not-ready",
                )?;
                value["successor"] = next;
                value["settlement"] = a["submission"]["evidence"]["settlement"].clone();
            }
            let mut retired = json!({"state":"consumed","actor":actor,"attempt":a["attempt"],"occurrence":a["occurrence"],"generation":self.case.generation,"outcome":value["outcome"],"previous":a["head"],"run":a["run"]});
            if !a["run"].is_null() {
                let mut grant = self.head(string(&a["run"]["id"])?, "run")?.body.clone();
                grant["state"] = json!("completed");
                grant["outcome"] = value["outcome"].clone();
                value["run"] = self.write(string(&a["run"]["id"])?, "run", grant);
                retired["closed_run"] = value["run"].clone();
                value["head"] = self.write(&ownership::slot_id(id), "ownership", retired);
            }
            value
        } else {
            self.execute(name, a)?
        };
        let decision = &result["decision"];
        let mut record = json!({"operation":name,"actor":actor,"generation":self.case.generation,"case":self.case.id,"at":self.now,"base":a["base"],"attempt":a["attempt"],"policy":result["policy"],"active":result["active"],"decision":decision,"submission":result["submission"],"evidence":result["evidence"],"outcome":result["outcome"],"proposal":result["proposal"],"occurrence":result["occurrence"],"run":result["run"],"head":result["head"]});
        if let Some(receipt) = result.get("receipt") {
            record["receipt"] = receipt.clone();
        }
        if let Some(proof) = result.get("settlement") {
            record["settlement"] = proof.clone();
            record["successor"] = result["successor"].clone();
            record["observed_run"] = proof["parent_run"].clone();
            // Keep the submitted fence for exact replay after the slot closes.
            record["observed_head"] = a["head"].clone();
        }
        result["audit"] = self.write(&fresh("audit"), "audit", record);
        Ok(result)
    }
}
