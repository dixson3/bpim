//! Managed parent starts use the normal claim authority, edition compiler and journal.
use super::*;
use guards::GuardedCommand;

pub(super) fn normalize(cmd: &GuardedCommand) -> Result<Value> {
    let mut a = cmd.input.clone();
    commands::clean(&a)?;
    guards::exact_keys(
        &a,
        &BTreeSet::from(
            [
                "parent",
                "occurrence",
                "head",
                "attempt",
                "run",
                "plan",
                "definition",
                "hook",
                "cycle",
                "subject",
                "bindings",
                "input_digest",
                "token",
            ]
            .map(String::from),
        ),
    )?;
    for k in ["occurrence", "plan", "definition"] {
        commands::normalize_pin(&mut a[k], (&cmd.case.address, None))?;
    }
    for field in ["head", "run", "parent", "attempt"] {
        string(&a[field]["id"])?;
        if let Some(scope) = a[field].as_object_mut().and_then(|m| m.remove("scope")) {
            flag(scope == cmd.case.address)?;
        }
        guards::exact_keys(&a[field], &BTreeSet::from(["id".into(), "rev".into()]))?;
        guards::observed(&a[field]["rev"])?;
        flag(!a[field]["rev"].is_null())?;
    }
    let run = string(&a["run"]["id"])?;
    let id = run.strip_prefix("workflow/run/").ok_or(Error::Invalid)?;
    flag(ownership::run(&json!(id))? == run)?;
    let id = string(&a["occurrence"]["id"])?;
    flag(a["head"]["id"] == ownership::slot_id(id) && a["cycle"].as_i64().is_some_and(|n| n > 0))?;
    let expected = json!({(ACTIVE):cmd.expected[ACTIVE],(id):a["occurrence"]["rev"],(ownership::slot_id(id)):a["head"]["rev"]});
    guards::observed(&expected[ACTIVE])?;
    flag(expected == cmd.expected && !expected[ACTIVE].is_null())?;
    string(&a["hook"])?;
    let token = string(&a["token"])?;
    flag(
        URL_SAFE_NO_PAD
            .decode(token)
            .is_ok_and(|v| v.len() == 32 && URL_SAFE_NO_PAD.encode(v) == token),
    )?;
    a["token"] = json!(hash(token));
    let values = a["bindings"].as_object().ok_or(Error::Invalid)?;
    flag(
        values.values().all(Value::is_string)
            && a["input_digest"] == hash(&a["bindings"].to_string()),
    )?;
    let subject = string(&a["subject"])?;
    flag(
        subject.len() == 64
            && subject
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
    )?;
    Ok(a)
}

impl Work<'_> {
    /// Receipt replay is allowed for the original enrolled caller. A stale grant
    /// cannot create a new binding, even when the earlier submission is replayable.
    pub(super) fn authorize_child(&self, args: &Value) -> Result<()> {
        let attempt = self.pinned(&args["attempt"], "attempt")?;
        if !self.worker
            || self
                .session
                .provider
                .0
                .humans
                .contains(&self.session.principal)
            || attempt.body["worker"] != self.session.principal
        {
            return Err(Error::Refused("worker-required"));
        }
        require(
            attempt.body["generation"] == self.case.generation
                && attempt.body["occurrence"] == args["occurrence"]
                && attempt.body["run"] == args["run"]
                && attempt.body["plan"] == args["plan"],
            "stale-acquisition",
        )
    }

    fn verify_child_claim(&self, a: &Value) -> Result<()> {
        let id = string(&a["occurrence"]["id"])?;
        let row = self.occurrence(id)?;
        let assignment = self.head(string(&a["run"]["id"])?, "run")?;
        let current = self.head(&ownership::slot_id(id), "ownership")?;
        let live = self
            .leases
            .get(id)
            .ok_or(Error::Guard("stale-acquisition"))?;
        require(
            pin(row) == a["occurrence"]
                && row.body["state"] == "open"
                && row.body["plan"] == a["plan"]
                && !self.blocked(row)
                && pin(assignment) == a["run"]
                && assignment.body["state"] == "authorized"
                && assignment.body["occurrence"] == a["occurrence"]
                && assignment.body["worker"] == self.session.principal
                && assignment.body["generation"] == self.case.generation
                && pin(current) == a["head"]
                && current.body["state"] == "held"
                && current.body["run"] == a["run"]
                && current.body["attempt"] == a["attempt"]
                && current.body["worker"] == self.session.principal
                && live.principal == self.session.principal
                && live.attempt == a["attempt"]["id"]
                && live.deadline > self.now
                && proof_matches(&json!(live.proof), &a["token"]),
            "stale-acquisition",
        )?;
        self.check_plan(&a["plan"])
    }

    pub(super) fn start_child(&mut self, a: &Value) -> Result<Value> {
        self.verify_child_claim(a)?;
        let parent = self.pinned(&a["parent"], "invocation")?;
        let occurrence = self.pinned(&a["occurrence"], "occurrence")?;
        let dispatch = &occurrence.body["dispatch"];
        let step = string(&dispatch["step"])?;
        let plan = self.pinned(&a["plan"], "plan")?;
        let gate = &plan.body["child_hooks"][string(&a["hook"])?];
        let edition = self.pinned(&a["definition"], "workflow-definition")?;
        require(
            parent.id.id == dispatch["invocation"]
                && parent.body["steps"][step]["occurrence"] == a["occurrence"]
                && parent.body["plan"] == a["plan"]
                && parent.body["definition"] == dispatch["definition"]
                && parent.body["run"]["id"] == dispatch["run"]
                && gate["step"] == step
                && gate["parent"] == dispatch["definition"]
                && gate["child"] == a["definition"]
                && gate["subject"] == a["subject"]
                && a["bindings"]["subject"] == a["subject"]
                && parent.body["approved"] == dispatch["approved"]
                && self.active().map(pin).as_ref() == Some(&dispatch["approved"])
                && parent.body.get("parent_link").is_none()
                && gate["cycle"] == a["cycle"]
                && edition.body["format"] == definitions::portable::FORMAT
                && edition.body["graph"]["provenance"]["process"] == gate["selector"]
                && edition.body["digest"] == gate["digest"],
            "formula-not-authorized",
        )?;
        // Recovery and settlement both require one dependency edge.
        // Reject unusable hooks before allocating the child or its receipt.
        let active_run = self.head(string(&dispatch["run"])?, "process-run")?;
        self.delivery_successor(active_run, string(&a["occurrence"]["id"])?)?;
        let identity = json!({"case":self.case.id,"parent":a["parent"],"owner":a["occurrence"]["id"],"hook":a["hook"],"plan":a["plan"],"cycle":a["cycle"]});
        let name = format!("workflow/child/{}", hash(&identity.to_string()));
        require(!self.heads.contains_key(&name), "resource-conflict")?;
        let link = json!({"id":name,"owner":a["occurrence"],"parent":a["parent"],"hook":a["hook"],"actor":self.session.principal,"cycle":a["cycle"],"subject":a["subject"],"plan":a["plan"],"attempt":a["attempt"],"generation":self.case.generation,"input_digest":a["input_digest"]});
        let args = json!({"target":"process","definition":a["definition"],"plan":a["plan"],"bindings":a["bindings"]});
        let selector = gate["selector"].clone();
        let digest = edition.body["digest"].clone();
        let launched = self.invoke_with_parent(&args, true, Some(&link))?;
        let row = json!({"identity":identity,"parent":link,"actor":self.session.principal,"generation":self.case.generation,"child":launched,"definition":a["definition"],"digest":digest,"selector":selector,"run":a["run"],"head":a["head"],"approved":self.active().map(pin),"created":self.now});
        let binding = self.write(&name, "child-start", row);
        Ok(
            json!({"binding":binding,"child":launched["run"],"invocation":launched["invocation"],"steps":launched["steps"]}),
        )
    }

    /// The hook is mandatory even before allocation. A replacement claim cannot
    /// turn an unresolved start back into an ordinary process step.
    pub(super) fn settlement(&self, a: &Value) -> Result<Option<Value>> {
        let owner = self.pinned(&a["occurrence"], "occurrence")?;
        let dispatch = &owner.body["dispatch"];
        let request = &a["submission"];
        let proof = &request["evidence"]["settlement"];
        if dispatch.is_null() {
            require(proof.is_null(), "not-ready")?;
            return Ok(None);
        }
        let plan = self.pinned(&owner.body["plan"], "plan")?;
        let required = plan.body["child_hooks"].as_object().is_some_and(|hooks| {
            hooks.values().any(|gate| {
                gate["parent"] == dispatch["definition"] && gate["step"] == dispatch["step"]
            })
        });
        let Some(binding) = self.heads.values().find(|r| {
            r.kind == "bpim/child-start" && r.body["parent"]["owner"]["id"] == owner.id.id
        }) else {
            require(!required && proof.is_null(), "not-ready")?;
            return Ok(None);
        };
        let start = &binding.body;
        let parent = &start["parent"];
        let gate = &plan.body["child_hooks"][string(&parent["hook"])?];
        require(
            required
                && parent["parent"]["id"] == dispatch["invocation"]
                && parent["actor"] == self.pinned(&a["attempt"], "attempt")?.body["worker"]
                && parent["owner"] == a["occurrence"]
                && parent["attempt"] == a["attempt"]
                && start["run"] == a["run"]
                // Admission already checked the live ownership head. Renewal
                // advances its revision, but cannot substitute another attempt.
                && start["head"]["id"] == a["head"]["id"]
                && gate["step"] == dispatch["step"]
                && gate["parent"] == dispatch["definition"]
                && start["generation"] == self.case.generation
                && start["approved"] == a["base"]
                && parent["plan"] == owner.body["plan"]
                && gate["subject"] == parent["subject"]
                && gate["cycle"] == parent["cycle"]
                && gate["child"] == start["definition"]
                && gate["digest"] == start["digest"],
            "stale-acquisition",
        )?;
        let initial = self.head(string(&start["child"]["run"]["id"])?, "process-run")?;
        let continuation = self.continuation_view(binding, initial)?;
        let release = &continuation["release"]["body"];
        let continued = continuation.is_object();
        let mut selected = start.clone();
        if continued {
            require(
                release["choice"] == "continue" && release["child"].is_object(),
                "pending-proposal",
            )?;
            selected["child"] = release["child"].clone();
        }
        let run = self.head(string(&selected["child"]["run"]["id"])?, "process-run")?;
        let output = &run.body["outputs"]["commit"];
        let outcome = self.child_outcome(&selected, run)?;
        if continued {
            self.verify_continuation(&continuation, run, outcome)?;
        }
        let parent_run = self.head(string(&dispatch["run"])?, "process-run")?;
        let mut settlement = json!({
            "binding": pin(binding),
            "parent_run": pin(parent_run),
            "child": pin(run),
            "invocation": selected["child"]["invocation"],
            "output": output,
            "evidence": outcome.body["evidence"],
            "subject": parent["subject"]
        });
        if continued {
            settlement["release"] = continuation["release"]["id"].clone();
            settlement["decision"] = continuation["decision"]["id"].clone();
            settlement["held"] = continuation["held"]["id"].clone();
        }
        require(
            request["commit"] == output["value"]
                && request["verdict"] == "passed"
                && request["amendment"].is_null()
                && *proof == settlement
                && request["evidence"]["result"]["outputs"]["evidence"]
                    == outcome.body["evidence"]["id"],
            "invalid-outcome",
        )?;
        require(
            !self.heads.values().any(|r| {
                r.kind == "bpim/proposal"
                    && r.body["state"] == "pending"
                    && r.body["base"] == start["approved"]
            }),
            "pending-proposal",
        )?;
        let successor = self.delivery_successor(parent_run, &owner.id.id)?;
        let next = self.occurrence(string(&successor["id"])?)?;
        require(
            pin(next) == successor && next.body["state"] == "open" && self.blocked(next),
            "not-ready",
        )?;
        Ok(Some(successor))
    }

    fn child_outcome(&self, start: &Value, run: &Resource) -> Result<&Resource> {
        let output = &run.body["outputs"]["commit"];
        let producer = &output["producer"];
        require(
            run.body["state"] == "completed"
                && producer["run"] == run.id.id
                && producer["invocation"] == start["child"]["invocation"]["id"]
                && producer["definition"] == start["definition"]
                && producer["digest"] == start["digest"],
            "invalid-outcome",
        )?;
        let step = &run.body["steps"][string(&producer["step"])?];
        let outcome = self.pinned(&step["outcome"], "outcome")?;
        require(
            outcome.body["verdict"] == "passed"
                && output["attempt"] == outcome.body["attempt"]
                && output["submission"] == outcome.body["submission"]
                && output["digest"] == outcome.body["digest"]
                && *producer == outcome.body["dispatch"]
                && output["value"] == outcome.body["commit"],
            "invalid-outcome",
        )?;
        Ok(outcome)
    }

    fn delivery_successor(&self, run: &Resource, owner: &str) -> Result<Value> {
        let mut found = None;
        for step in run.body["steps"]
            .as_object()
            .ok_or(Error::Invalid)?
            .values()
        {
            let task = self.pinned(&step["occurrence"], "occurrence")?;
            for reference in array(&task.body["dependencies"])? {
                let edge = self.pinned(reference, "dependency")?;
                if edge.body["prerequisite"] == owner {
                    require(found.is_none(), "formula-not-authorized")?;
                    found = Some(pin(task));
                }
            }
        }
        found.ok_or(Error::Guard("formula-not-authorized"))
    }

    fn child_view(&self, binding: &Resource) -> Result<Value> {
        let start = &binding.body;
        let origin = &start["parent"];
        let id = string(&origin["owner"]["id"])?;
        let owner = self.occurrence(id)?;
        let parent = self.pinned(&origin["parent"], "invocation")?;
        let caller = self.pinned(&start["child"]["invocation"], "invocation")?;
        let definition = self.pinned(&start["definition"], "workflow-definition")?;
        let run = self.head(string(&start["child"]["run"]["id"])?, "process-run")?;
        let plan = self.pinned(&origin["plan"], "plan")?;
        let head = self.head(&ownership::slot_id(id), "ownership")?;
        let mut current = head.body.clone();
        let lease = self.leases.get(id);
        let status = if self.case.state == "replay-only"
            && matches!(head.body["state"].as_str(), Some("held" | "reserved"))
        {
            "inert"
        } else if start["generation"] != self.case.generation {
            "prior-generation"
        } else if head.body["state"] != "held" {
            string(&head.body["state"])?
        } else if let Some(lease) = lease {
            if lease.deadline > self.now {
                "active"
            } else {
                "expired"
            }
        } else {
            "unresolved"
        };
        current["effective"] = json!(status);
        current["deadline"] = json!(lease.map(|v| v.deadline));
        current["original_active"] = json!(
            status == "active"
                && head.body["attempt"] == origin["attempt"]
                && head.body["run"] == start["run"]
        );
        let mut tasks = Vec::new();
        let mut submissions = Vec::new();
        for step in run.body["steps"]
            .as_object()
            .ok_or(Error::Invalid)?
            .values()
        {
            tasks.push(self.pinned(&step["occurrence"], "occurrence")?);
            for attempt in array(&step["attempts"])? {
                submissions.push(self.pinned(&attempt["submission"], "submission")?);
            }
        }
        let mut approvals = Vec::new();
        let mut pending = Vec::new();
        for head in self.heads.values().filter(|r| r.kind == "bpim/proposal") {
            if head.body["plan"] == origin["plan"] {
                approvals.push(head);
            }
            if head.body["state"] == "pending" && head.body["base"] == start["approved"] {
                pending.push(head);
            }
        }
        let continuation = self.continuation_view(binding, run)?;
        let mut history: Vec<_> = self.history.values().filter(|r| r.id.id == id).collect();
        history.sort_by_key(|r| r.id.rev);
        let parent_run = self.head(string(&owner.body["dispatch"]["run"])?, "process-run")?;
        let successor = self.delivery_successor(parent_run, id)?;
        let mut delivery = json!({"state":owner.body["state"],"outcome":owner.body["outcome"],"run":pin(parent_run),"successor":successor,"ready":self.eligible(self.occurrence(string(&successor["id"])?)?)});
        delivery["observed_run"] = pin(parent_run);
        if run.body["state"] == "completed" && !run.body["outputs"]["commit"].is_null() {
            let producer = &run.body["outputs"]["commit"]["producer"];
            let step = &run.body["steps"][string(&producer["step"])?];
            delivery["child_outcome"] = json!(self.pinned(&step["outcome"], "outcome")?);
        }
        if !owner.body["outcome"].is_null() {
            let outcome = self.pinned(&owner.body["outcome"], "outcome")?;
            let record = self.pinned(&outcome.body["submission"], "submission")?;
            delivery["settlement"] = record.body["submission"]["evidence"]["settlement"].clone();
            delivery["submission"] = pin(record);
            delivery["observed_run"] = delivery["settlement"]["parent_run"].clone();
            if delivery["settlement"].is_object() {
                let audit = self
                    .heads
                    .values()
                    .find(|r| r.kind == "bpim/audit" && r.body["submission"] == pin(record))
                    .ok_or(Error::Installation)?;
                require(
                    audit.body["settlement"] == delivery["settlement"]
                        && audit.body["successor"]["id"] == successor["id"],
                    "stale-dispatch",
                )?;
                delivery["observed_head"] = audit.body["observed_head"].clone();
                delivery["audit"] = pin(audit);
                delivery["released"] = audit.body["successor"].clone();
            }
        }
        delivery["hold"] = json!(
            owner.body["state"] == "open"
                && (current["original_active"] != true
                    || (continuation.is_object() && continuation["state"] != "completed"))
        );
        Ok(
            json!({"continuation":continuation,"effects":self.delivery_effects(binding,parent_run)?,"binding":binding,"parent":parent,"owner":owner,"plan":plan,"subject":origin["subject"],"invocation":caller,"definition":definition,"run":run,"steps":tasks,"submissions":submissions,"ownership":{"head":pin(head),"current":current,"original":self.pinned(&origin["attempt"],"attempt")?},"delivery":delivery,"pending":pending,"decisions":approvals,"history":history}),
        )
    }

    /// The journal correlation belongs on the same immutable row. Never copy
    /// the private command key, lease proof or principal receipt to public facts.
    pub(super) fn link_child_receipt(&mut self, call: &guards::CommittedCall) -> Result<()> {
        let row = self.writes.last_mut().ok_or(Error::Installation)?;
        flag(pin(row) == call.value["binding"])?;
        row.body["receipt"] = json!({"callId":call.call_id,"transaction":call.transaction});
        self.heads.insert(row.id.id.clone(), row.clone());
        Ok(())
    }
}

impl Session {
    pub(crate) async fn child_cut(&self, case: &Case, private: bool) -> Result<Value> {
        let mut tx = self.locked(&case.id).await?;
        let work = self.load_work(&mut tx, &case.id, false).await?;
        work.bind_case(case, "start-child")?;
        if private && !matches!(work.case.state.as_str(), "active" | "replay-only") {
            return Err(Error::Missing);
        }
        if (!work.owner && !work.worker)
            || (private && !work.worker)
            || self.provider.0.humans.contains(&self.principal)
        {
            return Err(Error::Refused("worker-required"));
        }
        let mut results = Vec::new();
        for row in work.heads.values().filter(|r| r.kind == "bpim/child-start") {
            let original = row.body["actor"] == self.principal;
            if private && row.body["generation"] != case.generation {
                continue;
            }
            if !original && (private || !work.owner) {
                continue;
            }
            let mut view = work.child_view(row)?;
            if private && row.body["generation"] == case.generation {
                let attempt = string(&row.body["parent"]["attempt"]["id"])?;
                let (mut input, result) = self
                    .private_start(&mut tx, case, "start-child", &row.id.id)
                    .await?;
                let metadata = input
                    .as_object_mut()
                    .and_then(|m| m.remove("_casefile"))
                    .ok_or(Error::Installation)?;
                let identity = &metadata["identity"];
                require(
                    identity["actor"] == self.principal && result["binding"] == pin(row),
                    "stale-acquisition",
                )?;
                let mut claim = None;
                for op in ["claim", "redeem"] {
                    if let Some((_, receipt)) =
                        self.held_receipt(&mut tx, case, op, attempt).await?
                    {
                        claim = Some(receipt);
                        break;
                    }
                }
                let receipt = claim.ok_or(Error::Missing)?;
                require(
                    receipt["attempt"] == input["attempt"]
                        && input["token"] == hash(string(&receipt["token"])?),
                    "stale-acquisition",
                )?;
                input["token"] = receipt["token"].clone();
                view["replay_case"] = json!(work.case);
                view["private"] = json!({"key":identity["key"],"input":input,"expected":identity["expected"],"context":identity["context"],"receipt":metadata["reply"],"value":result,"claim":receipt});
            }
            results.push(view);
        }
        if (!work.owner || private) && results.is_empty() {
            return Err(Error::Missing);
        }
        let cursor: i64 =
            sqlx::query_scalar("SELECT coalesce(max(seq),0) FROM bpim.journal WHERE case_id=$1")
                .bind(case.id.0.to_string())
                .fetch_one(&mut *tx)
                .await?;
        let cut = json!({"case":work.case,"store":work.case.address,"generation":work.case.generation,"cursor":cursor,"at":work.now,"bindings":results});
        tx.commit().await?;
        Ok(cut)
    }
    async fn held_receipt(
        &self,
        tx: &mut Tx<'_>,
        case: &Case,
        op: &str,
        id: &str,
    ) -> Result<Option<(Value, Value)>> {
        Ok(
            sqlx::query_as("SELECT args,result FROM bpim.receipt($1,$2,$3,$4,NULL,$5)")
                .bind(case.id.0.to_string())
                .bind(case.generation)
                .bind(&self.principal)
                .bind(op)
                .bind(id)
                .fetch_optional(&mut **tx)
                .await?,
        )
    }
    async fn private_start(
        &self,
        tx: &mut Tx<'_>,
        case: &Case,
        op: &str,
        id: &str,
    ) -> Result<(Value, Value)> {
        self.held_receipt(tx, case, op, id)
            .await?
            .ok_or(Error::Missing)
    }
}
