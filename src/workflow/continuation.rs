//! A held result closes its own acquisition. Only its pinned human decision can
//! instantiate the replacement. The original delivery claim is never refreshed.
use super::*;

impl Work<'_> {
    pub(super) fn continuation_view(&self, binding: &Resource, run: &Resource) -> Result<Value> {
        let Some(tasks) = run.body["steps"]
            .as_object()
            .filter(|steps| steps.len() == 1)
        else {
            return Ok(Value::Null);
        };
        let (name, step) = tasks.iter().next().ok_or(Error::Invalid)?;
        if step["outcome"].is_null() {
            return Ok(Value::Null);
        }
        let outcome = self.pinned(&step["outcome"], "outcome")?;
        if outcome.body["proposal"].is_null() {
            return Ok(Value::Null);
        }
        let request = self.pinned(&outcome.body["proposal"], "proposal")?;
        if request.body["continuation"].is_null() {
            return Ok(Value::Null);
        }
        require(
            request.body["continuation"]["binding"] == pin(binding),
            "stale-proposal",
        )?;
        let mut view = json!({"request":request,"held":outcome,"evidence":self.pinned(&outcome.body["evidence"],"evidence")?});
        view["held_submission"] = json!(self.pinned(&outcome.body["submission"], "submission")?);
        view["held_steps"] = run.body["steps"].clone();
        view["hold_audit"] = json!(
            self.heads
                .values()
                .find(|r| r.kind == "bpim/audit" && r.body["outcome"] == pin(outcome))
                .ok_or(Error::Installation)?
        );
        view["state"] = json!("pending");
        if let Some(release) = self.heads.get(&continuation_id(&pin(binding))) {
            let link = &release.body;
            view["state"] = if link["choice"] == "stop" {
                json!("stopped")
            } else {
                json!("authorized")
            };
            view["release"] = json!(release);
            view["decision"] = json!(self.pinned(&link["decision"], "decision")?);
            view["decision_audit"] = json!(
                self.heads
                    .values()
                    .find(|r| r.kind == "bpim/audit" && r.body["decision"] == link["decision"])
                    .ok_or(Error::Installation)?
            );
            view["closed"] = json!(self.head(&request.id.id, "proposal")?);
            if link["child"].is_object() {
                let run = self.head(string(&link["child"]["run"]["id"])?, "process-run")?;
                view["run"] = json!(run);
                view["state"] = run.body["state"].clone();
                view["invocation"] =
                    json!(self.pinned(&link["child"]["invocation"], "invocation")?);
                if !run.body["steps"][name]["outcome"].is_null() {
                    let accepted = self.pinned(&run.body["steps"][name]["outcome"], "outcome")?;
                    view["child_outcome"] = json!(accepted);
                    view["replacement_audit"] = json!(
                        self.heads
                            .values()
                            .find(|r| r.kind == "bpim/audit" && r.body["outcome"] == pin(accepted))
                            .ok_or(Error::Installation)?
                    );
                    view["submission"] =
                        json!(self.pinned(&accepted.body["submission"], "submission")?);
                    view["evidence_after"] =
                        json!(self.pinned(&accepted.body["evidence"], "evidence")?);
                }
            }
        }
        Ok(view)
    }

    pub(super) fn check_projection(&self, task: &Resource, request: &Value) -> Result<()> {
        let dispatch = &task.body["dispatch"];
        let grant = &dispatch["parent_link"]["release"];
        let evidence = &request["evidence"];
        if grant.is_null() {
            require(evidence.get("satisfied").is_none(), "invalid-outcome")?;
            return Ok(());
        }
        let decision = self.pinned(&grant["decision"], "decision")?;
        let facts = &decision.body["continuation"]["context"];
        let release = self.head(&continuation_id(&facts["binding"]), "child-continuation")?;
        require(
            release.body["child"]["invocation"]["id"] == dispatch["invocation"]
                && release.body["child"]["run"]["id"] == dispatch["run"]
                && decision.body["generation"] == self.case.generation
                && decision.body["decision"] == "approve"
                && grant["subject"] == decision.body["subject"]
                && grant["remaining"] == facts["remaining"]
                && dispatch["consumer_subject"] == facts["parent"]["subject"]
                && request["amendment"].is_null(),
            "invalid-outcome",
        )?;
        if request["verdict"] == "passed" {
            let signed = &evidence["satisfied"];
            require(
                signed["release"] == *grant
                    && signed["verify-commit"] == request["commit"]
                    && evidence["result"]["outputs"]["commit"] == request["commit"]
                    && signed["check-effects"]
                        .as_str()
                        .is_some_and(|v| !v.trim().is_empty())
                    && signed.as_object().is_some_and(|m| m.len() == 3),
                "invalid-outcome",
            )?;
        }
        Ok(())
    }

    pub(super) fn verify_continuation(
        &self,
        view: &Value,
        run: &Resource,
        outcome: &Resource,
    ) -> Result<()> {
        let origin = &view["request"]["body"]["continuation"];
        let link = &view["release"]["body"];
        let approval = &view["decision"]["body"];
        let caller = &view["invocation"]["body"]["parent_link"];
        let grant = &caller["release"];
        let signed = &view["submission"]["body"]["submission"]["evidence"]["satisfied"];
        require(
            approval["mode"] == "human"
                && approval["principal"] == origin["reviewer"]
                && approval["decision"] == "approve"
                && approval["subject"] == link["subject"]
                && approval["proposal"] == view["request"]["id"]
                && approval["generation"] == self.case.generation
                && link["context"] == *origin
                && link["child"]["invocation"] != origin["child"]
                && link["child"]["run"]["id"] == run.id.id
                && grant["decision"] == link["decision"]
                && grant["request"] == link["request"]
                && grant["original"] == link["held_run"]
                && outcome.body["attempt"] != origin["attempt"]
                && outcome.body["submission"] != origin["submission"]
                && outcome.body["evidence"] != origin["evidence"]
                && outcome.body["dispatch"]["parent_link"] == *caller,
            "invalid-outcome",
        )?;
        require(
            signed["release"] == *grant
                && signed["verify-commit"] == outcome.body["commit"]
                && signed["check-effects"]
                    .as_str()
                    .is_some_and(|report| !report.trim().is_empty())
                && signed.as_object().is_some_and(|m| m.len() == 3),
            "invalid-outcome",
        )
    }

    /// Authorize the exact synthetic action before the scripted client can
    /// report its observation. The acquisition pins this immutable run grant.
    pub(super) fn effect_intent(&self, task: &Resource, args: &Value) -> Result<Option<Value>> {
        let dispatch = &task.body["dispatch"];
        let Some(step) = dispatch["step"].as_str() else {
            return Ok(None);
        };
        let (action, status, prior) = match step {
            "integrate" => ("integration", "integrated", "implementation"),
            "retain" => ("retention", "retained", "integrate"),
            "cleanup" => ("cleanup", "cleaned", "retain"),
            _ => return Ok(None),
        };
        let Some(binding) = self.heads.values().find(|r| {
            r.kind == "bpim/child-start"
                && r.body["parent"]["parent"]["id"] == dispatch["invocation"]
        }) else {
            return Ok(None);
        };
        let run = self.head(string(&dispatch["run"])?, "process-run")?;
        let steps = &run.body["steps"];
        require(
            steps[step]["occurrence"] == pin(task)
                && steps[prior]["state"] == "completed"
                && !self.blocked(task)
                && self.active().map(pin).as_ref() == Some(&binding.body["approved"]),
            "not-ready",
        )?;
        let previous = self.pinned(&steps[prior]["outcome"], "outcome")?;
        let accepted = self.pinned(&steps["implementation"]["outcome"], "outcome")?;
        let record = self.pinned(&accepted.body["submission"], "submission")?;
        let proof = &record.body["submission"]["evidence"]["settlement"];
        require(
            proof["binding"] == pin(binding) && proof["output"]["value"] == accepted.body["commit"],
            "invalid-outcome",
        )?;
        let prerequisite = if prior == "implementation" {
            pin(accepted)
        } else {
            let receipt = &previous.body["receipt"];
            let fact = self.pinned(receipt, "evidence")?;
            require(
                fact.body["binding"] == pin(binding)
                    && fact.body["action"]
                        == if prior == "integrate" {
                            "integration"
                        } else {
                            "retention"
                        },
                "not-ready",
            )?;
            receipt.clone()
        };
        let subject = match action {
            "integration" => accepted.body["commit"].clone(),
            "retention" => json!({"keep":proof["child"],"evidence":proof["evidence"]}),
            _ => json!({"workspace":proof["invocation"],"retain":prerequisite}),
        };
        Ok(Some(
            json!({"action":action,"case":self.case.id,"generation":self.case.generation,"binding":pin(binding),"parent":binding.body["parent"]["parent"],"occurrence":pin(task),"subject":subject,"actor":args["submitter"],"precondition":prerequisite,"commit":accepted.body["commit"],"expected":status,"run":args["run"],"requested_by":self.session.principal,"at":self.now}),
        ))
    }

    pub(super) fn record_effect(&mut self, a: &Value, result: &mut Value) -> Result<()> {
        let submission = &a["submission"];
        let observed = &submission["evidence"]["observation"];
        let grant = self.pinned(&a["run"], "run")?;
        let Some(intent) = grant.body.get("intent") else {
            // A grant may predate the binding. Do not let that grant
            // finish an effect after the obligation becomes applicable.
            let task = self.pinned(&a["occurrence"], "occurrence")?;
            require(
                observed.is_null() && self.effect_intent(task, a)?.is_none(),
                "invalid-outcome",
            )?;
            return Ok(());
        };
        let data = json!({"intent":a["run"],"action":intent["action"],"case":self.case.id,"generation":self.case.generation,"occurrence":a["occurrence"],"attempt":a["attempt"],"subject":intent["subject"],"actor":self.session.principal,"precondition":intent["precondition"],"result":intent["expected"]});
        require(
            *observed == data
                && intent["generation"] == self.case.generation
                && intent["actor"] == self.session.principal
                && submission["verdict"] == "passed"
                && submission["commit"] == intent["commit"]
                && submission["amendment"].is_null()
                && submission["evidence"]["result"]["outputs"]["evidence"] == a["run"]["id"],
            "invalid-outcome",
        )?;
        let mut receipt = data;
        receipt["binding"] = intent["binding"].clone();
        receipt["submission"] = result["submission"].clone();
        receipt["evidence"] = result["evidence"].clone();
        receipt["observed_at"] = json!(self.now);
        result["receipt"] = self.write(&fresh("evidence"), "evidence", receipt);
        Ok(())
    }

    pub(super) fn delivery_effects(&self, binding: &Resource, run: &Resource) -> Result<Value> {
        let mut actions = json!({});
        for (task, action) in [
            ("integrate", "integration"),
            ("retain", "retention"),
            ("cleanup", "cleanup"),
        ] {
            let step = &run.body["steps"][task];
            if let Some(id) = step["occurrence"]["id"].as_str() {
                let current = self.occurrence(id)?;
                actions[action] = json!({
                    "intents":[], "occurrence":pin(current), "state":current.body["state"],
                    "ready":self.eligible(current), "status":"pending"
                });
            }
        }
        for grant in self
            .heads
            .values()
            .filter(|r| r.kind == "bpim/run" && r.body["intent"]["binding"] == pin(binding))
        {
            let intent = &grant.body["intent"];
            let step = string(&intent["action"])?;
            let entry = &mut actions[step];
            require(
                entry["occurrence"]["id"] == intent["occurrence"]["id"],
                "invalid-outcome",
            )?;
            entry["intents"]
                .as_array_mut()
                .ok_or(Error::Installation)?
                .push(json!({"run":pin(grant),"intent":intent,"state":grant.body["state"]}));
            if !grant.body["outcome"].is_null() {
                let outcome = self.pinned(&grant.body["outcome"], "outcome")?;
                let receipt = self.pinned(&outcome.body["receipt"], "evidence")?;
                require(
                    receipt.body["binding"] == pin(binding)
                        && receipt.body["submission"] == outcome.body["submission"],
                    "invalid-outcome",
                )?;
                require(entry["receipt"].is_null(), "resource-conflict")?;
                entry["status"] = receipt.body["result"].clone();
                entry["intent"] = json!(self.pinned(&receipt.body["intent"], "run")?);
                entry["receipt"] = json!(receipt);
                entry["outcome"] = json!(outcome);
                entry["submission"] =
                    json!(self.pinned(&outcome.body["submission"], "submission")?);
                entry["audit"] = json!(
                    self.heads
                        .values()
                        .find(|r| r.kind == "bpim/audit" && r.body["outcome"] == pin(outcome))
                        .ok_or(Error::Installation)?
                );
            }
        }
        Ok(actions)
    }

    pub(super) fn hold_child(
        &mut self,
        submission: &Value,
        attempt: &Value,
        evidence: &Value,
        record: &Value,
    ) -> Result<Value> {
        let acquired = self.pinned(attempt, "attempt")?;
        let dispatch = &acquired.body["dispatch"];
        let origin = &dispatch["parent_link"];
        let binding = self.head(string(&origin["id"])?, "child-start")?;
        let start = &binding.body;
        let hold = &submission["evidence"]["hold"];
        require(
            *origin == start["parent"]
                && start["child"]["invocation"]["id"] == dispatch["invocation"]
                && start["child"]["steps"]
                    .as_object()
                    .is_some_and(|m| m.len() == 1)
                && start["child"]["steps"][string(&dispatch["step"])?]["occurrence"]
                    == acquired.body["occurrence"]
                && dispatch["consumer_subject"] == origin["subject"]
                && dispatch["digest"] == start["digest"]
                && start["child"]["run"]["id"] == dispatch["run"]
                && start["generation"] == self.case.generation
                && submission["verdict"] == "failed"
                && submission["amendment"].is_null()
                && submission["evidence"]["result"].is_null()
                && start["approved"] == acquired.body["active"],
            "invalid-outcome",
        )?;
        let reviewer = string(&hold["reviewer"])?;
        let policy = self.head(POLICY, "policy")?;
        let mut gate = policy.body["gates"][string(&policy.body["plan_gate"])?].clone();
        require(
            gate["required"] == true
                && array(&gate["approvers"])?.contains(&hold["reviewer"])
                && self
                    .eligible_humans
                    .as_ref()
                    .is_some_and(|people| people.contains(reviewer))
                && hold["reviewer"] != origin["actor"]
                && hold["reviewer"] != self.session.principal,
            "no-eligible-approver",
        )?;
        gate["approvers"] = json!([reviewer]);
        let facts = json!({"binding":pin(binding),"step":dispatch["step"],"child":start["child"]["invocation"],"run":start["child"]["run"],
            "parent":origin,"definition":start["definition"],"digest":start["digest"],"attempt":attempt,"submission":record,"evidence":evidence,
            "reviewer":reviewer,"remaining":["verify-commit","check-effects"],"effects":hold["effects"],"choices":["continue","stop"]});
        require(
            hold["subject"] == origin["subject"]
                && hold["remaining"] == facts["remaining"]
                && hold["effects"]
                    .as_str()
                    .is_some_and(|v| !v.trim().is_empty())
                && hold.as_object().is_some_and(|m| m.len() == 4),
            "invalid-outcome",
        )?;
        let mut request = json!({"case":self.case.id,"generation":self.case.generation,"base":start["approved"],"plan":origin["plan"],"policy":pin(policy),"gate":gate,
            "eligible":[reviewer],"proposer":self.session.principal,"worker":acquired.body["worker"],"submitter":self.session.principal,
            "attempt":attempt,"evidence":evidence,"obligations":[],"continuation":facts});
        request["subject"] = json!(hash(&request.to_string()));
        request["state"] = json!("pending");
        let proposal = self.write(&fresh("proposal"), "proposal", request);
        Ok(json!({"proposal":proposal,"active":self.active().map(pin),"decision":null}))
    }

    pub(super) fn decide_continuation(&mut self, a: &Value, mut request: Value) -> Result<Value> {
        let facts = &request["continuation"];
        let binding = self.pinned(&facts["binding"], "child-start")?;
        let start = &binding.body;
        let origin = &start["parent"];
        let worker = string(&origin["owner"]["id"])?;
        let current = self.head(&ownership::slot_id(worker), "ownership")?;
        let lease = self
            .leases
            .get(worker)
            .ok_or(Error::Guard("stale-acquisition"))?;
        require(
            request["state"] == "pending"
                && request["generation"] == self.case.generation
                && facts["reviewer"] == self.session.principal
                && self.active().map(pin).as_ref() == Some(&start["approved"])
                && start["generation"] == self.case.generation
                && self.pinned(&origin["attempt"], "attempt")?.body["generation"]
                    == self.case.generation
                && a["continuation"] == request["subject"]
                && facts["parent"] == *origin
                && current.body["attempt"] == origin["attempt"]
                && current.body["run"] == start["run"]
                && current.body["worker"] == origin["actor"]
                && lease.principal == string(&origin["actor"])?
                && pin(self.head(string(&start["run"]["id"])?, "run")?) == start["run"]
                && !self.blocked(self.occurrence(worker)?)
                && current.body["state"] == "held"
                && lease.attempt == origin["attempt"]["id"]
                && lease.deadline > self.now
                && pin(self.occurrence(worker)?) == origin["owner"],
            "stale-acquisition",
        )?;
        let original = self.head(string(&start["child"]["run"]["id"])?, "process-run")?;
        let step = &original.body["steps"][string(&facts["step"])?];
        let outcome = self.pinned(&step["outcome"], "outcome")?;
        require(
            original.body["state"] == "exhausted"
                && outcome.body["proposal"] == a["proposal"]
                && outcome.body["submission"] == facts["submission"]
                && outcome.body["evidence"] == facts["evidence"],
            "invalid-outcome",
        )?;
        let name = continuation_id(&facts["binding"]);
        require(!self.heads.contains_key(&name), "resource-conflict")?;
        let mut link = json!({"request":a["proposal"],"subject":request["subject"],"context":facts,"held_run":pin(original),"held_outcome":step["outcome"],"actor":self.session.principal,"choice":if a["decision"]=="approve"{"continue"}else{"stop"}});
        let vote=self.write(&fresh("decision"),"decision",json!({"proposal":a["proposal"],"base":a["base"],"subject":request["subject"],"principal":self.session.principal,"mode":"human","decision":a["decision"],"generation":self.case.generation,"at":self.now,"continuation":link}));
        link["decision"] = vote.clone();
        if a["decision"] == "approve" {
            let mut context = link["context"]["parent"].clone();
            context["release"] = json!({"decision":vote,"request":a["proposal"],"subject":request["subject"],"original":link["held_run"],"remaining":link["context"]["remaining"]});
            let bindings = json!({"subject":context["subject"]});
            require(
                hash(&bindings.to_string()) == context["input_digest"],
                "stale-dispatch",
            )?;
            let invocation = json!({"target":"process","definition":link["context"]["definition"],"plan":request["plan"],"bindings":bindings});
            link["child"] = self.invoke_with_parent(&invocation, true, Some(&context))?;
        }
        let release = self.write(&name, "child-continuation", link);
        request["state"] = json!(if a["decision"] == "approve" {
            "approved"
        } else {
            "rejected"
        });
        request["decision"] = vote.clone();
        request["release"] = release;
        let closed = self.write(string(&a["proposal"]["id"])?, "proposal", request);
        Ok(json!({"proposal":closed,"decision":vote,"active":a["base"]}))
    }
}

pub(super) fn continuation_id(binding: &Value) -> String {
    format!("workflow/continuation/{}", hash(&binding.to_string()))
}
