use super::*;
use rand::{RngCore, rngs::OsRng};

impl Work<'_> {
    pub(super) fn claim(&mut self, args: &Value) -> Result<Value> {
        let row = self.occurrence(string(&args["occurrence"]["id"])?)?;
        require(
            pin(row) == args["occurrence"] && self.eligible(row),
            "not-ready",
        )?;
        let body = &row.body;
        self.pinned(&body["plan"], "plan")?;
        for (key, kind) in [("inputs", "input"), ("guidance", "guidance")] {
            for reference in array(&body[key])? {
                self.pinned(reference, kind)?;
            }
        }
        let deadline = extend(self.now, args)?;
        let mut snapshot = json!({"occurrence":row.id,"generation":self.case.generation,"worker":self.session.principal,"plan":body["plan"],"inputs":body["inputs"],"guidance":body["guidance"],"acquired_at":self.now,"initial_deadline":deadline});
        if let Some(active) = self.active() {
            snapshot["active"] = pin(active)
        }
        for name in ["dispatch", "evidence", "proposal", "role"] {
            if let Some(value) = body.get(name) {
                snapshot[name] = value.clone()
            }
        }
        if let Some(id) = body.get("fix") {
            let fix = self.occurrence(string(id)?)?;
            let result = &fix.body["outcome"];
            let outcome = self.pinned(result, "outcome")?;
            snapshot["fix_outcome"] = result.clone();
            snapshot["expected_commit"] = outcome.body["commit"].clone();
        }
        let attempt = self.write(&fresh("attempt"), "attempt", snapshot);
        let mut bytes = [0; 32];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| Error::Unavailable)?;
        Ok(json!({"attempt":attempt,"token":URL_SAFE_NO_PAD.encode(bytes),"deadline":deadline}))
    }
    pub(super) fn finish(&mut self, op: &str, args: &Value) -> Result<Value> {
        let id = string(&args["occurrence_id"])?;
        let lease = self
            .leases
            .get(id)
            .filter(|l| {
                l.principal == self.session.principal
                    && l.attempt == args["attempt_id"]
                    && l.deadline > self.now
                    && proof_matches(&json!(l.proof), &args["token"])
            })
            .ok_or(Error::Guard("stale-acquisition"))?;
        match op {
            "heartbeat" => {
                Ok(json!({"attempt_id":lease.attempt,"deadline":extend(lease.deadline,args)?}))
            }
            "release" => Ok(json!({"attempt_id":lease.attempt,"released":true})),
            "complete" => {
                self.complete(id, string(&args["attempt_id"])?, &args["submission"], false)
            }
            _ => Err(Error::Invalid),
        }
    }
    pub(super) fn complete(
        &mut self,
        id: &str,
        attempt_id: &str,
        submission: &Value,
        managed: bool,
    ) -> Result<Value> {
        let row = self.occurrence(id)?;
        require(
            row.body["state"] == "open" && !self.blocked(row),
            "not-ready",
        )?;
        let mut body = row.body.clone();
        let attempt = self.head(attempt_id, "attempt")?;
        let attempt_ref = pin(attempt);
        let passed = submission["verdict"] == "passed";
        if passed && let Some(expected) = attempt.body.get("expected_commit") {
            require(*expected == submission["commit"], "commit-mismatch")?
        }
        for reference in array(&submission["refs"])? {
            let r = self.pinned(reference, "")?;
            if !matches!(
                r.kind.as_str(),
                "bpim/input" | "bpim/guidance" | "bpim/evidence"
            ) {
                return Err(Error::Missing);
            }
        }
        let dispatch = &body["dispatch"].clone();
        let mut projection = Value::Null;
        let mut mounted = false;
        let mut allow_retry = true;
        if !dispatch["definition"].is_null() {
            let definition = self.pinned(&dispatch["definition"], "workflow-definition")?;
            if matches!(
                definition.body["profile"].as_str(),
                Some(definitions::portable::PROFILE | definitions::portable::CASEFILE_PROFILE)
            ) {
                mounted = true;
                require(managed, "managed-required")?;
                let selected =
                    if definition.body["profile"] == definitions::portable::CASEFILE_PROFILE {
                        definitions::portable::select_process(
                            &definition.body,
                            string(&dispatch["selector"])?,
                        )?
                    } else {
                        &definition.body["graph"]
                    };
                let graph = &selected["provenance"];
                let node = &graph["nodes"][string(&dispatch["step"])?];
                if definition.body["profile"] == definitions::portable::CASEFILE_PROFILE {
                    allow_retry = node["policy"]["max_cycles"] != 0
                        && node["policy"]["rework"]["max_cycles"] != 0;
                    if dispatch["guard"]["hook"] == "review" {
                        require(
                            definitions::portable::mandatory_review(
                                node,
                                &self.pinned(&dispatch["plan"], "plan")?.body["hook_bindings"]["review"],
                            ) && !allow_retry
                                && dispatch["guard"]["consumer_subject"]
                                    == dispatch["consumer_subject"],
                            "stale-dispatch",
                        )?;
                    }
                }
                let result = &submission["evidence"]["result"];
                if passed || !result.is_null() {
                    require(
                        result.as_object().is_some_and(|m| m.len() == 4)
                            && result["producer"] == *dispatch
                            && result["attempt"] == attempt_ref
                            && result["digest"] == definition.body["digest"],
                        "stale-dispatch",
                    )?;
                    projection = definitions::portable::project(
                        node,
                        &graph["nodes"][string(&graph["end"])?]["outputs"],
                        &result["outputs"],
                    )?;
                    if dispatch["guard"]["hook"] == "review"
                        && dispatch.get("consumer_subject").is_some()
                        && passed
                    {
                        // Require evidence declared by this edition; the producer chooses the field names.
                        require(
                            projection.as_object().is_some_and(|values| {
                                !values.is_empty()
                                    && values.values().all(|v| {
                                        v.as_str().is_none_or(|text| !text.trim().is_empty())
                                    })
                            }),
                            "invalid-outcome",
                        )?;
                    }
                }
            }
        }
        let active = self.active().map(pin);
        let amendment = &submission["amendment"];
        if mounted && !allow_retry && !passed {
            require(amendment.is_null(), "invalid-outcome")?;
        }
        if !amendment.is_null() {
            require(
                active.is_some() && active.as_ref() == attempt.body.get("active"),
                "stale-base",
            )?
        }
        let packet = json!({"request":submission,"acquisition":attempt_ref,"generation":self.case.generation,"occurrence":attempt.body["occurrence"],"actor":self.session.principal,"worker":attempt.body["worker"],"submitter":self.session.principal,"run":attempt.body["run"],"plan":attempt.body["plan"],"inputs":attempt.body["inputs"],"guidance":attempt.body["guidance"],"dispatch":attempt.body["dispatch"],"active":attempt.body["active"]});
        let digest = hash(&submission.to_string());
        let mut accepted = packet.clone();
        accepted["digest"] = json!(digest);
        accepted["submission"] = accepted
            .as_object_mut()
            .ok_or(Error::Invalid)?
            .remove("request")
            .ok_or(Error::Invalid)?;
        accepted["accepted_at"] = json!(self.now);
        // Extra packet resources belong to the negotiated profile. Keep the native signed inventory vocabulary stable.
        if passed && !projection.is_null() {
            accepted["projected"] = projection.clone();
        }
        let record = if managed {
            self.write(&fresh("submission"), "submission", accepted)
        } else {
            Value::Null
        };
        let evidence=self.write(&fresh("evidence"),"evidence",json!({"attempt":attempt_ref,"submission":record,"digest":digest,"commit":submission["commit"],"verdict":submission["verdict"],"data":submission["evidence"],"refs":submission["refs"]}));
        let mut result = if submission["evidence"].get("hold").is_some() {
            self.hold_child(submission, &attempt_ref, &evidence, &record)?
        } else if !amendment.is_null() {
            self.propose(
                &active.ok_or(Error::Guard("stale-base"))?,
                &amendment["plan"],
                amendment,
                &evidence,
                &attempt_ref,
            )?
        } else {
            json!({"proposal":null,"active":active,"decision":null})
        };
        let mut outcome_body = json!({"attempt":attempt_ref,"actor":self.session.principal,"worker":packet["worker"],"submitter":packet["submitter"],"generation":self.case.generation,"run":packet["run"],"occurrence":packet["occurrence"],"digest":digest,"submission":record,"commit":submission["commit"],"verdict":submission["verdict"],"evidence":evidence,"proposal":result["proposal"]});
        if let Some(dispatch) = body.get("dispatch") {
            outcome_body["dispatch"] = dispatch.clone()
        }
        if managed && !packet["run"].is_null() {
            let input = json!({"run":packet["run"],"submission":submission,"occurrence":packet["occurrence"],"attempt":attempt_ref});
            result["submission"] = record.clone();
            result["evidence"] = evidence.clone();
            self.record_effect(&input, &mut result)?;
            if let Some(receipt) = result.get("receipt") {
                outcome_body["receipt"] = receipt.clone();
            }
        }
        let outcome = self.write(&fresh("outcome"), "outcome", outcome_body);
        body["state"] = json!(if passed { "completed" } else { "failed" });
        body["outcome"] = outcome.clone();
        // A retry advances the task revision. The failed acquisition and its
        // accepted submission stay immutable, with their own replay key.
        let retry = mounted
            && allow_retry
            && submission["evidence"].get("hold").is_none()
            && body["dispatch"]["parent_link"]["release"].is_null()
            && !passed
            && amendment.is_null()
            && body.get("prior_failure").is_none();
        if retry {
            body["prior_failure"] = body
                .as_object_mut()
                .ok_or(Error::Installation)?
                .remove("outcome")
                .ok_or(Error::Installation)?;
            body["state"] = json!("open");
            body["dispatch"]["ordinal"] = json!(2);
        }
        let occurrence = self.write(id, "occurrence", body.clone());
        if let Some(run_id) = body["dispatch"]["run"].as_str() {
            let mut run = self.head(run_id, "process-run")?.body.clone();
            let step = &mut run["steps"][string(&body["dispatch"]["step"])?];
            require(
                step["occurrence"]["id"] == id && step["state"] == "open",
                "run-conflict",
            )?;
            step["state"] = body["state"].clone();
            step["occurrence"] = occurrence.clone();
            step["outcome"] = outcome.clone();
            if mounted {
                step["attempts"].as_array_mut().ok_or(Error::Installation)?.push(json!({"attempt":attempt_ref,"submission":record,"outcome":outcome,"verdict":submission["verdict"],"digest":digest}));
                if retry {
                    step.as_object_mut()
                        .ok_or(Error::Installation)?
                        .remove("outcome");
                }
                if passed && let Some(fields) = projection.as_object() {
                    for (key, value) in fields {
                        run["outputs"][key] = json!({"producer":dispatch,"attempt":attempt_ref,"submission":record,"digest":digest,"value":value});
                    }
                }
                run["state"] = json!(if !passed && !retry {
                    "exhausted"
                } else if run["steps"]
                    .as_object()
                    .is_some_and(|m| m.values().all(|v| v["state"] == "completed"))
                {
                    "completed"
                } else {
                    "open"
                });
            }
            let updated = self.write(run_id, "process-run", run);
            if mounted {
                result["process_run"] = updated;
            }
        }
        if managed {
            result["submission"] = record;
            result["digest"] = json!(digest);
        }
        result["outcome"] = outcome;
        result["occurrence"] = occurrence;
        result["evidence"] = evidence;
        Ok(result)
    }
}
pub(super) fn extend(base: DateTime<Utc>, args: &Value) -> Result<DateTime<Utc>> {
    let seconds = args["duration_seconds"].as_i64().ok_or(Error::Invalid)?;
    base.checked_add_signed(TimeDelta::seconds(seconds))
        .ok_or(Error::Invalid)
}
