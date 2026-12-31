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
            "complete" => self.complete(id, string(&args["attempt_id"])?, &args["submission"]),
            _ => Err(Error::Invalid),
        }
    }
    fn complete(&mut self, id: &str, attempt_id: &str, submission: &Value) -> Result<Value> {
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
        let active = self.active().map(pin);
        let amendment = &submission["amendment"];
        if !amendment.is_null() {
            require(
                active.is_some() && active.as_ref() == attempt.body.get("active"),
                "stale-base",
            )?
        }
        let evidence=self.write(&fresh("evidence"),"evidence",json!({"attempt":attempt_ref,"commit":submission["commit"],"verdict":submission["verdict"],"data":submission["evidence"],"refs":submission["refs"]}));
        let mut result = if !amendment.is_null() {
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
        let mut outcome_body = json!({"attempt":attempt_ref,"commit":submission["commit"],"verdict":submission["verdict"],"evidence":evidence,"proposal":result["proposal"]});
        if let Some(dispatch) = body.get("dispatch") {
            outcome_body["dispatch"] = dispatch.clone()
        }
        let outcome = self.write(&fresh("outcome"), "outcome", outcome_body);
        body["state"] = json!(if passed { "completed" } else { "failed" });
        body["outcome"] = outcome.clone();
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
            self.write(run_id, "process-run", run);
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
