//! Managed execution. A run is one assignment to one worker for a pinned occurrence.
//! Transfer first consumes the attempt, then the reserved worker chooses its own call key.
use super::*;

pub(crate) const OPS: &[&str] = &[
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
pub(crate) const WORKER_OPS: &[&str] = &["claim", "heartbeat", "release", "handoff", "redeem"];

pub(crate) fn run_id(run: &str) -> String {
    format!("workflow/run/{run}")
}
pub(crate) fn slot_id(task: &str) -> String {
    format!("workflow/ownership/{task}")
}

pub(crate) fn parameters(name: &str) -> Value {
    let text = json!({"type":"string","minLength":1,"maxLength":200});
    let occurrence = json!({"type":"object","properties":{"id":text,"rev":{"type":"string","format":"uuid"},"scope":{"type":"string","format":"uri"}},"required":["id","rev"],"additionalProperties":false});
    let seconds = json!({"type":"integer","minimum":1,"maximum":3600});
    let mut fields = json!({"run":{"type":"string","format":"uuid"},"occurrence":occurrence});
    if name == "authorize-run" {
        fields["worker"] = text.clone();
        fields["submitter"] = text.clone();
    }
    if matches!(name, "claim" | "heartbeat" | "redeem" | "handoff") {
        fields["duration_seconds"] = seconds;
    }
    if matches!(name, "heartbeat" | "release" | "handoff") {
        fields["attempt_id"] = text.clone();
        fields["token"] = text.clone();
    }
    if name == "handoff" {
        fields["target_run"] = fields["run"].clone();
    }
    if matches!(name, "redeem" | "cancel-handoff") {
        fields["reservation_id"] = text;
    }
    fields
}
pub(crate) fn reply_schema(name: &str, pin: &Value) -> Value {
    let text = json!({"type":"string","minLength":1});
    let mut fields = json!({"head":pin});
    match name {
        "claim" | "redeem" => {
            fields["attempt"] = pin.clone();
            fields["run"] = pin.clone();
            fields["occurrence"] = pin.clone();
            fields["token"] = json!({"type":"string","minLength":43,"maxLength":43,"pattern":"^[a-zA-Z0-9_-]{43}$"});
        }
        "heartbeat" => fields["attempt_id"] = text.clone(),
        "handoff" => {
            fields["reservation"] = pin.clone();
            fields["target"] = text.clone();
        }
        "revoke-run" => fields["revoked"] = pin.clone(),
        _ => fields["ended"] = text.clone(),
    }
    if matches!(name, "claim" | "redeem" | "heartbeat" | "handoff") {
        fields["deadline"] = json!({"type":"string","format":"date-time"});
    }
    let mut required = fields
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    if name == "revoke-run" {
        required = vec!["revoked".to_string()];
        fields["ended"] = text;
    }
    json!({"type":"object","properties":fields,"required":required,"additionalProperties":false})
}
pub(crate) fn example(name: &str, case: &Value, pin: &Value) -> (Value, Value) {
    let mut input = parameters(name);
    let mut expected = json!({"work":pin["rev"]});
    for (key, v) in input.as_object_mut().unwrap() {
        *v = match key.as_str() {
            "run" => pin["rev"].clone(),
            "target_run" => case["id"].clone(),
            "worker" | "submitter" => json!("worker"),
            "attempt_id" => json!("attempt/00000000-0000-4000-8000-000000000005"),
            "reservation_id" => json!("reservation/00000000-0000-4000-8000-000000000006"),
            "duration_seconds" => json!(45),
            "token" => json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            "occurrence" => json!({"id":"work","rev":pin["rev"]}),
            _ => unreachable!(),
        };
    }
    let key = run_id(input["run"].as_str().unwrap());
    expected[&key] = if name == "authorize-run" {
        Value::Null
    } else {
        pin["rev"].clone()
    };
    if name != "authorize-run" {
        expected[slot_id("work")] = if name == "claim" {
            Value::Null
        } else {
            pin["rev"].clone()
        };
    }
    if let Some(id) = input["attempt_id"].as_str() {
        expected[id] = pin["rev"].clone();
    }
    if let Some(id) = input["target_run"].as_str() {
        expected[run_id(id)] = pin["rev"].clone();
    }
    let sample = json!({"id":key,"rev":pin["rev"]});
    (
        json!({"case":case,"expected":expected,"input":input}),
        if name == "authorize-run" {
            sample
        } else {
            let mut output = json!({"head":sample});
            let attempt =
                json!({"id":"attempt/00000000-0000-4000-8000-000000000005","rev":pin["rev"]});
            if matches!(name, "claim" | "redeem" | "heartbeat" | "handoff") {
                output["deadline"] = json!("2027-01-01T00:00:45Z");
            }
            match name {
                "claim" | "redeem" => {
                    output["attempt"] = attempt;
                    output["occurrence"] = input["occurrence"].clone();
                    output["run"] = sample;
                    output["token"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
                }
                "heartbeat" => output["attempt_id"] = attempt["id"].clone(),
                "handoff" => {
                    output["target"] = json!("recipient");
                    output["reservation"] = json!({"id":"reservation/00000000-0000-4000-8000-000000000006","rev":pin["rev"]});
                }
                "revoke-run" => output = json!({"revoked":sample}),
                _ => output["ended"] = attempt["id"].clone(),
            }
            output
        },
    )
}
pub(super) fn run(v: &Value) -> Result<String> {
    let key = string(v)?;
    flag(Uuid::parse_str(key).is_ok_and(|id| !id.is_nil() && id.to_string() == key))?;
    Ok(run_id(key))
}
pub(super) fn normalize(command: &GuardedCommand, name: &str) -> Result<Value> {
    let mut a = command.input.clone();
    commands::clean(&a)?;
    let fields = parameters(name);
    let map = a.as_object().ok_or(Error::Invalid)?;
    flag(
        map.keys()
            .eq(fields.as_object().ok_or(Error::Installation)?.keys()),
    )?;
    for (key, value) in map {
        flag(crate::casefile::conforms(&fields[key], value))?;
    }
    if let Some(seconds) = a.get("duration_seconds") {
        flag(seconds.as_i64().is_some_and(|n| (1..=3600).contains(&n)))?;
    }
    commands::normalize_pin(&mut a["occurrence"], (&command.case.address, None))?;
    let id = string(&a["occurrence"]["id"])?;
    let slot = slot_id(id);
    let grant = run(&a["run"])?;
    let mut required = BTreeSet::from([id.to_string(), grant.clone()]);
    if name != "authorize-run" {
        required.insert(slot.clone());
    }
    if name == "handoff" {
        required.insert(run(&a["target_run"])?);
        flag(required.len() == 4)?;
    }
    if let Some(attempt) = a.get("attempt_id") {
        required.insert(string(attempt)?.to_owned());
    }
    let expected = &command.expected;
    guards::exact_keys(expected, &required)?;
    flag(expected[id] == a["occurrence"]["rev"])?;
    for key in required {
        guards::observed(&expected[&key])?;
        if name == "authorize-run" && key == grant {
            flag(expected[&key].is_null())?;
        } else if name != "claim" || key != slot {
            flag(!expected[&key].is_null())?;
        }
    }
    if let Some(secret) = a.get("token") {
        let encoded = string(secret)?;
        flag(
            URL_SAFE_NO_PAD
                .decode(encoded)
                .is_ok_and(|proof| proof.len() == 32 && URL_SAFE_NO_PAD.encode(proof) == encoded),
        )?;
        a["token"] = json!(hash(encoded));
    }
    Ok(a)
}

impl Work<'_> {
    /// A non-consuming authorization check. Acceptance must repeat this under its own lock.
    pub(super) fn submission_authority(&self, attempt: &Resource, head: &Value) -> Result<Value> {
        let submitter = &self.session.principal;
        if !self.worker
            || self.session.provider.0.humans.contains(submitter)
            || attempt.body["submitter"] != *submitter
        {
            return Err(Error::Refused("submitter-required"));
        }
        let task = &attempt.body["occurrence"];
        let id = string(&task["id"])?;
        let current = self.head(&slot_id(id), "ownership")?;
        let lease = self
            .leases
            .get(id)
            .ok_or(Error::Guard("stale-acquisition"))?;
        let run = self.head(string(&attempt.body["run"]["id"])?, "run")?;
        require(
            current.body["attempt"] == pin(attempt)
                && current.body["state"] == "held"
                && *head == pin(current)
                && lease.attempt == attempt.id.id
                && lease.principal == attempt.body["worker"]
                && lease.deadline > self.now
                && pin(self.occurrence(id)?) == *task
                && run.body["state"] == "authorized"
                && pin(run) == attempt.body["run"]
                && run.body["submitter"] == *submitter
                && run.body["worker"] == lease.principal
                && run.body["occurrence"] == *task
                && attempt.body["generation"] == self.case.generation
                && run.body["generation"] == self.case.generation,
            "stale-acquisition",
        )?;
        Ok(
            json!({"attempt":attempt.id,"head":head,"occurrence":task,"generation":self.case.generation,"worker":lease.principal,"submitter":submitter,"run":pin(run),"deadline":lease.deadline}),
        )
    }
    fn assignment(&self, key: &Value, subject: &Value) -> Result<Value> {
        let id = run(key)?;
        let row = self.head(&id, "run")?;
        require(
            row.body["generation"] == self.case.generation
                && row.body["occurrence"] == *subject
                && row.body["state"] == "authorized",
            "run-ineligible",
        )?;
        Ok(row.body.clone())
    }
    pub(super) async fn ownership_role(
        &self,
        tx: &mut Tx<'_>,
        name: &str,
        a: &Value,
    ) -> Result<()> {
        let actor = &self.session.principal;
        let owner_op = !WORKER_OPS.contains(&name) && !matches!(name, "cancel-handoff" | "expire");
        if owner_op || matches!(name, "cancel-handoff" | "expire") && self.owner {
            if !self.owner {
                return Err(Error::Refused("owner-required"));
            }
        } else {
            if !self.worker || self.session.provider.0.humans.contains(actor) {
                return Err(Error::Refused("worker-required"));
            }
            let assignment = self.assignment(&a["run"], &a["occurrence"])?;
            if assignment["worker"] != *actor {
                return Err(Error::Refused("worker-required"));
            }
        }
        // A displaced worker may recover only its own already accepted reply.
        // All new admissions re-check the destination under the same lock.
        if matches!(name, "authorize-run" | "handoff" | "claim" | "redeem") {
            let enrolled = match name {
                "handoff" => self.assignment(&a["target_run"], &a["occurrence"])?,
                "authorize-run" => a.clone(),
                _ => self.assignment(&a["run"], &a["occurrence"])?,
            };
            for key in ["worker", "submitter"] {
                let principal = string(&enrolled[key])?;
                let configured = self
                    .session
                    .provider
                    .0
                    .credentials
                    .iter()
                    .any(|(n, _)| n == principal);
                let member: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT FROM bpim.workers WHERE case_id=$1 AND principal=$2)",
                )
                .bind(self.case.id.0.to_string())
                .bind(principal)
                .fetch_one(&mut **tx)
                .await?;
                if !configured || !member || self.session.provider.0.humans.contains(principal) {
                    return Err(Error::Refused("worker-required"));
                }
            }
        }
        Ok(())
    }
    fn end_event(&mut self, previous: &Value, state: &str, reason: &str) -> Value {
        let actor = &self.session.principal;
        self.write(&fresh("fence"),"fence",json!({"previous":previous,"generation":self.case.generation,"status":state,"reason":reason,"principal":actor,"at":self.now}))
    }
    pub(super) fn transition(&mut self, name: &str, args: &Value) -> Result<Value> {
        let id = string(&args["occurrence"]["id"])?;
        let task = self.occurrence(id)?.clone();
        require(pin(&task) == args["occurrence"], "stale-head")?;
        let key = run(&args["run"])?;
        let slot = slot_id(id);
        let current = self.heads.get(&slot).cloned();
        if name == "authorize-run" {
            require(!self.heads.contains_key(&key), "run-conflict")?;
            require(task.body["state"] == "open", "occurrence-closed")?;
            let mut grant = json!({"worker":args["worker"],"submitter":args["submitter"],"occurrence":task.id,"generation":self.case.generation,"owner":self.session.principal,"state":"authorized"});
            if let Some(intent) = self.effect_intent(&task, args)? {
                grant["intent"] = intent;
            }
            return Ok(self.write(&key, "run", grant));
        }
        let assignment = self.assignment(&args["run"], &args["occurrence"])?;
        let mut grant = pin(self.head(&key, "run")?);
        let lease = self.leases.get(id).cloned();
        if name == "revoke-run" {
            let mut disabled = assignment.clone();
            disabled["state"] = json!("revoked");
            disabled["revoker"] = json!(self.session.principal);
            let revoked = self.write(&key, "run", disabled);
            let mut reply = json!({"revoked":revoked});
            if let Some(row) = &current
                && row.body["run"] == grant
                && matches!(row.body["state"].as_str(), Some("held" | "reserved"))
            {
                let mut state = row.body.clone();
                state["state"] = json!("revoked");
                state["end"] = self.end_event(&pin(row), "revoked", name);
                reply["ended"] = state["identity"].clone();
                reply["head"] = self.write(&slot, "ownership", state);
            }
            return Ok(reply);
        }
        if name == "claim" {
            require(self.eligible(&task), "not-ready")?;
            let mut prior = Value::Null;
            if current.is_none()
                && let Some(native) = &lease
            {
                let historical = pin(self.head(&native.attempt, "attempt")?);
                prior = self.end_event(&historical, "expired", "native-cutover");
            }
            if let Some(row) = current {
                prior = pin(&row);
                if matches!(row.body["state"].as_str(), Some("held" | "reserved")) {
                    require(
                        row.body["generation"]
                            .as_i64()
                            .is_some_and(|generation| generation < i64::from(self.case.generation))
                            && lease.is_none()
                            || lease.as_ref().is_some_and(|l| l.deadline <= self.now),
                        "not-ready",
                    )?;
                    prior = self.end_event(&prior, "expired", name);
                }
            }
            return self.acquire(args, &assignment, &grant, &prior);
        }
        let row = current.ok_or(Error::Guard("stale-acquisition"))?;
        let live = lease.ok_or(Error::Guard("stale-acquisition"))?;
        require(
            row.body["run"] == grant
                && row.body["identity"] == live.attempt
                && row.body["occurrence"] == args["occurrence"]
                && row.body["generation"] == self.case.generation
                && live.principal == assignment["worker"],
            "stale-acquisition",
        )?;
        let mut state = row.body.clone();
        if name == "expire" {
            require(live.deadline <= self.now, "lease-live")?;
        } else {
            require(live.deadline > self.now, "stale-acquisition")?;
            if matches!(name, "cancel-handoff" | "redeem") {
                require(
                    state["state"] == "reserved" && args["reservation_id"] == live.attempt,
                    "stale-reservation",
                )?;
            } else {
                require(
                    state["state"] == "held"
                        && live.attempt == args["attempt_id"]
                        && proof_matches(&json!(live.proof), &args["token"]),
                    "stale-acquisition",
                )?;
            }
        }
        let mut reply = json!({"ended":live.attempt});
        let previous = pin(&row);
        match name {
            "heartbeat" => {
                let deadline = execution::extend(live.deadline, args)?;
                state["deadline"] = json!(deadline);
                reply = json!({"attempt_id":live.attempt,"deadline":deadline});
            }
            "handoff" => {
                let target = self.assignment(&args["target_run"], &args["occurrence"])?;
                require(target["worker"] != assignment["worker"], "wrong-recipient")?;
                grant = pin(self.head(&run(&args["target_run"])?, "run")?);
                let until = execution::extend(self.now, args)?;
                let fence = self.end_event(&previous, "transferred", name);
                let reservation=self.write(&fresh("reservation"),"reservation",json!({"from":previous,"fence":fence,"by":self.session.principal,"run":grant,"recipient":target["worker"],"prior_attempt":state["identity"],"occurrence":task.id,"generation":self.case.generation,"deadline":until}));
                state = json!({"state":"reserved","identity":reservation["id"],"run":grant,"worker":target["worker"],"occurrence":task.id,"generation":self.case.generation,"deadline":until,"reservation":reservation});
                reply =
                    json!({"reservation":reservation,"deadline":until,"target":target["worker"]});
            }
            "redeem" => {
                require(
                    task.body["state"] == "open" && !self.blocked(&task),
                    "not-ready",
                )?;
                self.check_plan(&task.body["plan"])?;
                self.leases.remove(id);
                let end = self.end_event(&previous, "redeemed", name);
                return self.acquire(args, &assignment, &grant, &end);
            }
            "cancel-handoff" | "release" | "expire" => {
                state["state"] = json!(match name {
                    "expire" => "expired",
                    "release" => "released",
                    _ => "cancelled",
                });
                state["end"] = self.end_event(&previous, string(&state["state"])?, name);
            }
            _ => return Err(Error::Missing),
        }
        state["previous"] = previous;
        state["actor"] = json!(self.session.principal);
        reply["head"] = self.write(&slot, "ownership", state);
        Ok(reply)
    }
    fn acquire(
        &mut self,
        args: &Value,
        assignment: &Value,
        grant: &Value,
        previous: &Value,
    ) -> Result<Value> {
        let mut reply = self.claim(args)?;
        let snapshot = self.writes.last_mut().ok_or(Error::Installation)?;
        require(
            pin(snapshot) == reply["attempt"] && snapshot.kind == "bpim/attempt",
            "stale-acquisition",
        )?;
        snapshot.body["actor"] = json!(self.session.principal);
        snapshot.body["submitter"] = assignment["submitter"].clone();
        snapshot.body["run"] = grant.clone();
        snapshot.body["grant"] = json!(assignment);
        snapshot.body["case_id"] = json!(self.case.id);
        snapshot.body["scope"] = json!(self.case.address);
        if snapshot.body.get("role").is_none() {
            snapshot.body["role"] = json!("worker");
        }
        snapshot.body["generation"] = json!(self.case.generation);
        snapshot.body["previous"] = previous.clone();
        let lease = json!({"state":"held","worker":self.session.principal,"submitter":assignment["submitter"],"run":grant,"occurrence":args["occurrence"],"generation":self.case.generation,"attempt":reply["attempt"],"identity":reply["attempt"]["id"],"deadline":reply["deadline"],"previous":previous});
        reply["head"] = self.write(
            &slot_id(string(&args["occurrence"]["id"])?),
            "ownership",
            lease,
        );
        reply["run"] = grant.clone();
        reply["occurrence"] = args["occurrence"].clone();
        Ok(reply)
    }
}
