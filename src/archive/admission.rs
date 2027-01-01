//! Managed-only checks on decoded history, before staging any installation rows.
//! A valid transport proves who exported the bytes. Relationships still have
//! to follow from their exact historical revisions and operation receipts.
use super::*;
use std::collections::BTreeMap;

struct CutIndex<'a> {
    rows: BTreeMap<(&'a str, &'a str), &'a Value>,
    heads: BTreeMap<&'a str, &'a Value>,
    replies: BTreeMap<(&'a str, &'a str), &'a Value>,
    scope: &'a Value,
}
fn key(pin: &Value) -> Result<(&str, &str)> {
    Ok((string(&pin["id"])?, string(&pin["rev"])?))
}
impl<'a> CutIndex<'a> {
    fn get(&self, p: &Value, kind: &str) -> Result<&'a Value> {
        let r = self.rows.get(&key(p)?).ok_or(Error::Invalid)?;
        guard(r["kind"] == format!("bpim/{kind}") && r["scope"] == self.scope["scope"])?;
        Ok(&r["body"])
    }
    fn resource(&self, id: &Value, kind: &str) -> Result<&'a Value> {
        let p = self.heads.get(string(id)?).ok_or(Error::Invalid)?;
        self.get(p, kind)
    }
    fn receipt(&self, p: &Value) -> Result<&'a Value> {
        self.replies.get(&key(p)?).copied().ok_or(Error::Invalid)
    }
    fn ownership(&self, receipt: &Value) -> Result<()> {
        let args = &receipt["args"];
        let result = &receipt["result"];
        let handoff = receipt["operation"] == "handoff";
        let head = self.get(&result["head"], "ownership")?;
        let grant_pin = if handoff {
            &self.get(&head["previous"], "ownership")?["run"]
        } else {
            &result["run"]
        };
        let grant = self.get(grant_pin, "run")?;
        guard(grant_pin["id"] == format!("workflow/run/{}", string(&args["run"])?))?;
        let actor = &receipt["principal"];
        let occurrence = &args["occurrence"];
        self.get(occurrence, "occurrence")?;
        let expected = &args["_casefile"]["identity"]["expected"];
        guard(
            expected[string(&occurrence["id"])?] == occurrence["rev"]
                && expected[string(&grant_pin["id"])?] == grant_pin["rev"],
        )?;
        guard(grant["state"] == "authorized")?;
        guard(grant["occurrence"] == *occurrence)?;
        guard(grant["generation"] == self.scope["generation"])?;
        guard(grant["worker"] == *actor)?;
        guard(
            head["generation"] == self.scope["generation"]
                && head["deadline"] == result["deadline"],
        )?;
        if receipt["operation"] == "handoff" {
            let target = self.get(&head["run"], "run")?;
            guard(head["run"]["id"] == format!("workflow/run/{}", string(&args["target_run"])?))?;
            guard(
                expected[string(&head["run"]["id"])?] == head["run"]["rev"]
                    && expected[string(&result["head"]["id"])?] == head["previous"]["rev"],
            )?;
            let reservation = self.get(&result["reservation"], "reservation")?;
            let previous = self.get(&reservation["from"], "ownership")?;
            let fence = self.get(&reservation["fence"], "fence")?;
            guard(
                target["state"] == "authorized"
                    && target["generation"] == self.scope["generation"]
                    && target["occurrence"] == *occurrence
                    && target["worker"] == result["target"]
                    && result["target"] != *actor
                    && reservation["recipient"] == result["target"]
                    && reservation["by"] == *actor
                    && reservation["prior_attempt"] == args["attempt_id"]
                    && reservation["run"] == head["run"]
                    && reservation["occurrence"] == *occurrence
                    && reservation["generation"] == self.scope["generation"]
                    && reservation["deadline"] == result["deadline"]
                    && previous["state"] == "held"
                    && previous["worker"] == *actor
                    && previous["identity"] == args["attempt_id"]
                    && previous["run"] == *grant_pin
                    && previous["attempt"]["id"] == args["attempt_id"]
                    && fence["previous"] == reservation["from"]
                    && fence["principal"] == *actor
                    && fence["reason"] == "handoff"
                    && fence["status"] == "transferred"
                    && head["state"] == "reserved"
                    && head["identity"] == result["reservation"]["id"]
                    && head["reservation"] == result["reservation"]
                    && head["worker"] == result["target"]
                    && head["previous"] == reservation["from"],
            )?;
        } else {
            let attempt = self.get(&result["attempt"], "attempt")?;
            guard(
                attempt["grant"] == *grant
                    && attempt["actor"] == *actor
                    && attempt["run"] == *grant_pin
                    && attempt["submitter"] == grant["submitter"]
                    && attempt["case_id"] == self.scope["id"]
                    && attempt["scope"] == self.scope["address"]
                    && result["occurrence"] == *occurrence
                    && head["attempt"] == result["attempt"]
                    && head["identity"] == result["attempt"]["id"]
                    && head["state"] == "held"
                    && head["worker"] == *actor
                    && head["run"] == *grant_pin
                    && head["occurrence"] == *occurrence
                    && head["previous"] == attempt["previous"],
            )?;
            if receipt["operation"] == "redeem" {
                let event = self.get(&attempt["previous"], "fence")?;
                let held = self.get(&event["previous"], "ownership")?;
                guard(
                    event["reason"] == "redeem"
                        && event["status"] == "redeemed"
                        && event["principal"] == *actor
                        && held["state"] == "reserved"
                        && held["identity"] == args["reservation_id"]
                        && held["run"] == *grant_pin
                        && held["worker"] == *actor,
                )?;
            }
        }
        Ok(())
    }
    fn observation(&self, outcome: &Value) -> Result<()> {
        let observed = self.get(&outcome["submission"], "submission")?;
        let body = &observed["submission"];
        let authority = self.get(&body["grant"], "observer-grant")?;
        let answer = self.get(&body["decision"], "human-answer")?;
        let mut packet = authority["projection"].clone();
        packet["grant"] = body["grant"].clone();
        packet["digest"] = json!(digest(packet.to_string().as_bytes()));
        guard(
            *body == packet
                && answer["actor"] == body["actor"]
                && answer["context"] == body["context"]
                && answer["choice"] == body["outputs"]["choice"]
                && outcome["attempt"] == body["grant"]
                && outcome["decision"] == body["decision"]
                && outcome["digest"] == body["digest"],
        )?;
        let human = self.receipt(&body["decision"])?;
        let enrollment = self.receipt(&body["grant"])?;
        guard(
            human["operation"] == "answer-request"
                && human["principal"] == body["actor"]
                && human["args"]["choice"] == answer["choice"]
                && enrollment["operation"] == "claim-observer"
                && enrollment["principal"] == body["actor"]
                && enrollment["result"]["result"] == packet,
        )
    }

    fn process(&self, record: &Value) -> Result<()> {
        let run = &record["body"];
        let caller = self.resource(&run["invocation"], "invocation")?;
        guard(
            caller["run"]["id"] == record["id"]
                && caller["template"] == run["template"]
                && caller["plan"] == run["plan"],
        )?;
        let edition = self.get(&caller["definition"], "workflow-definition")?;
        let graph = &run["context"];
        if graph.is_null() {
            return Ok(());
        }
        guard(
            graph["definition"] == caller["definition"]
                && graph["invocation"] == run["invocation"]
                && graph["run"] == record["id"]
                && graph["digest"] == edition["digest"]
                && graph["mount"] == edition["source_id"]
                && graph["selector"] == caller["selector"]
                && graph["generation"] == self.scope["generation"]
                && graph["case"] == self.scope["id"]
                && graph["origin"] == self.scope["address"],
        )?;
        let formula = self.get(&run["plan"], "plan")?;
        guard(list(&formula["formula_pins"])?.contains(&graph["definition"]))?;
        if !graph["plan_pin"].is_null() {
            let source = self.get(&graph["plan_pin"], "workflow-definition")?;
            guard(
                graph["plan_digest"] == source["digest"]
                    && graph["plan_mount"] == source["source_id"],
            )?;
        }
        let steps = run["steps"].as_object().ok_or(Error::Invalid)?;
        for (name, step) in steps {
            let work = self.get(&step["occurrence"], "occurrence")?;
            let start = &caller["steps"][name];
            let dispatch = &work["dispatch"];
            guard(
                start["occurrence"]["id"] == step["occurrence"]["id"]
                    && start["input"] == step["input"]
                    && work["plan"] == run["plan"]
                    && dispatch["step"] == *name
                    && dispatch["invocation"] == caller["invocation"]
                    && dispatch["run"] == record["id"]
                    && dispatch["definition"] == graph["definition"]
                    && dispatch["digest"] == edition["digest"]
                    && dispatch["selector"] == graph["selector"]
                    && dispatch["parent_link"] == caller["parent_link"]
                    && dispatch["consumer_subject"] == graph["consumer_subject"],
            )?;
            for edge in list(&work["dependencies"])? {
                let dependency = self.get(edge, "dependency")?;
                guard(
                    dependency["dependent"] == step["occurrence"]["id"]
                        && (dependency["invocation"].is_null()
                            || dependency["invocation"] == run["invocation"]
                                && steps
                                    .values()
                                    .any(|t| t["occurrence"]["id"] == dependency["prerequisite"])),
                )?;
            }
            let attempts = list(&step["attempts"])?;
            for accepted in attempts {
                let outcome = self.get(&accepted["outcome"], "outcome")?;
                guard(
                    accepted["attempt"] == outcome["attempt"]
                        && accepted["submission"] == outcome["submission"]
                        && accepted["verdict"] == outcome["verdict"]
                        && accepted["digest"] == outcome["digest"],
                )?;
                if !outcome["decision"].is_null() {
                    self.observation(outcome)?;
                } else {
                    guard(
                        outcome["occurrence"]["id"] == step["occurrence"]["id"]
                            && outcome["dispatch"]["run"] == record["id"]
                            && outcome["dispatch"]["step"] == *name,
                    )?;
                }
            }
            if !step["outcome"].is_null() {
                guard(
                    attempts
                        .last()
                        .is_some_and(|t| t["outcome"] == step["outcome"])
                        && work["outcome"] == step["outcome"],
                )?;
            }
        }
        for (field, output) in run["outputs"].as_object().ok_or(Error::Invalid)? {
            let task = &steps
                .get(string(&output["producer"]["step"])?)
                .ok_or(Error::Invalid)?;
            let last = self.get(&task["outcome"], "outcome")?;
            let submission = self.get(&output["submission"], "submission")?;
            guard(
                last["submission"] == output["submission"]
                    && last["verdict"] == "passed"
                    && last["attempt"] == output["attempt"]
                    && output["digest"] == last["digest"]
                    && output["value"] == submission["projected"][field]
                    && output["producer"] == submission["dispatch"],
            )?;
        }
        Ok(())
    }

    fn binding(&self, row: &Value) -> Result<()> {
        let start = &row["body"];
        let origin = &start["parent"];
        let original = self.get(&origin["parent"], "invocation")?;
        let child = self.get(&start["child"]["invocation"], "invocation")?;
        let owner = self.get(&origin["owner"], "occurrence")?;
        let attempt = self.get(&origin["attempt"], "attempt")?;
        let plan = self.get(&origin["plan"], "plan")?;
        let hook = &plan["child_hooks"][string(&origin["hook"])?];
        let intent = self.receipt(&json!({"id":row["id"],"rev":row["rev"]}))?;
        let a = &intent["args"];
        guard(
            intent["operation"] == "start-child"
                && intent["principal"] == start["actor"]
                && origin["id"] == row["id"]
                && origin["actor"] == intent["principal"]
                && origin["parent"] == a["parent"]
                && origin["owner"] == a["occurrence"]
                && origin["plan"] == a["plan"]
                && origin["subject"] == a["subject"]
                && origin["cycle"] == a["cycle"]
                && origin["input_digest"] == digest(a["bindings"].to_string().as_bytes())
                && origin["attempt"] == a["attempt"]
                && owner["dispatch"]["invocation"] == origin["parent"]["id"]
                && original["steps"][string(&hook["step"])?]["occurrence"] == origin["owner"]
                && attempt["occurrence"] == origin["owner"]
                && attempt["run"] == start["run"]
                && start["run"] == a["run"]
                && start["head"] == a["head"]
                && child["parent_link"] == *origin
                && child["definition"] == hook["child"]
                && child["run"] == start["child"]["run"]
                && hook["digest"] == start["digest"]
                && hook["subject"] == origin["subject"]
                && start["receipt"]["callId"] == a["_casefile"]["call"],
        )?;
        Ok(())
    }

    fn continuation(&self, link: &Value) -> Result<()> {
        let q = self.get(&link["request"], "proposal")?;
        let decision = self.get(&link["decision"], "decision")?;
        let held = self.get(&link["held_outcome"], "outcome")?;
        let original = self.get(&link["held_run"], "process-run")?;
        let context = &q["continuation"];
        let binding = self.get(&context["binding"], "child-start")?;
        guard(
            q["state"] == "pending"
                && q["generation"] == self.scope["generation"]
                && link["context"] == *context
                && link["subject"] == q["subject"]
                && decision["principal"] == context["reviewer"]
                && decision["proposal"] == link["request"]
                && decision["subject"] == q["subject"]
                && held["submission"] == context["submission"]
                && held["attempt"] == context["attempt"]
                && held["evidence"] == context["evidence"]
                && held["verdict"] == "failed"
                && original["state"] == "exhausted"
                && binding["parent"] == context["parent"]
                && original["invocation"] == context["child"]["id"]
                && binding["child"]["invocation"] == context["child"],
        )?;
        if link["choice"] == "continue" {
            let caller = self.get(&link["child"]["invocation"], "invocation")?;
            let auth = &caller["parent_link"]["release"];
            guard(
                decision["decision"] == "approve"
                    && auth["decision"] == link["decision"]
                    && auth["request"] == link["request"]
                    && auth["remaining"] == context["remaining"]
                    && auth["subject"] == link["subject"]
                    && auth["original"] == link["held_run"]
                    && caller["run"] == link["child"]["run"]
                    && caller["definition"] == context["definition"]
                    && link["child"]["invocation"] != context["child"],
            )?;
        } else {
            guard(
                link["choice"] == "stop"
                    && link["child"].is_null()
                    && decision["decision"] == "reject",
            )?;
        }
        Ok(())
    }
}

pub(super) fn validate(data: &Value) -> Result<()> {
    if !list(&data["receipts"])?
        .iter()
        .any(|r| r["operation"] == "enroll")
    {
        return Ok(());
    }
    let mut index = CutIndex {
        scope: &data["case"],
        rows: BTreeMap::new(),
        heads: BTreeMap::new(),
        replies: BTreeMap::new(),
    };
    for row in list(&data["revisions"])? {
        guard(index.rows.insert(key(row)?, row).is_none())?;
    }
    for row in list(&data["heads"])? {
        guard(index.heads.insert(string(&row["id"])?, row).is_none())?;
    }
    let mut calls = BTreeSet::new();
    let mut transactions = BTreeSet::new();
    for r in list(&data["receipts"])? {
        let meta = &r["args"]["_casefile"];
        if meta.is_null() {
            continue;
        }
        if matches!(
            r["operation"].as_str(),
            Some("claim" | "redeem" | "handoff")
        ) {
            index.ownership(r)?;
        }
        let identity = &meta["identity"];
        guard(
            identity["id"] == data["case"]["id"]
                && identity["scope"] == data["case"]["address"]
                && identity["actor"] == r["principal"]
                && identity["operation"] == r["operation"]
                && identity["generation"] == r["generation"]
                && identity["generation"] == data["case"]["generation"]
                && identity["key"] == r["key"]
                && meta["call"] == meta["reply"]["callId"]
                && meta["transaction"] == meta["reply"]["transaction"]
                && calls.insert(string(&meta["call"])?)
                && transactions.insert(string(&meta["transaction"])?),
        )?;
        for name in ["binding", "decision", "submission", "outcome", "receipt"] {
            let reference = &r["result"][name];
            if reference["rev"].is_string() {
                guard(
                    index.rows.contains_key(&key(reference)?)
                        && index.replies.insert(key(reference)?, r).is_none(),
                )?;
            }
        }
        if r["operation"] == "answer-request" || r["operation"] == "claim-observer" {
            let target = &r["result"]["state"][if r["operation"] == "answer-request" {
                "decision"
            } else {
                "grant"
            }];
            guard(index.replies.insert(key(target)?, r).is_none())?;
        }
    }
    for r in index.rows.values() {
        match string(&r["kind"])? {
            "bpim/process-run" => index.process(r)?,
            "bpim/child-start" => index.binding(r)?,
            "bpim/child-continuation" => index.continuation(&r["body"])?,
            _ => {}
        }
    }
    Ok(())
}
