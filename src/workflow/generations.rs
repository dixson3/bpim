//! A closure cycle belongs to one occurrence, independently of installation generations.
//! The case transaction serializes plan approval, hook settlement, answers and closure.
use super::*;
pub(crate) mod proof;
pub(crate) mod read;
pub(crate) const WRITES: &[&str] = &[
    "enable-guard",
    "seal-guard",
    "answer-request",
    "claim-observer",
    "submit-observer",
    "close-occurrence",
    "reopen-occurrence",
];
pub(crate) const HUMAN: &[&str] = &["answer-request", "claim-observer", "submit-observer"];
pub(crate) fn guard_id(subject: &str) -> String {
    format!("workflow/guard/{subject}")
}
pub(crate) fn parameters(name: &str, pin: &Value) -> Value {
    if name == "enable-guard" {
        return json!({"owner":pin,"dependent":pin});
    }
    let mut fields = json!({"guard":pin,"cycle":{"type":"integer","minimum":0}});
    if HUMAN.contains(&name) {
        fields["request"] = pin.clone();
    }
    match name {
        "seal-guard" | "reopen-occurrence" => fields["plan"] = pin.clone(),
        "answer-request" => fields["choice"] = json!({"enum":["approve","reject"]}),
        "claim-observer" => fields["decision"] = pin.clone(),
        "submit-observer" => {
            fields["grant"] = pin.clone();
            let choice = json!({"enum":["approve","reject"]});
            let outputs = json!({"oneOf":[
                {"type":"object","required":["choice"],"properties":{"choice":choice},"additionalProperties":false},
                {"type":"object","required":["choice","actor","request","subject"],"properties":{"choice":choice,"actor":{"type":"string"},"subject":{"type":"string","pattern":"^[0-9a-f]{64}$"},"request":{"type":"string"}},"additionalProperties":false}
            ]});
            fields["result"] = json!({"type":"object","required":["context","decision","actor","outputs","grant","digest"],"additionalProperties":false,"properties":{"context":{"type":"object"},"decision":pin,"actor":{"type":"string"},"outputs":outputs,"grant":pin,"digest":{"type":"string","pattern":"^[a-f0-9]{64}$"}}});
        }
        _ => {}
    }
    fields
}
pub(crate) fn example(op: &str, case: &Value, reference: &Value) -> (Value, Value) {
    let r = &reference["rev"];
    let guard = guard_id("work");
    let mut input = parameters(op, reference);
    let mut expected = json!({(&guard):r});
    for (name, item) in input.as_object_mut().unwrap() {
        *item = match name.as_str() {
            "cycle" => json!(1),
            "result" => {
                json!({"decision":{"id":"decision","rev":r},"grant":{"id":"grant","rev":r},"outputs":{"choice":"approve"},"actor":"reviewer","context":{"occurrence":{"id":"task","rev":r},"run":{"id":"run","rev":r}},"digest":"f".repeat(64)})
            }
            "choice" => json!("approve"),
            "guard" => json!({"id":guard,"rev":r}),
            _ => json!({"id":name,"rev":r}),
        };
    }
    if op == "enable-guard" {
        expected = json!({(&guard):null,"owner":r,"dependent":r});
    }
    if input.get("plan").is_some() {
        expected[ACTIVE] = r.clone();
    }
    if op == "submit-observer" {
        expected["task"] = r.clone();
        expected["run"] = r.clone();
    }
    if matches!(op, "close-occurrence" | "reopen-occurrence") {
        expected["work"] = r.clone();
        expected["other"] = r.clone();
    }
    (
        json!({"case":case,"expected":expected,"input":input}),
        json!({"guard":{"id":guard,"rev":r}}),
    )
}
pub(super) fn normalize(op: &str, cmd: &GuardedCommand) -> Result<Value> {
    let mut input = cmd.input.clone();
    commands::clean(&input)?;
    let fields = parameters(op, &json!({}));
    guards::exact_keys(
        &input,
        &fields
            .as_object()
            .ok_or(Error::Invalid)?
            .keys()
            .cloned()
            .collect(),
    )?;
    for key in [
        "owner",
        "dependent",
        "guard",
        "plan",
        "request",
        "decision",
        "grant",
    ] {
        if let Some(p) = input.get_mut(key) {
            if let Some(scope) = p.as_object_mut().and_then(|m| m.remove("scope")) {
                flag(scope == cmd.case.address)?;
            }
            guards::exact_keys(p, &BTreeSet::from(["id".into(), "rev".into()]))?;
            validate_id(string(&p["id"])?)?;
            let _: Uuid = typed(p["rev"].clone())?;
        }
    }
    let mut expected = json!({});
    if op == "enable-guard" {
        let owner = string(&input["owner"]["id"])?;
        let dependent = string(&input["dependent"]["id"])?;
        flag(owner != dependent)?;
        expected[guard_id(owner)] = Value::Null;
        expected[owner] = input["owner"]["rev"].clone();
        expected[dependent] = input["dependent"]["rev"].clone();
    } else {
        flag(input["cycle"].is_u64())?;
        let key = string(&input["guard"]["id"])?;
        flag(key.starts_with("workflow/guard/"))?;
        expected[key] = input["guard"]["rev"].clone();
        if input.get("plan").is_some() {
            guards::observed(&cmd.expected[ACTIVE])?;
            flag(!cmd.expected[ACTIVE].is_null())?;
            expected[ACTIVE] = cmd.expected[ACTIVE].clone();
        }
    }
    if matches!(op, "close-occurrence" | "reopen-occurrence") {
        // Both affected heads are part of the conditional journal write.
        let observed = cmd.expected.as_object().ok_or(Error::Invalid)?;
        for (key, rev) in observed {
            validate_id(key)?;
            guards::observed(rev)?;
            flag(!rev.is_null())?;
            if key != ACTIVE && !key.starts_with("workflow/guard/") {
                expected[key] = rev.clone();
            }
        }
        flag(observed.len() == if op == "reopen-occurrence" { 4 } else { 3 })?;
    }
    if op == "submit-observer" {
        for field in ["occurrence", "run"] {
            let reference = &input["result"]["context"][field];
            let key = string(&reference["id"])?;
            guards::observed(&reference["rev"])?;
            expected[key] = reference["rev"].clone();
        }
    }
    flag(expected == cmd.expected)?;
    Ok(input)
}
impl Work<'_> {
    pub(super) fn generation_role(&self, name: &str, a: &Value) -> Result<()> {
        if !HUMAN.contains(&name) {
            return self.authorize(name, a);
        }
        let who = &self.session.principal;
        let frozen = self.pinned(&a["guard"], "owner-guard")?;
        let live = self.head(&frozen.id.id, "owner-guard")?;
        if self.owner
            || self.worker
            || !self.session.provider.0.humans.contains(who)
            || frozen.body["reviewer"] != *who
            || live.body["reviewer"] != *who
            || frozen.body["request"] != a["request"]
        {
            return Err(Error::Refused("observer-required"));
        }
        require(
            live.body["cycle"] == a["cycle"]
                && frozen.body["cycle"] == a["cycle"]
                && live.body["binding"] == frozen.body["binding"],
            "stale-subject",
        )
    }
    fn hold(&mut self, reference: &Value, label: &str) -> Result<Value> {
        let row = self.occurrence(string(&reference["id"])?)?;
        require(
            pin(row) == *reference
                && row.body["state"] == "open"
                && row.body.get("dispatch").is_none()
                && row.body.get("gate").is_none()
                && !self.leases.contains_key(&row.id.id)
                && !self.heads.values().any(|r| {
                    matches!(r.kind.as_str(), "bpim/attempt" | "bpim/run")
                        && r.body["occurrence"]["id"] == row.id.id
                }),
            "guard-conflict",
        )?;
        let mut body = row.body.clone();
        body["state"] = json!(label);
        Ok(body)
    }
    fn enable(&mut self, a: &Value) -> Result<Value> {
        let owner = string(&a["owner"]["id"])?;
        let child = string(&a["dependent"]["id"])?;
        let key = guard_id(owner);
        let mut parent = self.hold(&a["owner"], "guarded")?;
        let mut dependent = self.hold(&a["dependent"], "waiting")?;
        require(
            !self.blocked(self.occurrence(owner)?)
                && array(&dependent["dependencies"])?.iter().any(|p| {
                    self.pinned(p, "dependency").is_ok_and(|r| {
                        r.body["prerequisite"] == owner && r.body["dependent"] == child
                    })
                }),
            "guard-conflict",
        )?;
        parent["gate"] = json!(key);
        dependent["guard_parent"] = json!(key);
        let owner_ref = self.write(owner, "occurrence", parent);
        let dependent_ref = self.write(child, "occurrence", dependent);
        Ok(
            json!({"cycle":0,"state":"enabled","owner":owner_ref,"dependent":dependent_ref,"created_by":self.session.principal,"generation":self.case.generation}),
        )
    }
    fn move_subjects(&mut self, g: &mut Value, close: bool) -> Result<()> {
        for (field, open, closed) in [
            ("owner", "guarded", "completed"),
            ("dependent", "waiting", "open"),
        ] {
            let id = string(&g[field]["id"])?.to_owned();
            let row = self.occurrence(&id)?;
            require(
                pin(row) == g[field]
                    && row.body["state"] == if close { open } else { closed }
                    && !self.leases.contains_key(&id),
                "guard-conflict",
            )?;
            let mut body = row.body.clone();
            body["state"] = json!(if close { closed } else { open });
            body["cycle"] = g["cycle"].clone();
            body["plan"] = g["plan"].clone();
            if close && field == "owner" {
                body["closure"] = g["closure"].clone();
            } else {
                body.as_object_mut()
                    .ok_or(Error::Installation)?
                    .remove("closure");
            }
            g[field] = self.write(&id, "occurrence", body);
        }
        Ok(())
    }
    fn seal_cycle(&mut self, previous: &Value, plan: &Value, reopen: bool) -> Result<Value> {
        require(
            previous["state"] == if reopen { "closed" } else { "enabled" }
                && previous["plan"] != *plan,
            "guard-conflict",
        )?;
        let live = self.active().ok_or(Error::Guard("plan-not-active"))?;
        require(live.body["plan"] == *plan, "plan-not-active")?;
        let revision = self.pinned(plan, "plan")?;
        let policy = revision.body["closure"].clone();
        guards::exact_keys(
            &policy,
            &BTreeSet::from(["review".into(), "approval".into(), "reviewer".into()]),
        )?;
        let reviewer = string(&policy["reviewer"])?;
        require(
            self.eligible_humans
                .as_ref()
                .is_some_and(|p| p.contains(reviewer))
                && reviewer != self.session.principal,
            "observer-required",
        )?;
        let cycle = previous["cycle"]
            .as_u64()
            .ok_or(Error::Installation)?
            .checked_add(1)
            .ok_or(Error::Invalid)?;
        let mut g = json!({"owner":previous["owner"],"dependent":previous["dependent"],"state":"sealed","plan":plan,"active":pin(live),"cycle":cycle,"generation":self.case.generation,"reviewer":reviewer,"choices":["approve","reject"],"sealed_by":self.session.principal});
        let shared =
            revision.body["mounted_plan"]["format"] == definitions::portable::CASEFILE_PLAN;
        let mut binding = json!({"case":self.case.id,"generation":self.case.generation,"cycle":cycle,"owner":previous["owner"]["id"],"dependent":previous["dependent"]["id"],"plan":plan,"active":pin(live),"policy":policy,"digest":hash(&revision.body.to_string())});
        if shared {
            self.check_casefile_plan(&revision.body)?;
            let source = self.pinned(&revision.body["plan_pin"], "workflow-definition")?;
            let link = &source.body["graph"]["dependency"];
            require(
                link["owner"] == binding["owner"]
                    && link["dependent"] == binding["dependent"]
                    && policy["review"] == policy["approval"],
                "guard-conflict",
            )?;
            binding["plan_pin"] = revision.body["plan_pin"].clone();
            binding["consumer_subject"] = source.body["digest"].clone();
            binding["hook_bindings"] = revision.body["hook_bindings"].clone();
            g["consumer_subject"] = source.body["digest"].clone();
        } else {
            require(policy["review"] != policy["approval"], "guard-conflict")?;
        }
        g["binding"] = binding.clone();
        g["subject"] = json!(hash(&binding.to_string()));
        if reopen {
            self.move_subjects(&mut g, false)?;
        }
        for label in ["review", "approval"] {
            let definition = &policy[label];
            let edition = self.pinned(definition, "workflow-definition")?;
            if shared {
                let binding = &binding["hook_bindings"][label];
                require(binding["definition"] == *definition, "guard-conflict")?;
                let selected = definitions::portable::select_process(
                    &edition.body,
                    string(&binding["selector"])?,
                )?;
                let provenance = &selected["provenance"];
                let task = &provenance["nodes"][string(&selected["steps"][0]["id"])?];
                let outputs = &provenance["nodes"][string(&provenance["end"])?]["outputs"];
                // A declared subject must be required. Without a process parameter,
                // only a typed producer or the policy-bound observer can carry it.
                let port = &selected["parameters"]["subject"];
                let direct = selected["parameters"]
                    .as_object()
                    .is_some_and(|p| p.is_empty())
                    && (label == "approval"
                        || (task["accepts"]["subject"]["type"] == "string"
                            && task["accepts"]["subject"]["required"] == true
                            && outputs["subject"]["from"] == task["id"]));
                require(port["required"] == true || direct, "guard-conflict")?;
                if label == "approval" {
                    let fields = json!({"actor":reviewer,"request":"request","subject":g["consumer_subject"],"choice":"approve"});
                    require(
                        definitions::portable::project(task, outputs, &fields)? == fields,
                        "guard-conflict",
                    )?;
                } else {
                    require(
                        outputs.as_object().is_some_and(|m| !m.is_empty()),
                        "guard-conflict",
                    )?;
                }
            } else {
                require(
                    edition.body["profile"] == definitions::portable::PROFILE,
                    "guard-conflict",
                )?;
                let graph = &edition.body["graph"];
                let first = string(&graph["steps"][0]["id"])?;
                if label == "approval" {
                    let node = &graph["provenance"]["nodes"][first];
                    let outputs = &graph["provenance"]["nodes"]
                        [string(&graph["provenance"]["end"])?]["outputs"];
                    require(
                        array(&graph["steps"])?.len() == 1
                            && node["accepts"]["choice"]["type"] == "string"
                            && outputs["choice"]["from"] == first
                            && outputs.as_object().is_some_and(|m| m.len() == 1),
                        "guard-conflict",
                    )?;
                    definitions::portable::project(node, outputs, &json!({"choice":"approve"}))?;
                }
            }
            let mut args = json!({"definition":definition,"target":"process","plan":plan,"bindings":{},"_guard":{"subject":g["subject"],"cycle":cycle,"owner":g["owner"]["id"],"hook":label,"reviewer":reviewer}});
            if shared {
                args["_guard"]["consumer_subject"] = g["consumer_subject"].clone();
                args["_guard"]["selector"] = binding["hook_bindings"][label]["selector"].clone();
            }
            let invocation = self.invoke(&args, true)?;
            g[label] = invocation;
        }
        let mut question = json!({"binding":binding,"subject":g["subject"],"cycle":cycle,"generation":self.case.generation,"plan":plan,"reviewer":reviewer,"choices":g["choices"],"hook":g["approval"]["invocation"],"run":g["approval"]["run"],"raised_by":self.session.principal});
        if shared {
            question["consumer_subject"] = g["consumer_subject"].clone();
        }
        g["request"] = self.write(&fresh("request"), "human-request", question);
        Ok(g)
    }
    fn observer_context(&self, g: &Value) -> Result<Value> {
        let item = self.pinned(&g["request"], "human-request")?;
        let run = self.head(string(&item.body["run"]["id"])?, "process-run")?;
        proof::verify(g, "approval", run, |p| self.evidence_at(p))?;
        require(
            pin(run) == item.body["run"]
                && item.body["binding"] == g["binding"]
                && item.body["subject"] == g["subject"]
                && item.body["reviewer"] == self.session.principal
                && item.body["hook"] == g["approval"]["invocation"],
            "stale-subject",
        )?;
        let steps = run.body["steps"].as_object().ok_or(Error::Invalid)?;
        let task = &steps.values().next().ok_or(Error::Invalid)?["occurrence"];
        let row = self.occurrence(string(&task["id"])?)?;
        require(
            steps.len() == 1
                && pin(row) == *task
                && row.body["state"] == "observing"
                && row.body["dispatch"]["guard"]["subject"] == g["subject"]
                && row.body["dispatch"]["guard"]["hook"] == "approval",
            "stale-subject",
        )?;
        Ok({
            let mut snapshot = json!({"request":g["request"],"cycle":g["cycle"],"subject":g["subject"],"reviewer":g["reviewer"],"producer":row.body["dispatch"],"occurrence":task,"run":pin(run),"plan":g["plan"],"generation":self.case.generation});
            if let Some(subject) = g.get("consumer_subject") {
                snapshot["consumer_subject"] = subject.clone();
                snapshot["binding"] = g["binding"].clone();
            }
            snapshot
        })
    }
    /// The claim and close paths consume the same fields of the committed answer.
    /// The consumer digest identifies source bytes; the guard subject also binds
    /// the active approval, case generation and cycle.
    fn observer_fields(&self, g: &Value, decision: &Resource) -> Result<Value> {
        let question = self.pinned(&g["request"], "human-request")?;
        require(
            pin(decision) == g["decision"]
                && decision.body["request"] == g["request"]
                && decision.body["actor"] == question.body["reviewer"]
                && question.body["reviewer"] == g["reviewer"]
                && question.body["binding"] == g["binding"]
                && question.body["subject"] == g["subject"]
                && decision.body["subject"] == g["subject"]
                && question.body["plan"] == g["plan"]
                && decision.body["plan"] == g["plan"]
                && question.body["cycle"] == g["cycle"]
                && decision.body["cycle"] == g["cycle"]
                && question.body["generation"] == self.case.generation
                && array(&question.body["choices"])?.contains(&decision.body["choice"]),
            "approval-required",
        )?;
        let values = if let Some(subject) = g.get("consumer_subject") {
            require(
                question.body["consumer_subject"] == *subject
                    && decision.body["consumer_subject"] == *subject
                    && decision.body["generation"] == self.case.generation
                    && question.body["hook"] == g["approval"]["invocation"]
                    && question.body["run"] == g["approval"]["run"],
                "stale-subject",
            )?;
            json!({"choice":decision.body["choice"],"request":question.id.id,"subject":subject,"actor":decision.body["actor"]})
        } else {
            json!({"choice":decision.body["choice"]})
        };
        Ok(values)
    }
    fn observe_answer(&mut self, g: &mut Value, name: &str, a: &Value) -> Result<()> {
        let context = self.observer_context(g)?;
        if name == "answer-request" {
            require(
                g["decision"].is_null() && array(&g["choices"])?.contains(&a["choice"]),
                "request-resolved",
            )?;
            let mut decision = json!({"context":context,"request":g["request"],"subject":g["subject"],"actor":self.session.principal,"choice":a["choice"],"cycle":g["cycle"],"plan":g["plan"],"at":self.now});
            if let Some(subject) = g.get("consumer_subject") {
                decision["consumer_subject"] = subject.clone();
                decision["generation"] = g["generation"].clone();
            }
            g["decision"] = self.write(&fresh("answer"), "human-answer", decision);
            return Ok(());
        }
        require(
            !g["decision"].is_null() && g["observation"].is_null(),
            "decision-required",
        )?;
        let answer = self.pinned(&g["decision"], "human-answer")?;
        require(
            answer.body["context"] == context && answer.body["actor"] == self.session.principal,
            "observer-required",
        )?;
        let mut projection = json!({"context":context,"decision":g["decision"],"actor":answer.body["actor"],"outputs":self.observer_fields(g,answer)?});
        if name == "claim-observer" {
            require(a["decision"] == g["decision"], "stale-subject")?;
            let grant = self.write(
                &fresh("observer"),
                "observer-grant",
                json!({"projection":projection,"prior":g["grant"],"at":self.now}),
            );
            g["grant"] = grant;
            return Ok(());
        }
        require(
            !g["grant"].is_null() && a["grant"] == g["grant"],
            "stale-acquisition",
        )?;
        let grant = self.pinned(&a["grant"], "observer-grant")?;
        require(grant.body["projection"] == projection, "stale-acquisition")?;
        projection["grant"] = a["grant"].clone();
        let digest = hash(&projection.to_string());
        projection["digest"] = json!(digest);
        require(a["result"] == projection, "invalid-outcome")?;
        let mut submission = json!({"dispatch":context["producer"],"actor":self.session.principal,"projected":projection["outputs"],"acquisition":a["grant"],"submission":projection,"digest":digest,"received":self.now});
        submission["generation"] = json!(self.case.generation);
        let record = self.write(&fresh("submission"), "submission", submission);
        let outcome=self.write(&fresh("outcome"),"outcome",json!({"actor":self.session.principal,"submission":record,"attempt":a["grant"],"decision":g["decision"],"verdict":"passed","digest":digest}));
        let mut body = self
            .pinned(&context["occurrence"], "occurrence")?
            .body
            .clone();
        body["state"] = json!("completed");
        body["outcome"] = outcome.clone();
        let task = self.write(string(&context["occurrence"]["id"])?, "occurrence", body);
        let run_id = string(&context["run"]["id"])?;
        let mut run = self.head(run_id, "process-run")?.body.clone();
        let step = &mut run["steps"][string(&context["producer"]["step"])?];
        step["state"] = json!("completed");
        step["occurrence"] = task;
        step["outcome"] = outcome.clone();
        step["attempts"] = json!([{"attempt":a["grant"],"submission":record,"outcome":outcome,"verdict":"passed","digest":digest}]);
        run["state"] = json!("completed");
        for (field, value) in projection["outputs"].as_object().ok_or(Error::Invalid)? {
            run["outputs"][field] = json!({"value":value,"producer":context["producer"],"submission":record,"attempt":a["grant"],"digest":digest});
        }
        g["observation"] = record;
        g["observed_run"] = self.write(run_id, "process-run", run);
        Ok(())
    }
    /// Follow the recorded projection at closure. A generic successful run
    /// cannot supply the answering human's exact observation.
    fn verify_observation(&self, g: &Value, run: &Resource, answer: &Resource) -> Result<()> {
        let receipt = self.pinned(&g["observation"], "submission")?;
        let grant = self.pinned(&g["grant"], "observer-grant")?;
        let mut packet = grant.body["projection"].clone();
        packet["grant"] = g["grant"].clone();
        let digest = hash(&packet.to_string());
        packet["digest"] = json!(digest);
        let outputs = self.observer_fields(g, answer)?;
        require(
            packet["outputs"] == outputs
                && receipt.body["projected"] == outputs
                && receipt.body["digest"] == digest
                && receipt.body["dispatch"] == packet["context"]["producer"]
                && run.body["outputs"]
                    .as_object()
                    .is_some_and(|m| m.len() == outputs.as_object().map_or(0, |m| m.len())),
            "approval-required",
        )?;
        for (key, value) in outputs.as_object().ok_or(Error::Invalid)? {
            let projection = &run.body["outputs"][key];
            require(
                projection["value"] == *value
                    && projection["attempt"] == g["grant"]
                    && projection["producer"] == packet["context"]["producer"]
                    && projection["submission"] == g["observation"]
                    && projection["digest"] == digest,
                "approval-required",
            )?;
        }
        let final_value = &run.body["outputs"]["choice"];
        require(
            pin(run) == g["observed_run"]
                && packet["decision"] == g["decision"]
                && packet["context"] == answer.body["context"]
                && packet["actor"] == g["reviewer"]
                && packet["outputs"]["choice"] == answer.body["choice"]
                && receipt.body["submission"] == packet
                && receipt.body["actor"] == packet["actor"]
                && receipt.body["acquisition"] == g["grant"]
                && final_value["attempt"] == g["grant"]
                && final_value["value"] == answer.body["choice"]
                && final_value["submission"] == g["observation"]
                && final_value["producer"] == packet["context"]["producer"]
                && final_value["digest"] == digest,
            "approval-required",
        )
    }
    pub(super) fn evidence_at(&self, p: &Value) -> Result<Resource> {
        let head = self.heads.get(string(&p["id"])?).ok_or(Error::Missing)?;
        let kind = head.kind.strip_prefix("bpim/").ok_or(Error::Invalid)?;
        Ok(self.pinned(p, kind)?.clone())
    }
    pub(super) fn owner_guard(&mut self, name: &str, a: &Value) -> Result<Value> {
        let key = if name == "enable-guard" {
            guard_id(string(&a["owner"]["id"])?)
        } else {
            string(&a["guard"]["id"])?.to_owned()
        };
        let mut body = if name == "enable-guard" {
            self.enable(a)?
        } else {
            let current = self.head(&key, "owner-guard")?;
            require(
                pin(current) == a["guard"]
                    && current.body["cycle"] == a["cycle"]
                    && current.body["generation"] == self.case.generation,
                "stale-subject",
            )?;
            current.body.clone()
        };
        match name {
            "enable-guard" => {}
            "seal-guard" | "reopen-occurrence" => {
                body = self.seal_cycle(&body, &a["plan"], name == "reopen-occurrence")?
            }
            _ => {
                require(
                    body["state"] == "sealed"
                        && self.active().map(pin).as_ref() == Some(&body["active"]),
                    "stale-subject",
                )?;
                if name == "close-occurrence" {
                    let answer = self
                        .pinned(&body["decision"], "human-answer")
                        .map_err(|_| Error::Guard("approval-required"))?;
                    require(
                        answer.body["choice"] == "approve"
                            && answer.body["request"] == body["request"]
                            && answer.body["subject"] == body["subject"]
                            && answer.body["actor"] == body["reviewer"]
                            && !body["observation"].is_null(),
                        "approval-required",
                    )?;
                    let mut outcomes = json!({});
                    for role in ["review", "approval"] {
                        let run = self.head(string(&body[role]["run"]["id"])?, "process-run")?;
                        require(
                            run.body["state"] == "completed"
                                && run.body["context"]["guard"]["subject"] == body["subject"]
                                && run.body["context"]["guard"]["hook"] == role
                                && run.body["plan"] == body["plan"]
                                && run.body["invocation"] == body[role]["invocation"]["id"],
                            "hook-incomplete",
                        )?;
                        proof::verify(&body, role, run, |p| self.evidence_at(p))?;
                        if role == "approval" {
                            self.verify_observation(&body, run, answer)?;
                        }
                        outcomes[role] = pin(run);
                    }
                    let mut closure = json!({"guard":a["guard"],"subject":body["subject"],"actor":self.session.principal,"cycle":body["cycle"],"plan":body["plan"],"request":body["request"],"decision":body["decision"],"observation":body["observation"],"runs":outcomes});
                    if let Some(subject) = body.get("consumer_subject") {
                        closure["consumer_subject"] = subject.clone();
                        closure["binding"] = body["binding"].clone();
                    }
                    body["closure"] = self.write(&fresh("closure"), "closure", closure);
                    body["state"] = json!("closed");
                    self.move_subjects(&mut body, true)?;
                } else {
                    self.observe_answer(&mut body, name, a)?;
                }
            }
        }
        body["previous"] = a["guard"].clone();
        body["actor"] = json!(self.session.principal);
        body["operation"] = json!(name);
        body["at"] = json!(self.now);
        let current = self.write(&key, "owner-guard", body.clone());
        let mut reply = json!({"guard":current,"state":body});
        if name == "claim-observer" {
            let mut packet = self
                .head(string(&body["grant"]["id"])?, "observer-grant")?
                .body["projection"]
                .clone();
            packet["grant"] = body["grant"].clone();
            packet["digest"] = json!(hash(&packet.to_string()));
            reply["result"] = packet;
        }
        Ok(reply)
    }
}
