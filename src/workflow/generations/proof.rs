//! Recompute hook relationships from the pinned records, both at close and on reads.
use super::*;

pub(crate) fn verify(
    g: &Value,
    hook: &str,
    run: &Resource,
    resolve: impl Fn(&Value) -> Result<Resource>,
) -> Result<()> {
    let Some(subject) = g.get("consumer_subject") else {
        return Ok(());
    };
    let edge = &g[hook];
    let invocation = resolve(&edge["invocation"])?;
    let caller = &run.body["context"];
    let binding = &g["binding"]["hook_bindings"][hook];
    let edition = resolve(&binding["definition"])?;
    let graph =
        definitions::portable::select_process(&edition.body, string(&binding["selector"])?)?;
    let origin = &graph["provenance"];
    let element = string(&graph["steps"][0]["id"])?;
    let step = &run.body["steps"][element];
    let row = resolve(&step["occurrence"])?;
    let producer = &row.body["dispatch"];
    let plan = resolve(&g["plan"])?;
    let source = resolve(&g["binding"]["plan_pin"])?;
    let node = &origin["nodes"][element];
    let template = resolve(&edge["template"])?;
    let expected_role = if hook == "approval" && node["executor"] == json!({"kind":"observer"}) {
        None
    } else {
        let plan_role = &plan.body["role_pins"][string(&node["executor"]["role"])?];
        let role = resolve(&plan_role["pin"])?;
        require(
            plan_role["digest"] == hash(string(&role.body["source"])?)
                && role.body["path"] == node["executor"]["role"]
                && pin(&role) == plan_role["pin"],
            "stale-subject",
        )?;
        Some(plan_role)
    };
    require(
        template.body["definition"] == binding["definition"]
            && template.body["selector"] == binding["selector"]
            && template.body["graph"] == *graph
            && plan.body["hook_bindings"][hook] == *binding
            && plan.body["closure"] == g["binding"]["policy"]
            && hash(&plan.body.to_string()) == g["binding"]["digest"]
            && hash(&g["binding"].to_string()) == g["subject"],
        "stale-subject",
    )?;
    let dependency = resolve(&caller["dependency_pin"])?;
    require(
        invocation.body["provenance"] == *origin
            && invocation.body["run"] == edge["run"]
            && run.id.id == edge["run"]["id"]
            && run.body["template"] == edge["template"]
            && run.body["invocation"] == invocation.id.id
            && caller["definition"] == binding["definition"]
            && caller["selector"] == binding["selector"]
            && caller["hook"] == hook
            && caller["subject"] == g["owner"]["id"]
            && caller["guard"]["subject"] == g["subject"]
            && caller["cycle"] == g["cycle"]
            && caller["generation"] == g["generation"]
            && caller["plan"] == g["plan"]
            && caller["approved"] == g["active"],
        "stale-subject",
    )?;
    require(
        caller["consumer_subject"] == *subject
            && *subject == source.body["digest"]
            && source.body["digest"] == hash(string(&source.body["source"])?)
            && caller["plan_pin"] == plan.body["plan_pin"]
            && caller["dependency"] == source.body["graph"]["dependency"]
            && dependency.body["prerequisite"] == g["owner"]["id"]
            && dependency.body["dependent"] == g["dependent"]["id"],
        "stale-subject",
    )?;
    for field in [
        "definition",
        "selector",
        "hook",
        "subject",
        "consumer_subject",
        "plan",
        "approved",
        "cycle",
        "generation",
        "plan_pin",
        "dependency_pin",
        "parameters",
        "guard",
        "digest",
        "invocation",
        "template",
    ] {
        require(
            invocation.body[field] == caller[field] && producer[field] == caller[field],
            "stale-dispatch",
        )?;
    }
    require(
        producer["executor"] == node["executor"]
            && producer["step"] == element
            && producer["digest"] == edition.body["digest"]
            && producer.get("role_pin") == expected_role,
        "stale-dispatch",
    )?;
    if graph["parameters"].get("subject").is_some() {
        require(
            run.body["bindings"]["subject"] == *subject
                && caller["parameters"]["subject"] == *subject,
            "stale-subject",
        )?;
    }
    let attempts = array(&step["attempts"])?;
    if run.body["state"] == "open" {
        return require(
            attempts.is_empty() && run.body["outputs"] == json!({}),
            "hook-incomplete",
        );
    }
    let [trial] = attempts else {
        return Err(Error::Guard("hook-incomplete"));
    };
    let accepted = resolve(&trial["submission"])?;
    let outcome = resolve(&trial["outcome"])?;
    let claim = resolve(&trial["attempt"])?;
    let packet = &accepted.body["submission"];
    let digest = if hook == "approval" {
        let mut unsigned = packet.clone();
        let claimed = unsigned
            .as_object_mut()
            .and_then(|m| m.remove("digest"))
            .ok_or(Error::Invalid)?;
        require(claimed == hash(&unsigned.to_string()), "invalid-outcome")?;
        claimed
    } else {
        json!(hash(&packet.to_string()))
    };
    require(
        accepted.body["dispatch"] == *producer
            && accepted.body["acquisition"] == trial["attempt"]
            && accepted.body["generation"] == g["generation"]
            && accepted.body["digest"] == digest
            && outcome.body["digest"] == digest
            && trial["digest"] == digest
            && outcome.body["submission"] == trial["submission"]
            && outcome.body["attempt"] == trial["attempt"]
            && step["outcome"] == trial["outcome"]
            && row.body["outcome"] == trial["outcome"],
        "invalid-outcome",
    )?;
    let fields = if hook == "review" {
        let evidence = resolve(&outcome.body["evidence"])?;
        require(
            evidence.body["attempt"] == trial["attempt"]
                && evidence.body["submission"] == trial["submission"]
                && evidence.body["digest"] == digest
                && evidence.body["data"] == packet["evidence"]
                && accepted.body["worker"] == claim.body["worker"]
                && accepted.body["active"] == g["active"]
                && accepted.body["plan"] == g["plan"],
            "invalid-outcome",
        )?;
        require(
            claim.body["dispatch"] == *producer
                && packet["verdict"] == trial["verdict"]
                && outcome.body["verdict"] == trial["verdict"]
                && definitions::portable::mandatory_review(node, binding),
            "invalid-outcome",
        )?;
        if trial["verdict"] == "failed" {
            return require(
                run.body["state"] == "exhausted"
                    && step["state"] == "failed"
                    && row.body["state"] == "failed"
                    && run.body["outputs"] == json!({})
                    && accepted.body.get("projected").is_none(),
                "invalid-outcome",
            );
        }
        let result = &packet["evidence"]["result"];
        require(
            trial["verdict"] == "passed"
                && result["producer"] == *producer
                && result["attempt"] == trial["attempt"]
                && result["digest"] == edition.body["digest"],
            "invalid-outcome",
        )?;
        result["outputs"].clone()
    } else {
        let request = resolve(&g["request"])?;
        let decision = resolve(&g["decision"])?;
        let context = &packet["context"];
        let mut original = packet.clone();
        let fields = original.as_object_mut().ok_or(Error::Invalid)?;
        fields.remove("grant");
        fields.remove("digest");
        require(
            claim.body["projection"] == original
                && accepted.body["actor"] == decision.body["actor"]
                && outcome.body["actor"] == decision.body["actor"]
                && request.body["reviewer"] == g["reviewer"]
                && request.body["consumer_subject"] == *subject
                && decision.body["consumer_subject"] == *subject
                && decision.body["generation"] == g["generation"]
                && request.body["generation"] == g["generation"]
                && decision.body["cycle"] == g["cycle"]
                && request.body["cycle"] == g["cycle"]
                && decision.body["plan"] == g["plan"]
                && request.body["plan"] == g["plan"]
                && context["request"] == g["request"]
                && context["run"] == edge["run"]
                && context["occurrence"] == edge["steps"][element]["occurrence"]
                && array(&request.body["choices"])?.contains(&decision.body["choice"]),
            "approval-required",
        )?;
        require(
            decision.body["request"] == g["request"]
                && decision.body["actor"] == request.body["reviewer"]
                && request.body["binding"] == g["binding"]
                && request.body["subject"] == g["subject"]
                && decision.body["subject"] == g["subject"]
                && request.body["hook"] == edge["invocation"]
                && request.body["run"] == edge["run"]
                && trial["attempt"] == g["grant"]
                && trial["submission"] == g["observation"]
                && packet["decision"] == g["decision"]
                && packet["grant"] == g["grant"]
                && packet["context"] == decision.body["context"]
                && packet["context"]["producer"] == *producer
                && packet["actor"] == decision.body["actor"]
                && outcome.body["decision"] == g["decision"],
            "approval-required",
        )?;
        let expected = json!({"choice":decision.body["choice"],"request":request.id.id,"actor":decision.body["actor"],"subject":subject});
        require(packet["outputs"] == expected, "approval-required")?;
        expected
    };
    let projected = definitions::portable::project(
        node,
        &origin["nodes"][string(&origin["end"])?]["outputs"],
        &fields,
    )?;
    require(
        projected == accepted.body["projected"]
            && run.body["state"] == "completed"
            && row.body["state"] == "completed"
            && step["state"] == "completed",
        "hook-incomplete",
    )?;
    let mut expected = json!({});
    for (name, value) in projected.as_object().ok_or(Error::Invalid)? {
        expected[name] = json!({"value":value,"producer":producer,"attempt":trial["attempt"],"submission":trial["submission"],"digest":digest});
    }
    require(run.body["outputs"] == expected, "invalid-outcome")
}
