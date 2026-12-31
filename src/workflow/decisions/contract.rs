use super::*;

pub(crate) fn parameters(name: &str) -> Value {
    let text = json!({"type":"string","minLength":1});
    let p = json!({"type":"object","properties":{"id":text,"rev":{"type":"string","format":"uuid"},"scope":{"type":"string","format":"uri"}},"required":["id","rev"],"additionalProperties":false});
    let opt = json!({"type":["object","null"],"properties":p["properties"],"required":["id","rev"],"additionalProperties":false});
    match name {
        "configure-policy" => {
            json!({"gates":{"type":"object","minProperties":1,"additionalProperties":{"type":"object","properties":{"required":{"type":"boolean"},"approvers":{"type":"array","items":text,"uniqueItems":true}},"required":["required","approvers"],"additionalProperties":false}},"plan_gate":text,"legacy_base":opt})
        }
        "propose-plan" => json!({"base":p,"plan":p}),
        "decide-plan" => {
            json!({"base":p,"proposal":p,"decision":{"enum":["approve","reject"]},"continuation":{"type":"string","pattern":"^[a-f0-9]{64}$"}})
        }
        "complete" => {
            let settlement = json!({"type":"object","additionalProperties":false,"required":["binding","parent_run","child","invocation","output","evidence","subject"],"properties":{"release":p,"decision":p,"held":p,"binding":p,"parent_run":p,"child":p,"invocation":p,"evidence":p,"subject":text,"output":{"type":"object","required":["producer","attempt","submission","digest","value"],"properties":{"producer":{"type":"object"},"attempt":p,"submission":p,"digest":text,"value":text},"additionalProperties":false}}});
            let hold = json!({
                "type":"object", "additionalProperties":false,
                "required":["reviewer","subject","remaining","effects"],
                "properties":{
                    "reviewer":text, "subject":text, "effects":text,
                    "remaining":{"const":["verify-commit","check-effects"]}
                }
            });
            let satisfied = json!({
                "type":"object", "additionalProperties":false,
                "required":["release","verify-commit","check-effects"],
                "properties":{"release":{"type":"object"},"verify-commit":text,"check-effects":text}
            });
            let observation = json!({
                "type":"object", "additionalProperties":false,
                "required":["intent","action","case","generation","occurrence","attempt","subject","actor","precondition","result"],
                "properties":{
                    "intent":p, "action":{"enum":["integration","retention","cleanup"]},
                    "case":{"type":"string","format":"uuid"}, "generation":{"type":"integer","minimum":1},
                    "occurrence":p, "attempt":p, "subject":{}, "actor":text, "precondition":p,
                    "result":{"enum":["integrated","retained","cleaned"]}
                }
            });
            let evidence = json!({"type":"object","required":[],"additionalProperties":true,
                "properties":{"hold":hold,"satisfied":satisfied,"observation":observation,"settlement":settlement}});
            json!({"occurrence":p,"attempt":p,"run":opt,"head":opt,"token":{"type":["string","null"],"maxLength":200},"base":opt,
            "submission":{"type":"object","additionalProperties":false,"properties":{"verdict":{"enum":["passed","failed"]},"commit":{"type":"string","pattern":"^(?:[a-f0-9]{40}|[a-f0-9]{64})$"},"evidence":evidence,"refs":{"type":"array","items":p},"amendment":{"type":["object","null"],"properties":{"plan":p,"fix":text,"retest":text},"required":["plan","fix","retest"],"additionalProperties":false}},"required":["verdict","commit","evidence","refs","amendment"]}})
        }
        _ => unreachable!(),
    }
}
pub(crate) fn reply_schema(name: &str, pin: &Value) -> Value {
    let mut fields = json!({"audit":pin});
    let ids = match name {
        "configure-policy" => vec!["policy", "active"],
        "propose-plan" => vec!["proposal", "active"],
        "decide-plan" => vec!["decision", "proposal", "active"],
        "complete" => vec!["occurrence", "outcome", "evidence", "submission"],
        _ => unreachable!(),
    };
    for id in ids {
        fields[id] = pin.clone()
    }
    json!({"type":"object","properties":fields,"required":fields.as_object().unwrap().keys().collect::<Vec<_>>(),"additionalProperties":true})
}
pub(crate) fn example(name: &str, case: &Value, pin: &Value) -> (Value, Value) {
    let reference = |id: &str| json!({"id":id,"rev":pin["rev"]});
    let active = reference(ACTIVE);
    let proposal = reference("proposal/00000000-0000-4000-8000-000000000001");
    let audit = reference("audit/00000000-0000-4000-8000-000000000002");
    let plan = reference("plan");
    let (expected, input, reply) = match name {
        "configure-policy" => (
            json!({(ACTIVE):null,(POLICY):null}),
            json!({"gates":{"review":{"required":true,"approvers":["reviewer"]}},"plan_gate":"review","legacy_base":null}),
            json!({"active":active,"policy":reference(POLICY),"audit":audit}),
        ),
        "propose-plan" => (
            json!({(ACTIVE):pin["rev"],(POLICY):pin["rev"]}),
            json!({"base":active,"plan":plan}),
            json!({"proposal":proposal,"active":active,"decision":null,"audit":audit}),
        ),
        "decide-plan" => (
            json!({(ACTIVE):pin["rev"],(string(&proposal["id"]).unwrap()):pin["rev"]}),
            json!({"base":active,"proposal":proposal,"decision":"reject"}),
            json!({"proposal":proposal,"decision":reference("decision/00000000-0000-4000-8000-000000000003"),"active":active,"audit":audit}),
        ),
        "complete" => {
            let attempt = reference("attempt/00000000-0000-4000-8000-000000000001");
            let slot = reference(&ownership::slot_id("task"));
            let run = reference(&ownership::run_id("00000000-0000-4000-8000-000000000002"));
            (
                json!({(ACTIVE):pin["rev"],"task":pin["rev"],(attempt["id"].as_str().unwrap()):pin["rev"],(slot["id"].as_str().unwrap()):pin["rev"],(run["id"].as_str().unwrap()):pin["rev"]}),
                json!({"occurrence":reference("task"),"attempt":attempt,"head":slot,"run":run,"base":active,"token":null,"submission":{"verdict":"passed","commit":"a".repeat(40),"refs":[],"evidence":{"tests":"completed"},"amendment":null}}),
                json!({"occurrence":reference("task"),"submission":reference("submission/00000000-0000-4000-8000-000000000004"),"evidence":reference("evidence/00000000-0000-4000-8000-000000000005"),"outcome":reference("outcome/00000000-0000-4000-8000-000000000006"),"audit":audit}),
            )
        }
        _ => unreachable!(),
    };
    (
        json!({"case":case,"expected":expected,"input":input}),
        reply,
    )
}
