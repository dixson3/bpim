//! The compiled registry is the allowlist for both reflection and dispatch.
use super::{wire::*, wire_calls::*, wire_ops::fingerprint, wire_values::*, *};
use crate::workflow::guards::{READS, WRITES};
use crate::workflow::{decisions, generations, ownership};
use axum::{http::HeaderMap, response::Response};
use serde::de::DeserializeOwned;
fn safe(name: &str) -> bool {
    if decisions::READS.contains(&name) {
        return true;
    }
    name != "provision" && !WRITES.contains(&name)
}

pub(crate) const PACKAGE: &str = "https://bpim.dev/packages/bpim.casefile";
pub(crate) const VERSION: &str = "1.0.0";
pub(crate) const CATALOG: &str = "sys/packages/bpim.casefile/catalog";
pub(crate) const MEMBERS: &[&str] = &[
    "reflect",
    "provision",
    "list",
    "open",
    "candidates",
    "ready",
    "resolve-pin",
    "show",
    "guard-state",
    "history",
    "submission-context",
    "configure-policy",
    "propose-plan",
    "decide-plan",
    "complete",
    "submission",
    "evidence",
    "outcome",
    "proposal",
    "decision",
    "audit",
    "failed-submissions",
    "enable-guard",
    "seal-guard",
    "answer-request",
    "claim-observer",
    "submit-observer",
    "close-occurrence",
    "reopen-occurrence",
    "evidence-authority",
    "case-evidence",
    "owner-status",
    "process-checkpoint",
    "start-child",
    "case-recovery",
    "tombstone",
    "register-blob",
    "close",
    "seal",
    "export",
    "status",
    "restore-status",
    "activate",
    "verify",
    "retire",
    "recover-start",
    "definition-profile",
    "validate-definition",
    "publish-definition",
    "invoke-definition",
    "process-result",
    "enroll",
    "grant-worker",
    "put-revision",
    "create-occurrence",
    "add-dependency",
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

pub(crate) fn path(name: &str) -> String {
    format!("sys/packages/bpim.casefile/{name}")
}
fn authority() -> Value {
    json!({"scope":"uri","id":PACKAGE,"rev":VERSION})
}
fn record(fields: Value, required: &[&str]) -> Value {
    json!({"type":"object","properties":fields,"additionalProperties":false,"required":required})
}
pub(crate) fn schema(name: &str) -> (Value, Value, Value) {
    let uuid = json!({"type":"string","format":"uuid","pattern":"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"});
    let text = json!({"type":"string","minLength":1});
    let case = record(
        json!({"id":uuid,"address":{"type":"string","format":"uri"},"generation":{"type":"integer","minimum":1,"maximum":2147483647},"state":{"enum":["active","closed","sealed","replay-only","retiring","retired"]}}),
        &["id", "address", "generation", "state"],
    );
    let pin = record(json!({"id":text,"rev":uuid}), &["id", "rev"]);
    let discovery = record(
        json!({"case":case,"ready":{"type":"array","items":pin}}),
        &["case", "ready"],
    );
    let resource = record(
        json!({"id":pin,"type":text,"body":{}}),
        &["id", "type", "body"],
    );
    let mut args = json!({});
    let output = match name {
        "reflect" => json!({"type":"array","items":{"type":"object"}}),
        "provision" => {
            args = json!({"title":{"type":"string","minLength":1,"maxLength":1000}});
            case
        }
        "list" => json!({"type":"array","items":case}),
        "open" => {
            args = json!({"id":uuid});
            case
        }
        "candidates" => json!({"type":"array","items":discovery}),
        "ready" => {
            args = json!({"case":case});
            discovery
        }
        "resolve-pin" | "show" => {
            let required = if name == "show" {
                vec!["id"]
            } else {
                vec!["id", "scope", "rev"]
            };
            args = json!({"case":case,"reference":record(json!({"id":text,"scope":text,"rev":uuid}),&required)});
            record(
                json!({"case":case,"resource":resource}),
                &["case", "resource"],
            )
        }
        "submission-context" => {
            args = json!({"case":case,"attempt":pin,"head":pin});
            record(
                json!({"attempt":pin,"head":pin,"occurrence":pin,"generation":{"type":"integer","minimum":1},"worker":text,"submitter":text,"run":pin,"deadline":text}),
                &[
                    "attempt",
                    "head",
                    "occurrence",
                    "generation",
                    "worker",
                    "submitter",
                    "run",
                    "deadline",
                ],
            )
        }
        "evidence-authority" | "case-evidence" => {
            args = json!({"case":case});
            json!({"type":"object"})
        }
        "owner-status" => {
            args = json!({"case":case,"owner":text});
            json!({"type":"object"})
        }
        "case-recovery" | "recover-start" => {
            args = json!({"case":case});
            record(
                json!({"case":case,"store":{"type":"string"},"at":{"type":"string"},"generation":{"type":"integer","minimum":1},"cursor":{"type":"integer","minimum":0},"bindings":{"type":"array","items":{"type":"object","additionalProperties":true,"properties":{"delivery":{"type":"object","additionalProperties":true,"properties":{"ready":{"type":"boolean"},"hold":{"type":"boolean"},"state":{"type":"string"},"successor":pin,"run":pin},"required":["ready","hold","state","successor","run"]}},"required":["binding","owner","parent","invocation","run","delivery","ownership"]}}}),
                &["case", "cursor", "bindings", "store", "generation", "at"],
            )
        }
        "process-checkpoint" => {
            args = json!({"case":case});
            record(
                json!({"store":text,"case":uuid,"generation":{"type":"integer","minimum":1},"cursor":{"type":"integer","minimum":0},"heads":{"type":"array","items":pin}}),
                &["store", "case", "generation", "cursor", "heads"],
            )
        }
        "definition-profile" => {
            args = json!({"case":case});
            json!({"type":"object"})
        }
        "validate-definition" => {
            args = json!({"case":case,"definition":record(json!({"name":text,"source_id":text,"format":text,"source":text}),&["name","source_id","format","source"])});
            record(
                json!({"profile":text,"format":text,"source_id":text,"source":text,"digest":{"type":"string","pattern":"^[a-f0-9]{64}$"},"graph":{"type":"object"}}),
                &[
                    "profile",
                    "format",
                    "source_id",
                    "source",
                    "digest",
                    "graph",
                ],
            )
        }
        "process-result" => {
            args = json!({"case":case,"reference":pin});
            resource
        }
        "restore-status" => {
            args = json!({"case":case});
            json!({"type":"object","additionalProperties":false,"required":["state","cut"],"properties":{
                "state":{"enum":["restore-verified","integrity-verified","not-verified","retiring","retired","active","replay-only","closed","sealed"]},
                "case_id":uuid,"scope_id":uuid,"generation":{"type":"integer"},"source_generation":{"type":"integer"},"cut":{"type":"integer"},"source_address":text,"address":text,"private_digest":text,"destination":{"type":["string","null"]},"cleanup_completed":{"type":"boolean"}}})
        }
        "status" => {
            args = json!({"case":case,"cut":{"type":"integer","minimum":1}});
            json!({"type":"object","additionalProperties":true,"required":["state","cut"],"properties":{"state":text,"cut":{}}})
        }
        "guard-state" => {
            args = json!({"case":case});
            json!({"type":"object"})
        }
        k if decisions::READS.contains(&k) => {
            args = json!({"case":case,"reference":record(json!({"id":text,"rev":uuid,"scope":text}),&["id","rev"])});
            resource
        }
        "history" => {
            args = json!({"case":case,"id":text});
            json!({"type":"array","items":resource})
        }
        name if WRITES.contains(&name) => {
            let fields = match name {
                "activate" => {
                    json!({"cut":{"type":"integer","minimum":1},"private_digest":{"type":"string","pattern":"^[0-9a-f]{64}$"},"permit":{"type":"string","pattern":"^[0-9a-f]{64}$"}})
                }
                "close" => json!({"decision":{"type":"string","minLength":1,"maxLength":1000}}),
                "retire" => {
                    let hash = json!({"type":"string","pattern":"^[0-9a-f]{64}$"});
                    json!({"scope_id":uuid,"cut":{"type":"integer","minimum":1},"handle":hash,"locator":text,"inspection_digest":hash,"private_digest":hash,"destination":uuid,"permit":hash})
                }
                "seal" => json!({}),
                "tombstone" => json!({"id":text,"expected_head":uuid}),
                "register-blob" => {
                    json!({"digest":{"type":"string","pattern":"^[a-f0-9]{64}$"},"length":{"type":"integer","minimum":0},"base64":{"type":"string"}})
                }
                "export" | "verify" => json!({"cut":{"type":"integer","minimum":1}}),
                op if generations::WRITES.contains(&op) => generations::parameters(op, &pin),
                "enroll" => json!({}),
                "grant-worker" => json!({"worker":text}),
                "put-revision" => {
                    json!({"id":text,"kind":{"enum":["input","guidance","plan"]},"body":{"type":"object"}})
                }
                "create-occurrence" => {
                    json!({"id":text,"plan":{"type":"object"},"inputs":{"type":"array","items":{"type":"object"}},"guidance":{"type":"array","items":{"type":"object"}}})
                }
                "add-dependency" => json!({"dependent":text,"prerequisite":text}),
                "publish-definition" => {
                    json!({"name":text,"source_id":text,"format":text,"source":text})
                }
                "start-child" => {
                    json!({"parent":pin,"occurrence":pin,"attempt":pin,"run":pin,"head":pin,"plan":pin,"definition":pin,"token":text,"hook":text,"subject":text,"cycle":{"type":"integer","minimum":1},"bindings":{"type":"object","additionalProperties":text},"input_digest":{"type":"string","pattern":"^[0-9a-f]{64}$"}})
                }
                "invoke-definition" => {
                    json!({"definition":pin,"plan":pin,"target":{"enum":["process","issue-graph"]},"bindings":{"type":"object","additionalProperties":text}})
                }
                op if decisions::WRITES.contains(&op) => decisions::contract::parameters(op),
                op if ownership::OPS.contains(&op) => ownership::parameters(op),
                _ => unreachable!(),
            };
            let keys = fields
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .filter(|key| name != "decide-plan" || *key != "continuation")
                .collect::<Vec<_>>();
            let expected = match name {
                "enroll" => record(
                    json!({"heads":{"type":"object"},"workers":{"type":"array","items":text}}),
                    &["heads", "workers"],
                ),
                "grant-worker" => record(json!({"assigned":{"const":false}}), &["assigned"]),
                _ => {
                    json!({"type":"object","additionalProperties":{"type":["null","string"],"format":"uuid"}})
                }
            };
            args = json!({"case":case,"expected":expected,"input":record(fields.clone(),&keys)});
            match name {
                "enroll" => {
                    json!({"type":"object","required":["managed"],"properties":{"managed":{"const":true}}})
                }
                "start-child" => record(
                    json!({"binding":pin,"child":pin,"invocation":pin,"steps":{"type":"object"}}),
                    &["binding", "child", "invocation", "steps"],
                ),
                "invoke-definition" => record(
                    json!({"invocation":pin,"target":text,"template":{"type":["object","null"]},"run":{"type":["object","null"]},"steps":{"type":"object"}}),
                    &["invocation", "target", "template", "run", "steps"],
                ),
                "tombstone" => record(
                    json!({"id":text,"rev":uuid,"body":{"type":"object"}}),
                    &["id", "rev", "body"],
                ),
                "activate" => record(
                    json!({"case_id":uuid,"scope_id":uuid,"generation":{"type":"integer","minimum":2},"address":text,"state":{"const":"active"},"previous_cut":{"type":"integer","minimum":1}}),
                    &[
                        "case_id",
                        "scope_id",
                        "generation",
                        "address",
                        "state",
                        "previous_cut",
                    ],
                ),
                "register-blob" => record(
                    json!({"$blob":record(json!({"digest":text,"length":{"type":"integer","minimum":0}}),&["digest","length"])}),
                    &["$blob"],
                ),
                "close" => record(
                    json!({"state":{"const":"closed"},"decision":text,"scope_id":uuid,"generation":{"type":"integer"},"sequence":{"type":"integer"}}),
                    &["state", "decision", "scope_id", "generation", "sequence"],
                ),
                "retire" => record(
                    json!({"id":uuid,"address":{"type":"string","format":"uri"},"generation":{"type":"integer"},"state":{"const":"retired"},"scope_id":uuid,"cut":{"type":"integer"},"handle":text,"locator":text,"inspection_digest":text,"private_digest":text,"source_objects":{"const":"reclaimed-after-commit"}}),
                    &[
                        "id",
                        "address",
                        "generation",
                        "state",
                        "scope_id",
                        "cut",
                        "handle",
                        "locator",
                        "inspection_digest",
                        "private_digest",
                        "source_objects",
                    ],
                ),
                "seal" => record(
                    json!({"state":{"const":"sealed"},"scope_id":uuid,"generation":{"type":"integer"},"cut":{"type":"integer"}}),
                    &["state", "scope_id", "generation", "cut"],
                ),
                "export" | "verify" => {
                    json!({"type":"object","additionalProperties":false,"properties":{"handle":text,"cut":{"type":"object"},"state":text,"public_digest":text,"private_digest":text,"public_bytes":{"type":"integer"},"private_bytes":{"type":"integer"},"ticket":{"type":"object"}},"required":["handle","state","cut","public_digest","private_digest","public_bytes","private_bytes"]})
                }
                "grant-worker" => record(json!({"worker":text}), &["worker"]),
                op if decisions::WRITES.contains(&op) => {
                    decisions::contract::reply_schema(op, &pin)
                }
                op if ownership::OPS.contains(&op) && op != "authorize-run" => {
                    ownership::reply_schema(op, &pin)
                }
                op if generations::WRITES.contains(&op) => {
                    json!({"type":"object","required":["guard","state"],"additionalProperties":true,"properties":{"guard":pin,"state":{"type":"object"}}})
                }
                _ => pin,
            }
        }
        _ => unreachable!(),
    };
    let mut params = vec![];
    let mut names = vec![];
    for (key, ty) in args.as_object().unwrap() {
        names.push(key.as_str());
        params.push(json!({"name":key,"required":true,"type":inline(ty)}));
    }
    (record(args.clone(), &names), output, json!(params))
}
fn inline(schema: &Value) -> Value {
    json!({"kind":"json-type","jsonSchema":{"kind":"inline","text":schema.to_string()}})
}
pub(crate) fn member(name: &str) -> Value {
    let (_, success, parameters) = schema(name);
    json!({"packageAuthority":authority(),"memberName":name,"safe":safe(name),"atomic":name!="ready"&&name!="show"&&name!="resolve-pin","produces":["json"],"signature":{"parameters":parameters,"success":inline(&success),"failure":inline(&failure_schema())}})
}
pub(crate) fn failure_schema() -> Value {
    record(
        json!({"kind":{"const":"bpim.casefile"},"code":{"enum":["request-conflict","case-immutable","stale-generation","stale-head","enrollment-required","guard-required","resource-conflict","duplicate-dependency","dependency-cycle","occurrence-closed","stale-plan","generated-topology-locked","plan-not-active","unknown-head","stale-acquisition","stale-reservation","run-ineligible","run-conflict","lease-live","not-ready","wrong-recipient","stale-base","stale-policy","duplicate-proposal","pending-proposal","no-eligible-approver","plan-already-active","proposal-closed","stale-proposal","obligation-conflict","invalid-legacy-base","commit-mismatch","stale-dispatch","invalid-outcome","formula-not-authorized","managed-required","guard-conflict","stale-subject","request-resolved","decision-required","approval-required","hook-incomplete","archive-integrity","restore-integrity"]},"retry":{"const":"after-state-change"}}),
        &["kind", "code", "retry"],
    )
}
fn example(name: &str) -> Value {
    let case = json!({"id":"00000000-0000-4000-8000-000000000001","address":"https://example.org/scopes/00000000-0000-4000-8000-000000000002/","generation":1,"state":"active"});
    let pin = json!({"id":"casefile","rev":"00000000-0000-4000-8000-000000000003"});
    let (args, value) = match name {
        "reflect" => (
            json!({}),
            json!(MEMBERS.iter().map(|name| member(name)).collect::<Vec<_>>()),
        ),
        "provision" => (json!({"title":"Example"}), case),
        "list" => (json!({}), json!([case])),
        "open" => (json!({"id":case["id"]}), case),
        "candidates" => (json!({}), json!([])),
        "ready" => (json!({"case":case}), json!({"case":case,"ready":[]})),
        "resolve-pin" | "show" => (
            json!({"case":case,"reference":{"scope":case["address"],"id":pin["id"],"rev":pin["rev"]}}),
            json!({"case":case,"resource":{"id":pin,"type":"bpim/casefile","body":{"title":"Example"}}}),
        ),
        "submission-context" => (
            json!({"case":case,"attempt":pin,"head":pin}),
            json!({"attempt":pin,"head":pin,"occurrence":pin,"generation":1,"worker":"worker","submitter":"submitter","run":pin,"deadline":"2027-01-01T00:00:00Z"}),
        ),
        "restore-status" => (
            json!({"case":case}),
            json!({"state":"replay-only","generation":1,"cut":5,"case_id":case["id"]}),
        ),
        "retire" => {
            let mut input = json!({"scope_id":"00000000-0000-4000-8000-000000000002","cut":5,"handle":"a".repeat(64),"locator":"bundle-1","inspection_digest":"b".repeat(64),"private_digest":"c".repeat(64)});
            let mut result = input.clone();
            result.as_object_mut().unwrap().extend(json!({"id":case["id"],"address":case["address"],"generation":1,"state":"retired","source_objects":"reclaimed-after-commit"}).as_object().unwrap().clone());
            input["destination"] = json!("00000000-0000-4000-8000-000000000003");
            input["permit"] = json!("d".repeat(64));
            (json!({"case":case,"expected":{},"input":input}), result)
        }
        "activate" => (
            json!({"case":case,"input":{"cut":5,"private_digest":"b".repeat(64),"permit":"c".repeat(64)},"expected":{}}),
            json!({"case_id":case["id"],"scope_id":"00000000-0000-4000-8000-000000000002","generation":2,"address":case["address"],"state":"active","previous_cut":5}),
        ),
        "status" => (
            json!({"case":case,"cut":5}),
            json!({"state":"sealed-unexported","cut":5}),
        ),
        "seal" | "close" | "register-blob" | "tombstone" | "export" | "verify" => {
            let scope = case["address"]
                .as_str()
                .unwrap()
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap();
            let digest = "a".repeat(64);
            let (input, reply) = match name {
                "close" => (
                    json!({"decision":"owner authorization"}),
                    json!({"state":"closed","decision":"owner authorization","scope_id":scope,"generation":1,"sequence":4}),
                ),
                "seal" => (
                    json!({}),
                    json!({"state":"sealed","scope_id":scope,"generation":1,"cut":5}),
                ),
                "register-blob" => {
                    let b = crate::archive::Blob::of(b"abc");
                    (
                        json!({"length":3,"digest":b.digest,"base64":"YWJj"}),
                        b.reference(),
                    )
                }
                "tombstone" => (
                    json!({"id":"asset","expected_head":pin["rev"]}),
                    json!({"id":"asset","rev":case["id"],"body":{"state":"retired","previous":{"id":"asset","rev":pin["rev"]}}}),
                ),
                _ => (
                    json!({"cut":5}),
                    json!({"handle":case["id"],"state":if name=="export"{"exported"}else{"integrity-verified"},"cut":{"seq":5},"public_digest":digest,"private_digest":digest,"public_bytes":100,"private_bytes":150}),
                ),
            };
            (
                json!({"case":case,"expected":if name=="tombstone"{json!({"asset":pin["rev"]})}else{json!({})},"input":input}),
                reply,
            )
        }
        "guard-state" => (
            json!({"case":case}),
            json!({"heads":{"casefile":pin["rev"]},"workers":[]}),
        ),
        "start-child" => (
            json!({"case":case,"expected":{ "workflow/active-plan":pin["rev"],"task":pin["rev"],"workflow/ownership/task":pin["rev"]},"input":{"parent":pin,"occurrence":{"id":"task","rev":pin["rev"]},"attempt":pin,"run":{"id":"workflow/run/00000000-0000-4000-8000-000000000003","rev":pin["rev"]},"head":{"id":"workflow/ownership/task","rev":pin["rev"]},"plan":pin,"definition":pin,"token":"A".repeat(43),"hook":"implementation","subject":"0".repeat(64),"cycle":1,"bindings":{"subject":"0".repeat(64)},"input_digest":"52b88fc0482e790e072b0a73f213102bc72d23d594afc104216392b056096627"}}),
            json!({"binding":pin,"child":pin,"invocation":pin,"steps":{}}),
        ),
        "case-recovery" | "recover-start" => (
            json!({"case":case}),
            json!({"case":case,"store":case["address"],"generation":1,"at":"2026-01-01T00:00:00Z","cursor":1,"bindings":[]}),
        ),
        "process-checkpoint" => (
            json!({"case":case}),
            json!({"store":case["address"],"case":case["id"],"generation":1,"cursor":1,"heads":[]}),
        ),
        "evidence-authority" | "case-evidence" => (
            json!({"case":case}),
            json!({"format":case_evidence::FORMAT}),
        ),
        "owner-status" => (
            json!({"case":case,"owner":"work"}),
            json!({"guard":pin,"state":{},"blockers":[]}),
        ),
        op if generations::WRITES.contains(&op) => {
            let (args, mut value) = generations::example(op, &case, &pin);
            value["state"] = json!({});
            (args, value)
        }
        "definition-profile" => (json!({"case":case}), process_profile(&case["address"])),
        "process-result" => (
            json!({"case":case,"reference":pin}),
            json!({"id":pin,"type":"bpim/submission","body":{}}),
        ),
        "validate-definition" | "publish-definition" => {
            let input = json!({"name":"example","source_id":"example.toml","format":"beads-toml","source":"formula = \"example\"\nversion = 1\ntype = \"workflow\"\n[[steps]]\nid = \"review\"\ntitle = \"Review\"\n"});
            if name == "validate-definition" {
                (
                    json!({"case":case,"definition":input}),
                    definitions::validate(&decode(&input).unwrap()).unwrap(),
                )
            } else {
                (
                    json!({"case":case,"expected":{"definition/example":null},"input":input}),
                    pin,
                )
            }
        }
        "invoke-definition" => (
            json!({"case":case,"expected":{"workflow/active-plan":pin["rev"]},"input":{"definition":pin,"plan":pin,"target":"issue-graph","bindings":{}}}),
            json!({"invocation":pin,"target":"issue-graph","template":null,"run":null,"steps":{}}),
        ),
        "history" => (json!({"case":case,"id":"casefile"}), json!([])),
        "enroll" => (
            json!({"case":case,"expected":{"heads":{"casefile":pin["rev"]},"workers":[]},"input":{}}),
            json!({"managed":true}),
        ),
        "grant-worker" => (
            json!({"case":case,"expected":{"assigned":false},"input":{"worker":"worker"}}),
            json!({"worker":"worker"}),
        ),
        "put-revision" => (
            json!({"case":case,"expected":{"plan":null},"input":{"id":"plan","kind":"plan","body":{}}}),
            json!({"id":"plan","rev":pin["rev"]}),
        ),
        "create-occurrence" => (
            json!({"case":case,"expected":{"work":null,"workflow/active-plan":null},"input":{"id":"work","plan":{"id":"plan","rev":pin["rev"]},"inputs":[],"guidance":[]}}),
            json!({"id":"work","rev":pin["rev"]}),
        ),
        "add-dependency" => (
            json!({"case":case,"expected":{"work":pin["rev"],"prior":pin["rev"]},"input":{"dependent":"work","prerequisite":"prior"}}),
            json!({"id":"dependency/00000000-0000-4000-8000-000000000008","rev":pin["rev"]}),
        ),
        op if decisions::WRITES.contains(&op) => decisions::contract::example(op, &case, &pin),
        op if decisions::READS.contains(&op) => {
            let kind = if op == "failed-submissions" {
                "submission"
            } else {
                op
            };
            let key = json!({"id":format!("{kind}/00000000-0000-4000-8000-000000000012"),"rev":pin["rev"]});
            (
                json!({"case":case,"reference":key}),
                json!({"id":key,"type":format!("bpim/{kind}"),"body":{"generation":1}}),
            )
        }
        op if ownership::OPS.contains(&op) => ownership::example(op, &case, &pin),
        _ => unreachable!(),
    };
    json!({"request":{"arguments":args,"idempotencyKey":"example"},"reply":{"callId":"00000000-0000-4000-8000-000000000004","cause":"00000000-0000-4000-8000-000000000004","outcome":{"kind":"success","value":value}}})
}

/// Validate the closed subset of JSON Schema emitted by this profile.
pub(crate) fn conforms(schema: &Value, v: &Value) -> bool {
    if let Some(choices) = schema["oneOf"].as_array() {
        return choices
            .iter()
            .filter(|candidate| conforms(candidate, v))
            .count()
            == 1;
    }
    if let Some(c) = schema.get("const") {
        return c == v;
    }
    if let Some(items) = schema["enum"].as_array() {
        return items.contains(v);
    }
    if let Some(types) = schema["type"].as_array() {
        return types.iter().any(|ty| {
            let mut one = schema.clone();
            one["type"] = ty.clone();
            conforms(&one, v)
        });
    }
    match schema["type"].as_str() {
        Some("null") => v.is_null(),
        Some("boolean") => v.is_boolean(),
        None => schema == &json!({}),
        Some("object") => v.as_object().is_some_and(|map| {
            let Some(props) = schema["properties"].as_object() else {
                return schema["minProperties"]
                    .as_u64()
                    .is_none_or(|n| map.len() >= n as usize)
                    && (!schema["additionalProperties"].is_object()
                        || map
                            .values()
                            .all(|item| conforms(&schema["additionalProperties"], item)));
            };
            schema["required"].as_array().is_some_and(|required| {
                required
                    .iter()
                    .all(|k| k.as_str().is_some_and(|k| map.contains_key(k)))
            }) && map.iter().all(|(k, v)| {
                props.get(k).map_or_else(
                    || schema["additionalProperties"] == true,
                    |ty| conforms(ty, v),
                )
            })
        }),
        Some("integer") => v.as_i64().is_some_and(|i| {
            let min = schema["minimum"].as_i64().unwrap_or(i64::MIN);
            let max = schema["maximum"].as_i64().unwrap_or(i64::MAX);
            (min..=max).contains(&i)
        }),
        Some("array") => v
            .as_array()
            .is_some_and(|items| items.iter().all(|v| conforms(&schema["items"], v))),
        Some("string") => v.as_str().is_some_and(|s| match schema["format"].as_str() {
            Some("uuid") => Uuid::parse_str(s).is_ok_and(|id| id.to_string() == s),
            Some("uri") => reqwest::Url::parse(s).is_ok(),
            Some("date-time") => chrono::DateTime::parse_from_rfc3339(s).is_ok(),
            _ => valid(s, schema["maxLength"].as_u64().unwrap_or(u64::MAX) as usize),
        }),
        _ => false,
    }
}
pub(crate) fn catalog_body() -> Value {
    let entries = MEMBERS
        .iter()
        .map(|&name| {
            let (args, success, _) = schema(name);
            let key = if WRITES.contains(&name) {"principal, case, generation, operation, key, expected and normalized input; replay committed result before guard comparison"} else if name == "provision" {
                "principal + registry + idempotencyKey; same title reopens, changed title conflicts"
            } else {
                "correlation only"
            };
            let (binding, lifecycle, profile) = match name {
                op if decisions::READS.contains(&op)=>("visible case, immutable subject","authorized historical reads","decisions"),
                op if decisions::WRITES.contains(&op)=>(if op=="complete"{"named submitter"}else if op=="decide-plan"{"eligible human"}else{"owner"},"open or private replay","decisions"),
                op if generations::WRITES.contains(&op)=>(if generations::HUMAN.contains(&op){"answering human"}else{"owner"},"active case, exact subject and plan","generations"),
                "evidence-authority"|"case-evidence"=>("owner","exact generation under locked journal cut","generations"),
                "owner-status"=>("owner or named human","observed generation","generations"),
                "restore-status"=>("owner","current address and generation","restore"),
                "activate"=>("owner","verified destination, sealed sequence and signed verifier authorization","restore"),
                "retire"=>("source owner","sealed cut and verified destination; same-key only after intent","archive"),
                "status"=>("owner","generation and sealed sequence, physical read on published cuts","archive"),
                op if crate::archive::ARCHIVE_WRITES.contains(&op)=>("owner","exact generation, head for tombstone, sealed sequence for publication","archive"),
                "case-recovery"=>("owner or participating worker","exact case generation","bindings"),
                "start-child"=>("parent worker","active generation, exact head, edition and plan","bindings"),
                "recover-start"=>("original worker","private receipt under original acquisition identity","bindings"),
                "process-checkpoint"=>("owner","exact case generation","definitions"),
                "definition-profile"|"validate-definition"|"process-result"=>("visible case","exact case generation","definitions"),
                "publish-definition"|"invoke-definition"=>("owner","active or private replay","definitions"),
                "reflect" => ("public", "installed", "registry"),
                "provision" => ("authenticated principal", "new or replay", "registry"),
                "list" | "open" => ("visible cases", "visible", "registry"),
                "candidates" => ("worker", "active", "reads"),
                "submission-context"=>("assigned submitter","live grant at the observed head","ownership"),
                "ready" => ("worker", "active work only; empty when inactive", "reads"),
                "show" | "resolve-pin" => (
                    "visible case, exact address and generation",
                    "non-retired",
                    "reads",
                ),
                _ if ownership::OPS.contains(&name)=> (if ownership::WORKER_OPS.contains(&name){"named worker"}else if matches!(name,"expire"|"cancel-handoff"){"recipient or owner"}else{"owner"},"active exact occurrence and run","ownership"),
                _ if WRITES.contains(&name) || READS.contains(&name)=>("owner","active writes, authorized private replay","guards"),
                _ => unreachable!(),
            };
            json!({
                "name":name, "id":path(name), "rev":fingerprint(&member(name)),
                "profile":profile, "safe":safe(name), "key":key,
                "binding":binding, "lifecycle":lifecycle,
                "guard": crate::workflow::guards::description(name),
                "arguments":args, "success":success, "example":example(name)
            })
        })
        .collect::<Vec<_>>();
    json!({
        "package":"bpim.casefile", "version":VERSION, "authority":authority(),
        "core":{"version":super::wire::VERSION,"revision":BDP_REVISION},
        "required":["registry","reads","guards","ownership","decisions","generations"], "optional":["definitions",definitions::portable::PROFILE,definitions::portable::CASEFILE_PROFILE],"mounted":definitions::portable::FEATURES,"nativeDefinitions":definitions::PROFILE,
        "scope":"/casefile/", "data":"/scopes/{uuid}/",
        "limits":{"bytes":6291456,"contextBytes":16384,"key":"^[A-Za-z0-9_-]{1,200}$"},
        "transport":{
            "method":"POST", "suffix":"/-/call", "mime":"application/json",
            "authentication":"Bearer except public reflection", "redirects":false,
            "coreRequest":"Request", "coreReply":"Reply",
            "schemaDialect":"https://json-schema.org/draft/2020-12/schema"
        },
        "members":entries,
        "problems":{"media":"application/problem+json","schema":"Problem","retry":"Use Core retry. On uncertain delivery preserve the original key."},
        "packageErrors":{
            "incompatible-installation":"stop before dispatch",
            "invalid-parameter":"fix the closed request or case binding",
            "request-conflict":"keep the original title or use a different key",
            "stale-generation":"reopen the same case and inspect state"
        },
        "failure":failure_schema(),
        "failureExample":{"kind":"failure","error":{"kind":"bpim.casefile","code":"request-conflict","retry":"after-state-change"}},
        "http":{
            "200":"success", "409":"declared failure; inspect error before retry",
            "400":"Core invalid arguments", "401":"authenticate", "403":"insufficient role",
            "404":"absent or hidden", "405":"unsupported", "406":"accept JSON",
            "413":"reduce the request", "415":"send JSON", "503":"retry after delay with original key"
        }
    })
}
pub(crate) fn representation(id: &str) -> Option<Value> {
    let (kind, body) = if id == CATALOG {
        ("bpim.casefile.catalog", catalog_body())
    } else {
        let name = MEMBERS.iter().find(|name| path(name) == id)?;
        ("operation", member(name))
    };
    json!({"id":{"id":id,"rev":fingerprint(&body)},"type":kind,"authority":{"scope":"uri","id":CORE_DOCUMENT,"rev":BDP_REVISION},"body":body,"metadata":{},"createdAt":"2026-01-01T00:00:00Z","provenance":{"principals":[],"inception":"unknown","committedAt":"2026-01-01T00:00:00Z"},"storageClass":"intrinsic"}).into()
}
fn decode<T: DeserializeOwned>(v: &Value) -> Result<T> {
    serde_json::from_value(v.clone()).map_err(|_| Error::Invalid)
}
pub(crate) fn process_profile(address: &Value) -> Value {
    json!({"native":definitions::profile(address.as_str().unwrap_or_default()),"casefile":{"profile":definitions::portable::CASEFILE_PROFILE,"features":definitions::portable::CASEFILE_FEATURES,"format":definitions::portable::CASEFILE,"plan_format":definitions::portable::CASEFILE_PLAN,"target":"process","scope":address,"attempts":2,"maxBytes":definitions::MAX_BYTES},"mounted":{"profile":definitions::portable::PROFILE,"features":definitions::portable::FEATURES,"format":definitions::portable::FORMAT,"plan_format":definitions::portable::PLAN,"target":"process","scope":address,"attempts":2,"maxBytes":definitions::MAX_BYTES}})
}
async fn dispatch(actor: &Session, name: &str, args: &Value, key: &str) -> Result<Value> {
    let value = match name {
        "provision" => json!(
            actor
                .register_case(
                    Provision {
                        key: key.into(),
                        title: decode(&args["title"])?
                    },
                    true
                )
                .await?
        ),
        "submission-context" => {
            actor
                .submission_context(
                    &decode(&args["case"])?,
                    &decode(&args["attempt"])?,
                    &decode(&args["head"])?,
                )
                .await?
        }
        entry if decisions::READS.contains(&entry) => json!(
            actor
                .decision_record(&decode(&args["case"])?, entry, &decode(&args["reference"])?)
                .await?
        ),
        "definition-profile" | "validate-definition" | "process-result" => {
            let case: Case = decode(&args["case"])?;
            let actual = actor.open(&case.id).await?;
            if actual.generation != case.generation {
                return Err(Error::Guard("stale-generation"));
            }
            if actual.address != case.address {
                return Err(Error::Invalid);
            }
            match name {
                "definition-profile" => process_profile(&args["case"]["address"]),
                "validate-definition" => {
                    definitions::portable::validate(&decode(&args["definition"])?)?
                }
                _ => {
                    let r = actor.resolve(&case, &decode(&args["reference"])?).await?;
                    if r.kind != "bpim/submission" || r.body["dispatch"].is_null() {
                        return Err(Error::Missing);
                    }
                    json!(r)
                }
            }
        }
        "evidence-authority" | "case-evidence" => {
            actor
                .case_export(&decode(&args["case"])?, name == "evidence-authority")
                .await?
        }
        "owner-status" => {
            actor
                .owner_status(
                    &decode(&args["case"])?,
                    args["owner"].as_str().ok_or(Error::Invalid)?,
                )
                .await?
        }
        "case-recovery" | "recover-start" => {
            actor
                .child_cut(&decode(&args["case"])?, name == "recover-start")
                .await?
        }
        "process-checkpoint" => actor.process_checkpoint(&decode(&args["case"])?).await?,
        "restore-status" => {
            let case: Case = decode(&args["case"])?;
            let mut tx = actor.locked(&case.id).await?;
            let (live, scope, owner, _) = actor.descriptor(&mut tx, &case.id).await?;
            if !owner {
                return Err(Error::Refused("owner-required"));
            }
            let (managed, _) = actor.fence(&mut tx, &case, name, "status").await?;
            if case.address != live.address
                || case.generation != live.generation
                || (!managed && !actor.retained_intent(&mut tx, &live).await?)
            {
                return Err(Error::Guard("stale-generation"));
            }
            actor
                .restore_action(tx, &case, name, "status", json!({"scope_id":scope}))
                .await?
        }
        "status" => {
            let case: Case = decode(&args["case"])?;
            let tx = actor.locked(&case.id).await?;
            actor
                .managed_archive(tx, &case, "status", &args["cut"].to_string(), None)
                .await?
        }
        "guard-state" => actor.guard_state(&decode(&args["case"])?).await?,
        "history" => json!(
            actor
                .history(
                    &decode(&args["case"])?,
                    args["id"].as_str().ok_or(Error::Invalid)?
                )
                .await?
        ),
        "list" => json!(actor.list().await?),
        "open" => json!(actor.open(&decode(&args["id"])?).await?),
        "candidates" => json!(actor.candidates().await?),
        "ready" | "show" | "resolve-pin" => {
            let case: Case = decode(&args["case"])?;
            let actual = actor.open(&case.id).await?;
            if actual.generation != case.generation {
                return Err(Error::Guard("stale-generation"));
            }
            if actual.address != case.address {
                return Err(Error::Invalid);
            }
            if name == "ready" {
                let result = actor.ready(&case.id).await?;
                if result.case.generation != case.generation {
                    return Err(Error::Guard("stale-generation"));
                }
                if result.case.address != case.address {
                    return Err(Error::Invalid);
                }
                json!(result)
            } else {
                let pin: Reference = decode(&args["reference"])?;
                if pin.scope.as_ref().is_some_and(|s| s != &case.address)
                    || (name == "resolve-pin" && (pin.rev.is_none() || pin.scope.is_none()))
                {
                    return Err(Error::Invalid);
                }
                json!({"case":actual,"resource":actor.resolve(&actual,&pin).await?})
            }
        }
        _ => return Err(Error::Missing),
    };
    Ok(value)
}
pub(super) async fn call(
    provider: &Provider,
    id: &str,
    headers: &HeaderMap,
    raw: &[u8],
) -> Checked<Response> {
    let name = *MEMBERS
        .iter()
        .find(|name| path(name) == id)
        .ok_or(NOT_FOUND)?;
    invoke(provider, name, headers, raw).await
}

async fn invoke(
    provider: &Provider,
    name: &'static str,
    headers: &HeaderMap,
    raw: &[u8],
) -> Checked<Response> {
    let actor = if name == "reflect" {
        None
    } else {
        Some(origin_session(provider, headers)?)
    };
    negotiate(headers, "application/json")?;
    let input = envelope(parse_unique(raw)?)?;
    let call = Uuid::new_v4().to_string();
    let context = context_for_call(headers, &input, &call)?;
    let args = &input["arguments"];
    let (s, _, _) = schema(name);
    if !conforms(&s, args) {
        return Err(INVALID);
    }
    let key = string(&input["idempotencyKey"])?;
    if key.len() > 200 {
        return Err(INVALID);
    }
    // Only synthetic slots described by the public exercise are identifiable.
    // No principal string or credential can be emitted by this code.
    let slot = match actor.as_ref().map(|session| session.principal.as_str()) {
        None => "public",
        Some("owner") => "owner",
        Some("worker") => "worker",
        Some("outsider") => "submitter",
        Some("reviewer") => "reviewer",
        Some("second") => "second",
        Some(_) => "other",
    };
    let observed = |mut response: Response, settlement: &'static str, refusal| {
        response.extensions_mut().insert(CasefileMethod {
            operation: name,
            actor: slot,
            settlement,
            refusal,
        });
        response
    };
    let mut refusal = None;
    let mut effect = if name == "provision" {
        "registry"
    } else {
        "read"
    };
    let outcome = if let Some(actor) = actor {
        let result = if WRITES.contains(&name) {
            let request: GuardedCommand = decode(args)?;
            let header_metadata = one(headers, "bdp-metadata")?
                .map(|m| parse_unique(m.as_bytes()))
                .transpose()?;
            let binding = json!({"cause":input.get("causedBy").and_then(Value::as_str).or(context.inherited),"calledBy":input.get("calledBy"),"metadata":input.get("metadata").or(header_metadata.as_ref()),"provenance":context.provenance});
            match actor.guarded_call(name, key, &request, binding).await {
                Ok(committed) => {
                    let message = settle(
                        json!({"outcome":{"kind":"success","value":committed.value},"callId":committed.call_id,"transaction":committed.transaction,"cause":committed.cause}),
                        false,
                    )?;
                    return Ok(observed(message, "receipt", None));
                }
                Err(e) => Err(e),
            }
        } else {
            dispatch(&actor, name, args, key).await
        };
        match result {
            Ok(v) => json!({"kind":"success","value":v}),
            Err(e @ (Error::Conflict | Error::Guard(_))) => {
                let (settlement, code) = if let Error::Guard(code) = &e {
                    ("guard", *code)
                } else {
                    ("conflict", "request-conflict")
                };
                effect = settlement;
                refusal = Some(code);
                json!({"kind":"failure","error":{"kind":"bpim.casefile","code":e.to_string(),"retry":"after-state-change"}})
            }
            // A profile validator can reject the supplied bindings after
            // structural decoding. Keep its private field paths off the wire.
            Err(Error::Definition { field, .. })
                if name == "invoke-definition"
                    && (field == "bindings" || field.starts_with("bindings.")) =>
            {
                return Err(Error::Invalid.into());
            }
            Err(e) => return Err(e.into()),
        }
    } else {
        json!({"kind":"success","value":MEMBERS.iter().map(|name|member(name)).collect::<Vec<_>>()})
    };
    let message = settle(
        json!({"outcome":outcome,"callId":call,"cause":context.cause}),
        false,
    )?;
    Ok(observed(message, effect, refusal))
}
