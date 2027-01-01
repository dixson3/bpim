//! Synthetic public Client commands adapted from tests/decisions.rs and
//! tests/support/{ownership,delivery,settlement,continuation}.rs. No runtime handles.
use super::*;
use bpim::Error;
use serde_json::Value;
type Step<T> = Result<T, Error>;
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

struct Setup<'a> {
    case: Case,
    http: &'a Client,
    agent: &'a Client,
    human: &'a Client,
    submitter: &'a Client,
}
fn cmd(c: &Case, expected: Value, input: Value) -> GuardedCommand {
    GuardedCommand {
        case: c.clone(),
        expected,
        input,
    }
}
fn policy(c: &Case, required: bool, state: &Value) -> GuardedCommand {
    cmd(
        c,
        json!({(POLICY):state["policy"]["rev"],(ACTIVE):state["active"]["rev"]}),
        json!({"gates":{"review":{"required":required,"approvers":["reviewer","second"]}},"plan_gate":"review","legacy_base":null}),
    )
}
async fn put(s: &Setup<'_>, id: &str, kind: &str) -> Step<Value> {
    Ok(s.http
        .casefile()
        .await?
        .guarded(
            "put-revision",
            id,
            &cmd(
                &s.case,
                json!({(id):null}),
                json!({"id":id,"kind":kind,"body":{"purpose":id}}),
            ),
        )
        .await?
        .value)
}
async fn propose(s: &Setup<'_>, base: &Value, id: &str) -> Step<Value> {
    let p = put(s, id, "plan").await?;
    Ok(s.http
        .casefile()
        .await?
        .guarded(
            "propose-plan",
            &format!("suggest-{id}"),
            &cmd(
                &s.case,
                json!({(ACTIVE):base["active"]["rev"],(POLICY):base["policy"]["rev"]}),
                json!({"base":base["active"],"plan":p}),
            ),
        )
        .await?
        .value)
}
async fn view(api: &CasefileClient<'_>, c: &Case, op: &str, p: &Value) -> Step<Value> {
    let r = Reference {
        id: p["id"].as_str().ok_or(Error::Invalid)?.into(),
        scope: Some(c.address.clone()),
        rev: Some(serde_json::from_value(p["rev"].clone()).map_err(|_| Error::Invalid)?),
    };
    Ok(api.decision_record(c, op, &r).await?.body)
}
async fn vote_command(
    api: &CasefileClient<'_>,
    c: &Case,
    proposal: &Value,
    decision: &str,
) -> Step<GuardedCommand> {
    let stored = view(api, c, "proposal", proposal).await?;
    let mut expected = json!({(ACTIVE):stored["base"]["rev"],(proposal["id"].as_str().ok_or(Error::Invalid)?):proposal["rev"]});
    for item in stored["obligations"].as_array().ok_or(Error::Invalid)? {
        expected[item["id"].as_str().ok_or(Error::Invalid)?] = item["rev"].clone();
    }
    Ok(cmd(
        c,
        expected,
        json!({"proposal":proposal,"base":stored["base"],"decision":decision}),
    ))
}
fn finish(a: &Assignment, lease: &Value, base: &Value, verdict: &str) -> Step<GuardedCommand> {
    let input = json!({"attempt":lease["attempt"],"head":lease["head"],"run":a.pin,"occurrence":a.task,"token":null,"base":base["active"],"submission":{"commit":SHA,"verdict":verdict,"refs":[],"evidence":{"report":"assertions","opaque":{"scope":"urn:opaque"}},"amendment":null}});
    let mut expected = json!({(ACTIVE):base["active"]["rev"]});
    for pin in [&a.task, &lease["attempt"], &lease["head"], &a.pin] {
        expected[pin["id"].as_str().ok_or(Error::Invalid)?] = pin["rev"].clone();
    }
    Ok(cmd(&a.case, expected, input))
}
struct Assignment {
    case: Case,
    run: String,
    pin: Value,
    task: Value,
}
impl Assignment {
    async fn allow(
        owner: &CasefileClient<'_>,
        case: &Case,
        task: &Value,
        worker: &str,
        submitter: &str,
    ) -> Step<Self> {
        let run = Uuid::new_v4().to_string();
        let input = json!({"run":run,"worker":worker,"submitter":submitter,"occurrence":task});
        let expected = json!({(task["id"].as_str().ok_or(Error::Invalid)?):task["rev"],(format!("workflow/run/{run}")):null});
        let pin = owner
            .guarded(
                "authorize-run",
                &run,
                &GuardedCommand {
                    case: case.clone(),
                    expected,
                    input,
                },
            )
            .await?
            .value;
        Ok(Self {
            case: case.clone(),
            task: task.clone(),
            run,
            pin,
        })
    }
    fn cmd(&self, head: Option<&Value>, extra: Value) -> Step<GuardedCommand> {
        let mut input = json!({"run":self.run,"occurrence":self.task});
        let mut expected = json!({(self.pin["id"].as_str().ok_or(Error::Invalid)?):self.pin["rev"],(self.task["id"].as_str().ok_or(Error::Invalid)?):self.task["rev"],(format!("workflow/ownership/{}",self.task["id"].as_str().ok_or(Error::Invalid)?)):head.map(|p|p["rev"].clone())});
        for (k, v) in extra.as_object().ok_or(Error::Invalid)? {
            input[k] = v.clone();
        }
        Ok(GuardedCommand {
            case: self.case.clone(),
            expected: expected.take(),
            input,
        })
    }
}
const PARENT: &str = include_str!("../../../tests/fixtures/definitions/delivery/parent.edn");
const CHILD: &str = include_str!("../../../tests/fixtures/definitions/delivery/child.edn");

fn fingerprint(bindings: &Value) -> String {
    format!(
        "{:x}",
        <sha2::Sha256 as sha2::Digest>::digest(bindings.to_string().as_bytes())
    )
}
async fn edition(
    api: &CasefileClient<'_>,
    c: &Case,
    name: &str,
    source: &str,
) -> Step<(Value, Value)> {
    let data = Definition {
        name: name.into(),
        source_id: format!("delivery/{name}.edn"),
        format: portable::FORMAT.into(),
        source: source.into(),
    };
    let info = api.validate_definition(c, &data).await?;
    let proof = api
        .guarded(
            "publish-definition",
            name,
            &cmd(c, json!({(format!("definition/{name}")):null}), json!(data)),
        )
        .await?
        .value;
    Ok((proof, info))
}

struct Delivery {
    installed: Value,
    process: Value,
    child: Value,
    proposal: Value,
    run: Value,
    command: GuardedCommand,
}
impl Delivery {
    async fn prepare(s: &Setup<'_>, ttl: i64) -> Step<Self> {
        let c = &s.case;
        let policy_pin = json!(s.http.casefile().await?.show(c, POLICY, None).await?.id);
        let base = json!({"active":s.http.casefile().await?.show(c,ACTIVE,None).await?.id,"policy":policy_pin});
        let owner = s.http.casefile().await?;
        let (process, _) = edition(&owner, c, "delivery", PARENT).await?;
        let (child, checked) = edition(&owner, c, "build", CHILD).await?;
        let subject = format!(
            "{:x}",
            <sha2::Sha256 as sha2::Digest>::digest(b"proposed delivery")
        );
        let definition = json!({"id":"plan","kind":"plan","body":{"formula_pins":[process,child],"subject":"delivery","owner":"controller","hook":"work","child_hooks":{"implementation":{"parent":process,"step":"implementation","child":child,"selector":"build","digest":checked["digest"],"subject":subject,"cycle":1}}}});
        let plan = owner
            .guarded(
                "put-revision",
                "plan",
                &cmd(c, json!({"plan":null}), definition),
            )
            .await?
            .value;
        let active = owner
            .guarded(
                "propose-plan",
                "active",
                &cmd(
                    c,
                    json!({(ACTIVE):base["active"]["rev"],(POLICY):base["policy"]["rev"]}),
                    json!({"base":base["active"],"plan":plan}),
                ),
            )
            .await?
            .value;
        let installed = json!({"active":active["active"],"policy":base["policy"],"plan":plan});
        let config = owner
            .guarded(
                "configure-policy",
                "require-review",
                &policy(c, true, &installed),
            )
            .await?
            .value;
        let proposal = propose(
            s,
            &json!({"active":installed["active"],"policy":config["policy"]}),
            "candidate",
        )
        .await?;

        let mut scenario = Self {
            installed,
            process,
            child,
            proposal,
            run: Value::Null,
            command: cmd(c, json!({}), json!({})),
        };
        let (run, command) = scenario.parent(s, "delivery-one", ttl).await?;
        scenario.run = run;
        scenario.command = command;
        Ok(scenario)
    }
    async fn parent(&self, s: &Setup<'_>, key: &str, ttl: i64) -> Step<(Value, GuardedCommand)> {
        let c = &s.case;
        let owner = s.http.casefile().await?;
        let plan = &self.installed["plan"];
        let parent = owner
            .guarded(
                "invoke-definition",
                key,
                &cmd(
                    c,
                    json!({(ACTIVE):self.installed["active"]["rev"]}),
                    json!({"definition":self.process,"plan":plan,"target":"process","bindings":{}}),
                ),
            )
            .await?
            .value;
        let row = &parent["steps"]["implementation"]["occurrence"];
        let assignment = Assignment::allow(&owner, c, row, "worker", "outsider").await?;
        let worker = s.agent.casefile().await?;
        let lease = worker
            .guarded(
                "claim",
                &format!("get-{}", assignment.run),
                &assignment.cmd(None, json!({"duration_seconds":ttl}))?,
            )
            .await?
            .value;
        let subject = format!(
            "{:x}",
            <sha2::Sha256 as sha2::Digest>::digest(b"proposed delivery")
        );
        let input = json!({"subject":subject});
        let head = &lease["head"];
        let request = cmd(
            c,
            json!({(ACTIVE):self.installed["active"]["rev"],(row["id"].as_str().ok_or(Error::Invalid)?):row["rev"],(head["id"].as_str().ok_or(Error::Invalid)?):head["rev"]}),
            json!({"parent":parent["invocation"],"occurrence":row,"head":head,"run":assignment.pin,"attempt":lease["attempt"],"plan":plan,"definition":self.child,"hook":"implementation","cycle":1,"subject":subject,"bindings":input,"input_digest":fingerprint(&input),"token":lease["token"]}),
        );
        Ok((parent, request))
    }
}

async fn child_packet(
    s: &Setup<'_>,
    case: &Case,
    start: &Value,
    verdict: &str,
) -> Step<(String, GuardedCommand, Value)> {
    let master = s.http;
    let actor = s.agent;
    let row = &start["steps"]["verify"]["occurrence"];
    let owner = master.casefile().await?;
    let dispatch = owner
        .show(case, row["id"].as_str().ok_or(Error::Invalid)?, None)
        .await?
        .body["dispatch"]
        .clone();
    let assignment = Assignment::allow(&owner, case, row, "worker", "outsider").await?;
    let lease = actor
        .casefile()
        .await?
        .guarded(
            "claim",
            &format!("get-{}", assignment.run),
            &assignment.cmd(None, json!({"duration_seconds":300}))?,
        )
        .await?
        .value;
    let mut done = finish(
        &assignment,
        &lease,
        &json!({"active":dispatch["approved"]}),
        if verdict == "held" { "failed" } else { verdict },
    )?;
    done.expected[start["child"]["id"].as_str().ok_or(Error::Invalid)?] =
        start["child"]["rev"].clone();
    if verdict == "held" {
        done.input["submission"]["evidence"]["hold"] = json!({"subject":dispatch["consumer_subject"],"reviewer":"reviewer","remaining":["verify-commit","check-effects"],"effects":"synthetic workspace retained after interruption"});
    }
    if !dispatch["parent_link"]["release"].is_null() {
        done.input["submission"]["evidence"]["satisfied"] = json!({"release":dispatch["parent_link"]["release"],"verify-commit":SHA,"check-effects":"verified original workspace and retained observations"});
    }
    if verdict == "passed" {
        done.input["submission"]["evidence"]["result"] = json!({"producer":dispatch,"attempt":lease["attempt"],"digest":dispatch["digest"],"outputs":{"commit":SHA}});
    }
    Ok((format!("tested-{}", assignment.run), done, lease))
}
async fn test_child(s: &Setup<'_>, case: &Case, start: &Value, verdict: &str) -> Step<Value> {
    let (key, done, _) = child_packet(s, case, start, verdict).await?;
    Ok(s.submitter
        .casefile()
        .await?
        .guarded("complete", &key, &done)
        .await?
        .value)
}
async fn advance(s: &Setup<'_>, case: &Case, task: &Value) -> Step<()> {
    let master = s.http;
    let actor = s.agent;
    let worker = actor.casefile().await?;
    let caller = s.submitter;
    let owner = master.casefile().await?;
    let submitter = caller.casefile().await?;

    let assignment = Assignment::allow(&owner, case, task, "worker", "outsider").await?;
    let grant = owner
        .show(
            case,
            assignment.pin["id"].as_str().ok_or(Error::Invalid)?,
            None,
        )
        .await?;
    let intent = &grant.body["intent"];

    let lease = worker
        .guarded(
            "claim",
            &format!("claim-{}", assignment.run),
            &assignment.cmd(None, json!({"duration_seconds":120}))?,
        )
        .await?
        .value;
    let dispatch = owner
        .show(case, task["id"].as_str().ok_or(Error::Invalid)?, None)
        .await?
        .body["dispatch"]
        .clone();
    let run = owner
        .show(case, dispatch["run"].as_str().ok_or(Error::Invalid)?, None)
        .await?;
    let mut request = finish(
        &assignment,
        &lease,
        &json!({"active":dispatch["approved"]}),
        "passed",
    )?;
    request.expected[&run.id.id] = json!(run.id.rev);
    let evidence = &mut request.input["submission"]["evidence"];
    evidence["result"] = json!({"producer":dispatch,"attempt":lease["attempt"],"digest":dispatch["digest"],"outputs":{"evidence":assignment.pin["id"]}});
    evidence["observation"] = json!({"intent":assignment.pin,"action":intent["action"],"case":case.id,"generation":case.generation,"occurrence":task,"attempt":lease["attempt"],"subject":intent["subject"],"actor":"outsider","precondition":intent["precondition"],"result":intent["expected"]});
    let key = intent["action"].as_str().ok_or(Error::Invalid)?;
    submitter.guarded("complete", key, &request).await?;
    Ok(())
}

async fn script(s: &Setup<'_>, held: bool) -> Step<Value> {
    let c = &s.case;
    let story = Delivery::prepare(s, 300).await?;
    let owner = s.http.casefile().await?;
    let worker = s.agent.casefile().await?;
    let human = s.human.casefile().await?;
    let started = worker.start_child("original", &story.command).await?;
    let vote = vote_command(&owner, c, &story.proposal["proposal"], "reject").await?;
    if !held {
        test_child(s, c, &started.value, "passed").await?;
    }
    human.guarded("decide-plan", "resolve", &vote).await?;
    if held {
        test_child(s, c, &started.value, "held").await?;
        let pending = worker.recover_case(&c.id).await?;
        let row = &pending["bindings"][0];
        let subject = row["continuation"]["request"]["body"]["subject"]
            .as_str()
            .ok_or(Error::Invalid)?;
        let ballot = CasefileClient::continuation_decision(c, row, subject, "continue")?;
        human
            .guarded("decide-plan", "approve-continuation", &ballot)
            .await?;
        let released = worker.recover_case(&c.id).await?;
        let child = &released["bindings"][0]["continuation"]["release"]["body"]["child"];
        test_child(
            s,
            c,
            &json!({"child":child["run"],"steps":child["steps"]}),
            "passed",
        )
        .await?;
    }
    let parent = story.run["invocation"]["id"]
        .as_str()
        .ok_or(Error::Invalid)?;
    let settle = worker.settlement_command(&c.id, parent).await?;
    s.submitter
        .casefile()
        .await?
        .guarded("complete", "settle", &settle)
        .await?;
    for phase in ["integrate", "retain", "cleanup"] {
        let snapshot = worker.recover_case(&c.id).await?;
        let row = &snapshot["bindings"][0];
        advance(s, c, &row["parent"]["body"]["steps"][phase]["occurrence"]).await?;
    }
    worker.recover_case(&c.id).await
}
impl Live {
    pub async fn delivery_story(&self, mode: &str) -> R {
        check(matches!(mode, "normal" | "held"), "bad_story")?;
        let scenario = Setup {
            case: self.case.clone().ok_or("not_open")?,
            http: &self.http,
            agent: &self.worker,
            human: &self.human,
            submitter: &self.submitter,
        };
        script(&scenario, mode == "held").await.map_err(refusal)
    }
}

mod interruption;
