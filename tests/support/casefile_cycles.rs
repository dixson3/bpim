//! Shared-edition guard scenarios. Only the public client supplies runtime facts.
use super::*;
use crate::processes::{
    casefile_mounts::{LEAF, PLAN_A, PLAN_B},
    casefile_pair,
};

pub(super) async fn install(s: &Setup, prior: &Value, id: &str, mut request: Value) -> Value {
    request["id"] = json!(id);
    let revision = call(s, id, "put-revision", json!({(id):null}), request).await;
    let decision = call(
        s,
        &format!("set-{id}"),
        "propose-plan",
        json!({(ACTIVE):prior["active"]["rev"],(POLICY):prior["policy"]["rev"]}),
        json!({"plan":revision,"base":prior["active"]}),
    )
    .await;
    json!({"plan":revision,"active":decision["active"],"policy":prior["policy"]})
}

pub(super) async fn shared(s: &Setup) -> (Value, Value, Value) {
    paired(s, false).await
}
async fn paired(s: &Setup, use_gate: bool) -> (Value, Value, Value) {
    let setup = stage(s, false).await;
    let api = s.http.casefile().await.unwrap();
    let [a, b] = if use_gate {
        crate::processes::assemble_pair(&api, &s.case, LEAF, true).await
    } else {
        casefile_pair(&api, &s.case, LEAF).await
    };
    let base = install(s, &setup, "edition-A", a).await;
    let owner = new_task(s, &base, "ticket").await;
    let dependent = new_task(s, &base, "publish").await;
    call(
        s,
        "edge",
        "add-dependency",
        json!({"ticket":owner["rev"],"publish":dependent["rev"]}),
        json!({"dependent":"publish","prerequisite":"ticket"}),
    )
    .await;
    let api = s.http.casefile().await.unwrap();
    let child = head(&api, &s.case, "publish").await;
    let enabled = call(
        s,
        "enable",
        "enable-guard",
        json!({"ticket":owner["rev"],"publish":child["rev"],"workflow/guard/ticket":null}),
        json!({"owner":owner,"dependent":child}),
    )
    .await;
    let sealed = begin(&api, &s.case, &enabled, &base, "seal-guard", "issue-A").await;
    (base, b, sealed)
}

pub(super) async fn review_result(
    s: &Setup,
    installed: &Value,
    g: &Value,
    verdict: &str,
) -> (Value, Assignment) {
    let review = &g["state"]["review"];
    let task = &review["steps"]["audit"]["occurrence"];
    let client = s.http.casefile().await.unwrap();
    let producer = client
        .show(&s.case, task["id"].as_str().unwrap(), None)
        .await
        .unwrap()
        .body["dispatch"]
        .clone();
    let (a, grant) = acquire(s, task).await;
    let mut request = finish(&a, &grant, installed, verdict, Value::Null);
    request.expected[review["run"]["id"].as_str().unwrap()] = review["run"]["rev"].clone();
    if verdict == "failed" {
        request.input["submission"]["evidence"]["reason"] = json!("required audit failed");
    }
    if verdict == "passed" {
        request.input["submission"]["evidence"]["result"] = json!({"producer":producer,"attempt":grant["attempt"],"digest":producer["digest"],"outputs":{"report":"accepted"}});
    }
    let http = Client::new(&s.base, "other-key".into()).unwrap();
    let api = http.casefile().await.unwrap();
    let receipt = api
        .guarded("complete", &format!("settle-{}", a.run), &request)
        .await
        .unwrap()
        .value;
    let replay = api
        .guarded("complete", &format!("settle-{}", a.run), &request)
        .await
        .unwrap()
        .value;
    assert_eq!(receipt, replay);
    (receipt, a)
}

#[tokio::test]
async fn shared_profile_work_reopens_once_then_exhausts() {
    let s = Setup::start().await;
    let c = &s.case;
    let owner = s.http.casefile().await.unwrap();
    let setup = stage(&s, false).await;
    let [a, _] = casefile_pair(&owner, c, LEAF).await;
    let definition = &a["body"]["work_binding"]["definition"];
    let base = install(&s, &setup, "edition-A", a.clone()).await;
    let prerequisite = new_task(&s, &base, "ticket").await;
    let dependent = new_task(&s, &base, "publish").await;
    call(
        &s,
        "edge",
        "add-dependency",
        json!({"ticket":prerequisite["rev"],"publish":dependent["rev"]}),
        json!({"dependent":"publish","prerequisite":"ticket"}),
    )
    .await;
    let one = owner.guarded("invoke-definition","ordinary-process",&cmd(c,json!({(ACTIVE):base["active"]["rev"]}),json!({"definition":definition,"plan":base["plan"],"target":"process","bindings":{}}))).await.unwrap().value;
    let mut task = one["steps"]["do"]["occurrence"].clone();
    let http = Client::new(&s.base, "other-key".into()).unwrap();
    let delegate = http.casefile().await.unwrap();
    let mut prior_attempt = Value::Null;
    let mut run = one["run"].clone();
    let mut previous = None;
    for ordinal in 1..=2 {
        let assignment = Assignment::allow(&owner, c, &task, "worker", "outsider").await;
        let lease = s
            .agent
            .casefile()
            .await
            .unwrap()
            .guarded(
                "claim",
                &format!("retry-{}", assignment.run),
                &assignment.cmd(previous.as_ref(), json!({"duration_seconds":240})),
            )
            .await
            .unwrap()
            .value;
        assert_ne!(lease["attempt"], prior_attempt);
        prior_attempt = lease["attempt"].clone();
        let mut failure = finish(&assignment, &lease, &base, "failed", Value::Null);
        failure.expected[run["id"].as_str().unwrap()] = run["rev"].clone();
        let failed = delegate
            .guarded("complete", &format!("failure-{ordinal}"), &failure)
            .await
            .unwrap();
        assert_eq!(
            delegate
                .guarded("complete", &format!("failure-{ordinal}"), &failure)
                .await
                .unwrap(),
            failed
        );
        previous = Some(failed.value["head"].clone());
        task = failed.value["occurrence"].clone();
        run = failed.value["process_run"].clone();
        let state = owner
            .show(c, run["id"].as_str().unwrap(), None)
            .await
            .unwrap();
        assert_eq!(
            state.body["steps"]["do"]["attempts"]
                .as_array()
                .unwrap()
                .len(),
            ordinal
        );
        assert_eq!(
            state.body["state"],
            if ordinal == 1 { "open" } else { "exhausted" }
        );
        assert_eq!(
            state.body["steps"]["do"]["state"],
            if ordinal == 1 { "open" } else { "failed" }
        );
    }
    assert!(
        s.agent
            .casefile()
            .await
            .unwrap()
            .ready(c)
            .await
            .unwrap()
            .ready
            .iter()
            .all(|item| item.id != task["id"].as_str().unwrap())
    );
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Branch {
    AwaitAnswer,
    AwaitReview,
    FailedReview,
}
#[tokio::test]
async fn b_waits_for_an_answer() {
    cycle(Branch::AwaitAnswer).await;
}
#[tokio::test]
async fn b_waits_for_required_audit() {
    cycle(Branch::AwaitReview).await;
}
#[tokio::test]
async fn b_stops_after_one_failed_audit() {
    cycle(Branch::FailedReview).await;
}

/// Exercise link validation independently of byte authentication. Only an
/// isolated in-memory test authority signs these copies under its own anchor.
fn validate_links(doc: &Value, trust: &case_evidence::Anchor, live: &Value) {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let signer = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
    let admit = |mut candidate: Value| {
        let mut pinned = trust.clone();
        pinned.issuer = URL_SAFE_NO_PAD.encode(signer.public_key().as_ref());
        candidate["issuer"] = json!(pinned.issuer);
        let canonical = serde_json::to_vec(&candidate).unwrap();
        let signature = signer.sign(&canonical);
        let raw = serde_json::to_vec(
            &json!({"document":candidate,"signature":URL_SAFE_NO_PAD.encode(signature.as_ref())}),
        )
        .unwrap();
        pinned.digest = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(&raw));
        case_evidence::Reader::verify(&raw, &pinned)
    };
    assert!(admit(doc.clone()).is_ok());
    for hook in ["approval", "review"] {
        let head = &live["runs"][hook];
        let rev = head["id"]["rev"].as_str().unwrap();
        for field in head["body"]["outputs"].as_object().unwrap().keys() {
            for link in ["value", "digest", "producer", "attempt", "submission"] {
                let mut changed = doc.clone();
                changed["resources"][rev]["body"]["outputs"][field][link] = Value::Null;
                assert!(admit(changed).is_err(), "{hook} {field} {link}");
            }
        }
        for field in [
            "selector",
            "plan_pin",
            "cycle",
            "dependency_pin",
            "consumer_subject",
            "generation",
            "definition",
        ] {
            let mut changed = doc.clone();
            changed["resources"][rev]["body"]["context"][field] = Value::Null;
            assert!(admit(changed).is_err(), "{hook} {field}");
        }
    }
}

async fn live_pin(api: &CasefileClient<'_>, c: &Case, reference: &Value) -> Resource {
    let row = api
        .show(
            c,
            reference["id"].as_str().unwrap(),
            serde_json::from_value(reference["rev"].clone()).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(json!(row.id), *reference);
    row
}
async fn cycle(branch: Branch) {
    history_cycle(branch, false).await;
}
#[tokio::test]
async fn reviewer_bound_approval_across_histories() {
    history_cycle(Branch::AwaitAnswer, true).await;
}
async fn history_cycle(branch: Branch, use_gate: bool) {
    let mut s = Setup::start().await;
    let (a, revision, first) = paired(&s, use_gate).await;
    let api = s.http.casefile().await.unwrap();
    let c = &s.case;
    assert_eq!(
        first["state"]["consumer_subject"],
        format!(
            "{:x}",
            <sha2::Sha256 as sha2::Digest>::digest(PLAN_A.as_bytes())
        )
    );
    let observed = human_answer(&s, &first, "approve", "a").await;
    review_result(&s, &a, &first, "passed").await;
    let closed = api
        .guarded(
            "close-occurrence",
            "close-a",
            &gate(c, &observed, json!({})),
        )
        .await
        .unwrap()
        .value;
    assert_eq!(closed["state"]["state"], "closed");

    let prior = api.owner_status(c, "ticket").await.unwrap();
    let b = install(&s, &a, "edition-B", revision).await;
    let fresh = begin(&api, c, &closed, &b, "reopen-occurrence", "reopen").await;
    let g = &fresh["state"];
    assert_eq!(g["cycle"], 2);
    assert_eq!(g["owner"]["id"], first["state"]["owner"]["id"]);
    assert_ne!(g["subject"], first["state"]["subject"]);
    assert_ne!(g["plan"], a["plan"]);
    assert_eq!(
        g["consumer_subject"],
        format!(
            "{:x}",
            <sha2::Sha256 as sha2::Digest>::digest(PLAN_B.as_bytes())
        )
    );
    for (label, selector) in [("review", "inspect"), ("approval", "signoff")] {
        let invocation = api
            .show(c, g[label]["invocation"]["id"].as_str().unwrap(), None)
            .await
            .unwrap();
        let dispatch = &invocation.body;
        assert_eq!(dispatch["definition"], g["binding"]["policy"]["review"]);
        assert_eq!(dispatch["generation"], c.generation);
        assert_eq!(dispatch["selector"], selector);
        assert_eq!(dispatch["hook"], label);
        assert_eq!(dispatch["subject"], "ticket");
        assert_eq!(dispatch["cycle"], 2);
        assert_eq!(dispatch["parameters"]["subject"], g["consumer_subject"]);
        assert_eq!(dispatch["plan"], b["plan"]);
        assert_eq!(dispatch["guard"]["subject"], g["subject"]);
        assert_eq!(g[label]["template"], first["state"][label]["template"]);
        assert_ne!(g[label]["run"], first["state"][label]["run"]);
    }
    assert_ne!(g["review"]["template"], g["approval"]["template"]);
    assert_ne!(g["review"]["run"], g["approval"]["run"]);
    let failed = branch == Branch::FailedReview;
    let partial = if branch == Branch::AwaitAnswer {
        review_result(&s, &b, &fresh, "passed").await;
        fresh.clone()
    } else {
        human_answer(&s, &fresh, "approve", "b").await
    };
    let blocked = api.owner_status(c, "ticket").await.unwrap();
    assert_eq!(
        blocked["blockers"],
        if branch == Branch::AwaitAnswer {
            json!(["answer", "approval"])
        } else {
            json!(["review"])
        }
    );
    let before = observe(&mut s.admin, c).await;
    assert!(
        api.guarded(
            "close-occurrence",
            "not-ready",
            &gate(c, &partial, json!({}))
        )
        .await
        .is_err()
    );
    assert_eq!(before, observe(&mut s.admin, c).await);
    let mut acknowledgement_head = Value::Null;
    let mut completed_assignment = None;
    let settled = if branch == Branch::AwaitAnswer {
        human_answer(&s, &partial, "approve", "b").await
    } else {
        let (acknowledgement, assignment) =
            review_result(&s, &b, &fresh, if failed { "failed" } else { "passed" }).await;
        if failed {
            completed_assignment = Some(assignment);
            acknowledgement_head = acknowledgement["head"].clone();
            assert_eq!(acknowledgement["digest"].as_str().unwrap().len(), 64);
        }
        partial
    };
    let closing = gate(c, &settled, json!({}));
    if failed {
        let before = observe(&mut s.admin, c).await;
        assert!(
            api.guarded("close-occurrence", "incomplete", &closing)
                .await
                .is_err()
        );
        assert_eq!(before, observe(&mut s.admin, c).await);
        let task = &g["review"]["steps"]["audit"]["occurrence"];
        let live = api
            .show(c, task["id"].as_str().unwrap(), None)
            .await
            .unwrap();
        assert_eq!(live.body["state"], "failed");
        assert!(live.body.get("prior_failure").is_none());
        let ready = s.agent.casefile().await.unwrap().ready(c).await.unwrap();
        assert!(ready.ready.is_empty());
        let mut assignment = completed_assignment.unwrap();
        assignment.task = json!(live.id);
        let forbidden =
            assignment.cmd(Some(&acknowledgement_head), json!({"duration_seconds":120}));
        let before = observe(&mut s.admin, c).await;
        assert!(
            s.agent
                .casefile()
                .await
                .unwrap()
                .guarded("claim", "no-second-attempt", &forbidden)
                .await
                .is_err()
        );
        assert_eq!(before, observe(&mut s.admin, c).await);
    } else {
        let accepted = api
            .guarded("close-occurrence", "close-b", &closing)
            .await
            .unwrap()
            .value;
        assert_eq!(accepted["state"]["state"], "closed");
    }
    let live = api.owner_status(c, "ticket").await.unwrap();
    assert_eq!(
        live["blockers"],
        if failed { json!(["review"]) } else { json!([]) }
    );
    assert_eq!(
        live["states"]["review"],
        if failed { "exhausted" } else { "completed" }
    );
    assert_eq!(live["states"]["approval"], "completed");
    assert_eq!(
        live["owner"]["body"]["state"],
        if failed { "guarded" } else { "completed" }
    );
    assert_eq!(
        live["dependent"]["body"]["state"],
        if failed { "waiting" } else { "open" }
    );
    let approval = &live["runs"]["approval"]["body"];
    let answer = api
        .show(c, live["state"]["decision"]["id"].as_str().unwrap(), None)
        .await
        .unwrap();
    let expected = json!({"actor":answer.body["actor"],"choice":answer.body["choice"],"request":g["request"]["id"],"subject":g["consumer_subject"]});
    let confirmation = api
        .show(
            c,
            live["state"]["observation"]["id"].as_str().unwrap(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(confirmation.body["submission"]["outputs"], expected);
    assert_eq!(approval["outputs"].as_object().unwrap().len(), 4);
    for (name, value) in expected.as_object().unwrap() {
        let field = &approval["outputs"][name];
        assert_eq!(field["value"], *value);
        assert_eq!(field["producer"], confirmation.body["dispatch"]);
        assert_eq!(field["attempt"], live["state"]["grant"]);
        assert_eq!(field["submission"], live["state"]["observation"]);
        assert_eq!(field["digest"], confirmation.body["digest"]);
    }
    let review = &live["runs"]["review"]["body"];
    let attempts = review["steps"]["audit"]["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 1);
    let record = api
        .show(c, attempts[0]["submission"]["id"].as_str().unwrap(), None)
        .await
        .unwrap();
    if failed {
        assert_eq!(review["outputs"], json!({}));
        assert_eq!(
            record.body["submission"]["evidence"]["reason"],
            "required audit failed"
        );
        assert_eq!(attempts[0]["verdict"], "failed");
    } else {
        assert_eq!(review["outputs"]["report"]["value"], "accepted");
    }
    let earlier = api
        .show(
            c,
            closed["guard"]["id"].as_str().unwrap(),
            serde_json::from_value(closed["guard"]["rev"].clone()).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(earlier.body, closed["state"]);
    s.restart_with(Setup::config(&s.app, &s.base)).await;
    let c = &s.case;
    let api = s.http.casefile().await.unwrap();
    assert_eq!(api.owner_status(c, "ticket").await.unwrap(), live);
    let evidence = api.case_evidence(c).await.unwrap();
    let trust = evidence.anchor().clone();
    let public = evidence.view();
    let doc = public.document();
    if branch == Branch::AwaitReview {
        validate_links(doc, &trust, &live);
    }
    let checkpoint = api.process_checkpoint(c).await.unwrap();
    assert_eq!(checkpoint["cursor"], trust.cursor);
    assert_eq!(doc["cursor"], trust.cursor);
    assert_eq!(doc["discovery"]["store"], trust.store);
    assert_eq!(
        doc["discovery"]["definitions"],
        api.definition_profile(c).await.unwrap()
    );
    for (name, rows) in [
        ("heads", "heads"),
        ("revisions", "resources"),
        ("artifacts", "artifacts"),
    ] {
        assert_eq!(doc["counts"][name], doc[rows].as_object().unwrap().len());
    }
    assert_eq!(
        doc["counts"]["events"],
        doc["events"].as_array().unwrap().len()
    );
    let mut snapshots = Vec::new();
    for cycle in [&prior, &live] {
        let state = &cycle["state"];
        for reference in [
            &cycle["guard"],
            &state["plan"],
            &state["active"],
            &state["binding"]["plan_pin"],
            &state["request"],
            &state["decision"],
            &state["grant"],
            &state["observation"],
            &state["owner"],
            &state["dependent"],
            &state["closure"],
        ] {
            if !reference.is_null() {
                snapshots.push(live_pin(&api, c, reference).await);
            }
        }
        for hook in ["review", "approval"] {
            let body = &cycle["runs"][hook]["body"];
            for reference in [
                &state[hook]["invocation"],
                &state[hook]["template"],
                &body["context"]["definition"],
                &body["context"]["dependency_pin"],
            ] {
                snapshots.push(live_pin(&api, c, reference).await);
            }
            let run = api
                .show(c, state[hook]["run"]["id"].as_str().unwrap(), None)
                .await
                .unwrap();
            assert_eq!(run.body, *body);
            snapshots.push(run);
            for step in body["steps"].as_object().unwrap().values() {
                snapshots.push(live_pin(&api, c, &step["occurrence"]).await);
                for trial in step["attempts"].as_array().unwrap() {
                    for field in ["attempt", "submission", "outcome"] {
                        snapshots.push(live_pin(&api, c, &trial[field]).await);
                    }
                }
            }
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("relocated");
    std::fs::write(&path, evidence.bytes()).unwrap();
    let mut altered = evidence.bytes().to_vec();
    altered[0] ^= 1;
    assert!(case_evidence::Reader::verify(&altered, &trust).is_err());
    let mut other = trust.clone();
    other.cursor += 1;
    assert!(case_evidence::Reader::verify(evidence.bytes(), &other).is_err());
    let mut other = trust.clone();
    other.discovery_digest.clear();
    assert!(case_evidence::Reader::verify(evidence.bytes(), &other).is_err());
    let expected_counts = doc["counts"].clone();
    drop(evidence);
    drop(s);
    let copy = case_evidence::Reader::open(&path, &trust).unwrap();
    let local: Case = serde_json::from_value(copy.document()["case"].clone()).unwrap();
    let close = gate(&local, &settled, json!({}));
    assert!(matches!(
        copy.guarded("close-occurrence", "forbidden", &close),
        Err(Error::Refused("read-only-evidence"))
    ));

    assert_eq!(copy.owner_status("ticket").unwrap(), live);
    assert_eq!(copy.document()["counts"], expected_counts);
    assert_eq!(copy.document()["cursor"], trust.cursor);
    for row in snapshots {
        assert_eq!(copy.resolve(&row.id).unwrap(), row);
        let artifact = match row.kind.as_str() {
            "bpim/workflow-definition" => Some((
                "editions",
                row.body["source"].as_str().unwrap().as_bytes().to_vec(),
            )),
            "bpim/plan" => Some((
                "plans",
                row.body["mounted_plan"]["source"]
                    .as_str()
                    .unwrap()
                    .as_bytes()
                    .to_vec(),
            )),
            "bpim/submission" => Some((
                "results",
                serde_json::to_vec(&row.body["submission"]).unwrap(),
            )),
            _ => None,
        };
        if let Some((base, bytes)) = artifact {
            assert_eq!(
                copy.artifact(&format!("{base}/{}", row.id.rev)).unwrap(),
                bytes
            );
        }
    }
}
