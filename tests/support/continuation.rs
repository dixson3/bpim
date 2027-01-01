//! Scripted clients perform no external repository or tracker operations.
use super::*;
use delivery::Delivery;
use settlement::{phase, test_child};

pub(super) fn decision(case: &Case, row: &Value, verdict: &str) -> GuardedCommand {
    let subject = row["continuation"]["request"]["body"]["subject"]
        .as_str()
        .unwrap();
    CasefileClient::continuation_decision(
        case,
        row,
        subject,
        match verdict {
            "approve" => "continue",
            "reject" => "stop",
            _ => panic!("unexpected choice"),
        },
    )
    .unwrap()
}

pub(super) async fn client_phase(base: &str, case: &Case, row: &Value, phase: &str) {
    let state = &row["continuation"];
    let original = &row["binding"]["body"]["child"];
    match phase {
        "hold" => {
            test_child(
                base,
                case,
                &json!({"child":original["run"],"steps":original["steps"]}),
                "held",
            )
            .await;
        }
        "pending" => {
            assert_eq!(state["request"]["body"]["state"], "pending");
            assert!(state["release"].is_null());
            assert_eq!(row["delivery"]["ready"], false);
        }
        "approve" => {
            let reviewer = Client::new(base, "human-key".into()).unwrap();
            reviewer
                .casefile()
                .await
                .unwrap()
                .guarded(
                    "decide-plan",
                    "authorized-continuation",
                    &decision(case, row, "approve"),
                )
                .await
                .unwrap();
        }
        "resume" => {
            let child = &state["release"]["body"]["child"];
            assert_ne!(original["invocation"], child["invocation"]);
            assert_eq!(state["decision"]["body"]["principal"], "reviewer");
            test_child(
                base,
                case,
                &json!({"child":child["run"],"steps":child["steps"]}),
                "passed",
            )
            .await;
        }
        "settle" => {
            let intent = settlement::recover(base, &case.id).await;
            let caller = Client::new(base, "other-key".into()).unwrap();
            let api = caller.casefile().await.unwrap();
            let reply = api.guarded("complete", "settle", &intent).await.unwrap();
            assert_eq!(reply.value["successor"], row["delivery"]["successor"]);
            assert_eq!(
                reply,
                api.guarded("complete", "settle", &intent).await.unwrap()
            );
        }
        "integrate" | "retain" | "cleanup" => {
            let commit = &row["delivery"]["settlement"]["output"]["value"];
            assert_eq!(*commit, SHA);
            let step = &row["parent"]["body"]["steps"][phase]["occurrence"];
            advance(base, case, step, commit).await;
        }
        "partial" => {
            assert_eq!(
                row["effects"]["integration"]["receipt"]["body"]["result"],
                "integrated"
            );
            assert_eq!(row["effects"]["cleanup"]["status"], "pending");
            assert_eq!(row["effects"]["cleanup"]["ready"], false);
            assert_eq!(row["effects"]["retention"]["ready"], true);
            assert!(row["effects"]["cleanup"]["receipt"].is_null());
            assert_eq!(row["delivery"]["state"], "completed");
        }
        "terminal" => {
            let mut receipts = std::collections::BTreeSet::new();
            let mut subjects = std::collections::BTreeSet::new();
            for action in ["integration", "retention", "cleanup"] {
                let entry = &row["effects"][action];
                let receipt = &entry["receipt"];
                assert!(receipts.insert(receipt["id"]["id"].as_str().unwrap()));
                assert!(subjects.insert(receipt["body"]["subject"].to_string()));
                assert_eq!(entry["intent"]["id"], receipt["body"]["intent"]);
                assert_eq!(
                    entry["intent"]["body"]["intent"]["subject"],
                    receipt["body"]["subject"]
                );
                assert_eq!(entry["audit"]["body"]["receipt"], receipt["id"]);
                assert_eq!(entry["audit"]["body"]["actor"], "outsider");
                assert_eq!(entry["submission"]["id"], receipt["body"]["submission"]);
            }
            assert_eq!(
                row["effects"]["cleanup"]["receipt"]["body"]["precondition"],
                row["effects"]["retention"]["receipt"]["id"]
            );
            assert_eq!(
                row["effects"]["integration"]["receipt"]["body"]["subject"],
                SHA
            );
            let worker = Client::new(base, "worker-key".into()).unwrap();
            assert!(
                worker
                    .casefile()
                    .await
                    .unwrap()
                    .ready(case)
                    .await
                    .unwrap()
                    .ready
                    .is_empty()
            );
        }
        _ => panic!("unknown phase"),
    }
}

async fn advance(base: &str, case: &Case, task: &Value, commit: &Value) {
    let master = Client::new(base, "owner-key".into()).unwrap();
    let actor = Client::new(base, "worker-key".into()).unwrap();
    let caller = Client::new(base, "other-key".into()).unwrap();
    let owner = master.casefile().await.unwrap();
    let worker = actor.casefile().await.unwrap();
    let submitter = caller.casefile().await.unwrap();
    assert_eq!(
        json!(worker.ready(case).await.unwrap().ready),
        json!([task])
    );
    let assignment = Assignment::allow(&owner, case, task, "worker", "outsider").await;
    let grant = owner
        .show(case, assignment.pin["id"].as_str().unwrap(), None)
        .await
        .unwrap();
    let intent = &grant.body["intent"];
    assert_eq!(intent["commit"], *commit);
    let lease = worker
        .guarded(
            "claim",
            &format!("claim-{}", assignment.run),
            &assignment.cmd(None, json!({"duration_seconds":120})),
        )
        .await
        .unwrap()
        .value;
    let dispatch = owner
        .show(case, task["id"].as_str().unwrap(), None)
        .await
        .unwrap()
        .body["dispatch"]
        .clone();
    let run = owner
        .show(case, dispatch["run"].as_str().unwrap(), None)
        .await
        .unwrap();
    let mut request = finish(
        &assignment,
        &lease,
        &json!({"active":dispatch["approved"]}),
        "passed",
        Value::Null,
    );
    request.expected[&run.id.id] = json!(run.id.rev);
    let evidence = &mut request.input["submission"]["evidence"];
    evidence["result"] = json!({"producer":dispatch,"attempt":lease["attempt"],"digest":dispatch["digest"],"outputs":{"evidence":assignment.pin["id"]}});
    evidence["observation"] = json!({"intent":assignment.pin,"action":intent["action"],"case":case.id,"generation":case.generation,"occurrence":task,"attempt":lease["attempt"],"subject":intent["subject"],"actor":"outsider","precondition":intent["precondition"],"result":intent["expected"]});
    let key = intent["action"].as_str().unwrap();
    for field in [
        "intent",
        "subject",
        "actor",
        "case",
        "generation",
        "action",
        "occurrence",
        "precondition",
        "result",
    ] {
        let mut forged = request.clone();
        forged.input["submission"]["evidence"]["observation"][field] = json!("substitution");
        assert!(submitter.guarded("complete", field, &forged).await.is_err());
    }
    let ack = submitter.guarded("complete", key, &request).await.unwrap();
    assert_eq!(
        ack,
        submitter.guarded("complete", key, &request).await.unwrap()
    );
    let mut changed = request.clone();
    changed.input["submission"]["evidence"]["observation"]["action"] = json!("unrelated");
    assert!(
        submitter
            .guarded("complete", "second-receipt", &changed)
            .await
            .is_err()
    );
    assert!(worker.guarded("complete", key, &request).await.is_err());
}

pub(super) async fn held(s: &Setup, ttl: i64) -> Delivery {
    let d = Delivery::prepare(s, ttl).await;
    let actor = s.agent.casefile().await.unwrap();
    let original = actor.start_child("original", &d.command).await.unwrap();
    assert_eq!(
        original,
        actor.start_child("original", &d.command).await.unwrap()
    );
    settlement::resolve(s, &d).await;
    phase(s, "continuation-hold").await;
    phase(s, "continuation-pending").await;
    d
}

#[tokio::test]
async fn expired_original_stays_held() {
    let mut s = Setup::decision_fixture().await;
    let d = held(&s, 18).await;
    let actor = s.agent.casefile().await.unwrap();
    let initial = observe(&mut s.admin, &s.case).await;
    let before = actor.recover_case(&s.case.id).await.unwrap();
    let active = &before["bindings"][0];
    assert_eq!(active["ownership"]["current"]["original_active"], true);
    let end: chrono::DateTime<chrono::Utc> =
        serde_json::from_value(active["ownership"]["current"]["deadline"].clone()).unwrap();
    let now: chrono::DateTime<chrono::Utc> = serde_json::from_value(before["at"].clone()).unwrap();
    let delay = (end - now).num_milliseconds().max(0) as u64;
    tokio::time::sleep(std::time::Duration::from_millis(delay + 250)).await;
    let fresh = Client::new(&s.base, "worker-key".into()).unwrap();
    let api = fresh.casefile().await.unwrap();
    let expired = api.recover_case(&s.case.id).await.unwrap();
    let row = &expired["bindings"][0];
    assert_eq!(row["ownership"]["current"]["effective"], "expired");
    assert_eq!(row["ownership"]["current"]["original_active"], false);
    assert_eq!(row["delivery"]["hold"], true);
    assert_eq!(row["delivery"]["state"], "open");
    assert_eq!(row["delivery"]["ready"], false);
    assert_eq!(row["continuation"], active["continuation"]);
    assert_eq!(row["continuation"]["state"], "pending");
    assert_eq!(row["run"], active["run"]);
    assert_eq!(row["binding"], active["binding"]);
    assert_eq!(initial, observe(&mut s.admin, &s.case).await);
    let human = voters(&s).0;
    let vote = decision(&s.case, row, "approve");
    let delegate = human.casefile().await.unwrap();
    assert!(
        delegate
            .guarded("decide-plan", "expired", &vote)
            .await
            .is_err()
    );
    let before_secret = observe(&mut s.admin, &s.case).await;
    let secret = api.recover_starts(&s.case.id).await.unwrap();
    assert_eq!(before_secret, observe(&mut s.admin, &s.case).await);
    let historical = api
        .replay_child_start(&secret["bindings"][0])
        .await
        .unwrap();
    assert_eq!(historical.value["binding"], row["binding"]["id"]);
    let replayed = observe(&mut s.admin, &s.case).await;
    s.require_guard(
        "start-child",
        "worker",
        &api.start_child("expired-restart", &d.command)
            .await
            .unwrap_err(),
    );
    assert_eq!(replayed, observe(&mut s.admin, &s.case).await);
    let assigned = Assignment::allow(
        &s.http.casefile().await.unwrap(),
        &s.case,
        &d.command.input["occurrence"],
        "worker",
        "outsider",
    )
    .await;
    let claim = api
        .guarded(
            "claim",
            "replacement",
            &assigned.cmd(
                Some(&d.command.input["head"]),
                json!({"duration_seconds":120}),
            ),
        )
        .await
        .unwrap()
        .value;
    let mut relaunch = d.command.clone();
    for field in ["attempt", "token", "head"] {
        relaunch.input[field] = claim[field].clone();
    }
    relaunch.input["run"] = assigned.pin.clone();
    relaunch.expected[claim["head"]["id"].as_str().unwrap()] = claim["head"]["rev"].clone();
    assert!(api.start_child("new-claim", &relaunch).await.is_err());
    assert!(
        delegate
            .guarded("decide-plan", "attempt-changed", &vote)
            .await
            .is_err()
    );
    let mut acceptance = finish(&assigned, &claim, &d.installed, "passed", Value::Null);
    acceptance.expected[d.run["run"]["id"].as_str().unwrap()] = d.run["run"]["rev"].clone();
    let dispatch = &row["owner"]["body"]["dispatch"];
    acceptance.input["submission"]["evidence"]["result"] = json!({"producer":dispatch,"attempt":claim["attempt"],"digest":dispatch["digest"],"outputs":{"evidence":"budget-approved"}});
    let caller = Client::new(&s.base, "other-key".into()).unwrap();
    assert!(
        caller
            .casefile()
            .await
            .unwrap()
            .guarded("complete", "takeover", &acceptance)
            .await
            .is_err()
    );
    let prior = observe(&mut s.admin, &s.case).await;
    let cut = api.recover_case(&s.case.id).await.unwrap();
    assert_eq!(cut["bindings"][0]["continuation"], row["continuation"]);
    assert_eq!(cut["bindings"][0]["delivery"]["hold"], true);
    assert!(api.ready(&s.case).await.unwrap().ready.is_empty());
    assert_eq!(prior, observe(&mut s.admin, &s.case).await);
    s.require_dispatch(
        "expired-hold",
        &[
            ("case-recovery", "200", "read"),
            ("recover-start", "200", "read"),
            ("ready", "200", "read"),
            ("start-child", "409", "guard"),
        ],
    );
    s.stop().await;
}

#[tokio::test]
async fn stopped_request_cannot_launch_another_run() {
    let mut s = Setup::decision_fixture().await;
    let d = held(&s, 180).await;
    let actor = s.agent.casefile().await.unwrap();
    let snapshot = actor.recover_case(&s.case.id).await.unwrap();
    let original = &snapshot["bindings"][0];
    let human = voters(&s).0;
    let api = human.casefile().await.unwrap();
    let stop = decision(&s.case, original, "reject");
    let ballot = api.guarded("decide-plan", "decline", &stop).await.unwrap();
    let committed = observe(&mut s.admin, &s.case).await;
    assert_eq!(
        ballot,
        api.guarded("decide-plan", "decline", &stop).await.unwrap()
    );
    assert_eq!(committed, observe(&mut s.admin, &s.case).await);
    let later = decision(&s.case, original, "approve");
    for key in ["decline", "override"] {
        let error = api.guarded("decide-plan", key, &later).await.unwrap_err();
        if key == "decline" {
            assert!(matches!(error, Error::Conflict));
        } else {
            s.require_guard("decide-plan", "reviewer", &error);
        }
        assert_eq!(committed, observe(&mut s.admin, &s.case).await);
    }
    let closed = actor.recover_case(&s.case.id).await.unwrap();
    let row = &closed["bindings"][0];
    assert_eq!(row["continuation"]["state"], "stopped");
    assert_eq!(
        row["continuation"]["decision"]["id"],
        ballot.value["decision"]
    );
    assert!(row["continuation"]["release"]["body"]["child"].is_null());
    assert_eq!(
        row["continuation"]["held"],
        original["continuation"]["held"]
    );
    assert_eq!(row["binding"], original["binding"]);
    let retry = actor
        .start_child("another-key", &d.command)
        .await
        .unwrap_err();
    s.require_guard("start-child", "worker", &retry);
    assert_eq!(committed, observe(&mut s.admin, &s.case).await);
    assert!(actor.ready(&s.case).await.unwrap().ready.is_empty());
    assert_eq!(
        closed["cursor"],
        actor.recover_case(&s.case.id).await.unwrap()["cursor"]
    );
    assert_eq!(committed, observe(&mut s.admin, &s.case).await);
    s.require_dispatch(
        "stopped-review",
        &[
            ("decide-plan", "200", "receipt"),
            ("decide-plan", "409", "conflict"),
            ("case-recovery", "200", "read"),
            ("ready", "200", "read"),
        ],
    );
    s.stop().await;
}

#[tokio::test]
async fn authorized_replacement() {
    let mut s = Setup::decision_fixture().await;
    let vote = approved_history(&s).await;
    let after = observe(&mut s.admin, &s.case).await;
    let reviewer = voters(&s).0;
    let api = reviewer.casefile().await.unwrap();
    let replay = api
        .guarded("decide-plan", "authorized-continuation", &vote)
        .await
        .unwrap();
    let row = s
        .agent
        .casefile()
        .await
        .unwrap()
        .recover_case(&s.case.id)
        .await
        .unwrap();
    let link = &row["bindings"][0]["continuation"];
    assert_eq!(
        link["invocation"]["body"]["parent_link"]["release"]["decision"],
        replay.value["decision"]
    );
    assert_eq!(link["decision"]["body"]["decision"], "approve");
    assert_eq!(after, observe(&mut s.admin, &s.case).await);
    let mut substituted = vote.clone();
    substituted.input["decision"] = json!("reject");
    assert!(matches!(
        api.guarded("decide-plan", "authorized-continuation", &substituted)
            .await,
        Err(Error::Conflict)
    ));
    assert_eq!(after, observe(&mut s.admin, &s.case).await);
    assert_eq!(after, observe(&mut s.admin, &s.case).await);
    let run_id = link["invocation"]["id"].clone();
    assert!(!run_id.is_null());
    post_settlement(&s).await;
    let ended = observe(&mut s.admin, &s.case).await;
    assert_ne!(after, ended);
    let stable = api
        .guarded("decide-plan", "authorized-continuation", &vote)
        .await
        .unwrap();
    assert_eq!(replay, stable);
    let worker = s.agent.casefile().await.unwrap();
    let terminal = worker.recover_case(&s.case.id).await.unwrap();
    assert_eq!(terminal["bindings"].as_array().unwrap().len(), 1);
    let finalized = &terminal["bindings"][0]["continuation"];
    assert_eq!(finalized["invocation"]["id"], run_id);
    assert_eq!(
        finalized["invocation"]["body"]["parent_link"]["release"]["decision"],
        replay.value["decision"]
    );
    s.require_receipt_pair("decide-plan", "reviewer");
    assert_eq!(ended, observe(&mut s.admin, &s.case).await);
    s.require_dispatch(
        "approved-replacement",
        &[
            ("decide-plan", "200", "receipt"),
            ("decide-plan", "409", "conflict"),
            ("case-recovery", "200", "read"),
            ("complete", "200", "receipt"),
            ("start-child", "200", "receipt"),
        ],
    );
    s.stop().await;
}

#[tokio::test]
async fn normal_receipts() {
    let mut s = Setup::decision_fixture().await;
    let d = Delivery::prepare(&s, 300).await;
    let actor = s.agent.casefile().await.unwrap();
    let start = actor.start_child("original", &d.command).await.unwrap();
    let cut = observe(&mut s.admin, &s.case).await;
    let secret = actor.recover_starts(&s.case.id).await.unwrap();
    assert_eq!(secret["bindings"].as_array().unwrap().len(), 1);
    let cached = &secret["bindings"][0];
    assert_eq!(actor.replay_child_start(cached).await.unwrap(), start);
    assert_eq!(cut, observe(&mut s.admin, &s.case).await);
    let mut replaced = d.command.clone();
    replaced.input["cycle"] = json!(2);
    assert_ne!(replaced.input, d.command.input);
    assert!(matches!(
        actor.start_child("original", &replaced).await,
        Err(Error::Conflict)
    ));
    assert_eq!(cut, observe(&mut s.admin, &s.case).await);
    let owner = s.http.casefile().await.unwrap();
    assert!(matches!(
        owner.recover_starts(&s.case.id).await,
        Err(Error::Refused("forbidden"))
    ));
    assert_eq!(cut, observe(&mut s.admin, &s.case).await);
    settlement::submit_child(&s, &start.value, "passed").await;
    settlement::resolve(&s, &d).await;
    phase(&s, "continuation-settle").await;
    post_settlement(&s).await;
    let final_cut = observe(&mut s.admin, &s.case).await;
    let fresh = Client::new(&s.base, "worker-key".into()).unwrap();
    let resumed = fresh.casefile().await.unwrap();
    assert_eq!(resumed.replay_child_start(cached).await.unwrap(), start);
    let current = resumed.recover_case(&s.case.id).await.unwrap();
    let rows = current["bindings"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["binding"]["id"], start.value["binding"]);
    assert!(rows[0]["continuation"].is_null());
    assert_eq!(final_cut, observe(&mut s.admin, &s.case).await);
    s.require_receipt_pair("start-child", "worker");
    s.require_private_start();
    s.require_dispatch(
        "ordinary-receipts",
        &[
            ("start-child", "200", "receipt"),
            ("start-child", "409", "conflict"),
            ("recover-start", "200", "read"),
            ("case-recovery", "200", "read"),
        ],
    );
    s.stop().await;
}

/// Shared public fixture. Archive callers take their own cut after this returns.
pub(super) async fn history(s: &Setup, held_route: bool) -> Value {
    history_with_decision(s, held_route).await.0
}

pub(super) async fn history_with_decision(
    s: &Setup,
    held_route: bool,
) -> (Value, Option<GuardedCommand>) {
    let mut prior = None;
    if held_route {
        prior = Some(approved_history(s).await);
    } else {
        let d = Delivery::prepare(s, 300).await;
        let worker = s.agent.casefile().await.unwrap();
        let start = worker.start_child("original", &d.command).await.unwrap();
        settlement::submit_child(s, &start.value, "passed").await;
        settlement::resolve(s, &d).await;
        phase(s, "continuation-settle").await;
    }
    post_settlement(s).await;
    let worker = s.agent.casefile().await.unwrap();
    let cut = worker.recover_case(&s.case.id).await.unwrap();
    assert_eq!(cut["bindings"][0]["continuation"].is_object(), held_route);
    (cut, prior)
}

async fn approved_history(s: &Setup) -> GuardedCommand {
    let d = held(s, 300).await;
    let worker = s.agent.casefile().await.unwrap();
    let pending = worker.recover_case(&s.case.id).await.unwrap();
    let row = &pending["bindings"][0];
    let vote = decision(&s.case, row, "approve");
    let reviewer = voters(s).0;
    let authorized = reviewer.casefile().await.unwrap();
    let other = voters(s).1;
    let outsider = Client::new(&s.base, "other-key".into()).unwrap();
    for client in [&s.http, &s.agent, &other, &outsider] {
        assert!(
            client
                .casefile()
                .await
                .unwrap()
                .guarded("decide-plan", "impostor", &vote)
                .await
                .is_err()
        );
    }
    let other_case = s
        .session
        .provision(Provision {
            key: "unrelated".into(),
            title: "Unrelated".into(),
        })
        .await
        .unwrap();
    let mut moved = vote.clone();
    moved.case = other_case.clone();
    assert!(
        authorized
            .guarded("decide-plan", "foreign-request", &moved)
            .await
            .is_err()
    );
    assert!(
        CasefileClient::continuation_decision(
            &other_case,
            row,
            vote.input["continuation"].as_str().unwrap(),
            "continue"
        )
        .is_err()
    );
    assert!(
        CasefileClient::continuation_decision(
            &s.case,
            row,
            vote.input["continuation"].as_str().unwrap(),
            "budget"
        )
        .is_err()
    );
    let mut budget = vote.clone();
    budget.input["budget"] = json!(3);
    assert!(
        authorized
            .guarded("decide-plan", "budget", &budget)
            .await
            .is_err()
    );
    let mut missing = vote.clone();
    missing
        .input
        .as_object_mut()
        .unwrap()
        .remove("continuation");
    assert!(
        authorized
            .guarded("decide-plan", "implicit", &missing)
            .await
            .is_err()
    );
    let mut changed = vote.clone();
    changed.input["continuation"] = json!("f".repeat(64));
    assert!(
        authorized
            .guarded("decide-plan", "changed", &changed)
            .await
            .is_err()
    );
    let mut old = vote.clone();
    old.case.generation += 1;
    assert!(
        authorized
            .guarded("decide-plan", "old", &old)
            .await
            .is_err()
    );
    assert!(
        worker
            .settlement_command(&s.case.id, d.run["invocation"]["id"].as_str().unwrap())
            .await
            .is_err()
    );
    assert!(worker.ready(&s.case).await.unwrap().ready.is_empty());
    assert_eq!(
        pending["cursor"],
        worker.recover_case(&s.case.id).await.unwrap()["cursor"]
    );
    phase(s, "continuation-approve").await;
    let first = authorized
        .guarded("decide-plan", "authorized-continuation", &vote)
        .await
        .unwrap();
    assert_eq!(
        first,
        authorized
            .guarded("decide-plan", "authorized-continuation", &vote)
            .await
            .unwrap()
    );
    assert!(
        authorized
            .guarded("decide-plan", "another-release", &vote)
            .await
            .is_err()
    );
    assert!(
        authorized
            .guarded("decide-plan", "authorized-continuation", &changed)
            .await
            .is_err()
    );
    assert!(
        authorized
            .guarded("decide-plan", "reverse", &decision(&s.case, row, "reject"))
            .await
            .is_err()
    );
    let before_retry = worker.recover_case(&s.case.id).await.unwrap();
    let link = &before_retry["bindings"][0]["continuation"];
    assert_eq!(link["state"], "open");
    assert_eq!(
        link["release"]["body"]["context"],
        row["continuation"]["request"]["body"]["continuation"]
    );
    assert_eq!(link["release"]["body"]["request"], vote.input["proposal"]);
    assert_eq!(
        link["invocation"]["body"]["parent_link"]["release"]["decision"],
        first.value["decision"]
    );
    assert!(
        worker
            .settlement_command(&s.case.id, d.run["invocation"]["id"].as_str().unwrap())
            .await
            .is_err()
    );
    phase(s, "continuation-resume").await;
    let projected = settlement::recover(&s.base, &s.case.id).await;
    let delegate = outsider.casefile().await.unwrap();
    for key in [
        "release",
        "held",
        "decision",
        "invocation",
        "binding",
        "subject",
        "child",
    ] {
        let mut edited = projected.clone();
        edited.input["submission"]["evidence"]["settlement"][key] = row["invocation"]["id"].clone();
        assert!(delegate.guarded("complete", key, &edited).await.is_err());
    }
    assert!(worker.ready(&s.case).await.unwrap().ready.is_empty());
    phase(s, "continuation-settle").await;
    let request = settlement::recover(&s.base, &s.case.id).await;
    let actor = Client::new(&s.base, "other-key".into()).unwrap();
    let delegate = actor.casefile().await.unwrap();
    let reply = delegate
        .guarded("complete", "settle", &request)
        .await
        .unwrap();
    assert_eq!(
        reply.value["successor"],
        d.run["steps"]["integrate"]["occurrence"]
    );
    let reader = s.agent.casefile().await.unwrap();
    let recovered = reader.recover_case(&s.case.id).await.unwrap();
    assert_eq!(
        recovered["bindings"][0]["run"]["body"]["state"],
        "exhausted"
    );
    assert_eq!(
        recovered["bindings"][0]["continuation"]["run"]["body"]["state"],
        "completed"
    );
    let record = &recovered["bindings"][0];
    assert_eq!(
        record["continuation"]["decision"]["id"],
        first.value["decision"]
    );
    assert_eq!(
        record["continuation"]["decision_audit"]["id"],
        first.value["audit"]
    );
    assert_eq!(
        record["continuation"]["hold_audit"]["body"]["submission"],
        record["continuation"]["held_submission"]["id"]
    );
    assert_eq!(
        record["continuation"]["replacement_audit"]["body"]["submission"],
        record["continuation"]["submission"]["id"]
    );
    assert_eq!(
        record["continuation"]["decision_audit"]["body"]["actor"],
        "reviewer"
    );
    assert_eq!(
        record["continuation"]["evidence"]["id"],
        row["continuation"]["held"]["body"]["evidence"]
    );
    assert_eq!(
        record["delivery"]["settlement"]["release"],
        record["continuation"]["release"]["id"]
    );
    assert_eq!(
        record["delivery"]["settlement"]["held"],
        record["continuation"]["held"]["id"]
    );
    assert_eq!(record["continuation"]["held"], row["continuation"]["held"]);
    assert_ne!(
        record["continuation"]["held"]["body"]["attempt"],
        record["continuation"]["child_outcome"]["body"]["attempt"]
    );
    assert_eq!(record["ownership"]["current"]["original_active"], false);
    vote
}

pub(super) async fn post_settlement(s: &Setup) {
    for stage in ["integrate", "partial", "retain", "cleanup", "terminal"] {
        phase(s, &format!("continuation-{stage}")).await;
    }
}
