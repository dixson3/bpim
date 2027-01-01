use super::*;
use delivery::Delivery;

pub(super) async fn submit_child(s: &Setup, start: &Value, verdict: &str) -> Value {
    test_child(&s.base, &s.case, start, verdict).await
}
pub(super) async fn test_child(base: &str, case: &Case, start: &Value, verdict: &str) -> Value {
    let master = Client::new(base, "owner-key".into()).unwrap();
    let actor = Client::new(base, "worker-key".into()).unwrap();
    let row = &start["steps"]["verify"]["occurrence"];
    let owner = master.casefile().await.unwrap();
    let dispatch = owner
        .show(case, row["id"].as_str().unwrap(), None)
        .await
        .unwrap()
        .body["dispatch"]
        .clone();
    let assignment = Assignment::allow(&owner, case, row, "worker", "outsider").await;
    let lease = actor
        .casefile()
        .await
        .unwrap()
        .guarded(
            "claim",
            &format!("get-{}", assignment.run),
            &assignment.cmd(None, json!({"duration_seconds":300})),
        )
        .await
        .unwrap()
        .value;
    let mut done = finish(
        &assignment,
        &lease,
        &json!({"active":dispatch["approved"]}),
        if verdict == "held" { "failed" } else { verdict },
        Value::Null,
    );
    done.expected[start["child"]["id"].as_str().unwrap()] = start["child"]["rev"].clone();
    if verdict == "held" {
        done.input["submission"]["evidence"]["hold"] = json!({"subject":dispatch["consumer_subject"],"reviewer":"reviewer","remaining":["verify-commit","check-effects"],"effects":"synthetic workspace retained after interruption"});
    }
    if !dispatch["parent_link"]["release"].is_null() {
        done.input["submission"]["evidence"]["satisfied"] = json!({"release":dispatch["parent_link"]["release"],"verify-commit":SHA,"check-effects":"verified original workspace and retained observations"});
    }
    if verdict == "passed" {
        done.input["submission"]["evidence"]["result"] = json!({"producer":dispatch,"attempt":lease["attempt"],"digest":dispatch["digest"],"outputs":{"commit":SHA}});
    }
    let client = Client::new(base, "other-key".into()).unwrap();
    if verdict == "held" || dispatch["parent_link"]["release"].is_object() {
        let api = client.casefile().await.unwrap();
        for field in ["remaining", "subject", "reviewer", "effects"] {
            let mut forged = done.clone();
            let data = &mut forged.input["submission"]["evidence"];
            if verdict == "held" {
                data["hold"][field] = json!("");
            } else {
                data["satisfied"]["release"][field] = json!("substitution");
            }
            assert!(api.guarded("complete", field, &forged).await.is_err());
        }
        if verdict != "held" {
            let mut unsigned = done.clone();
            unsigned.input["submission"]["evidence"]
                .as_object_mut()
                .unwrap()
                .remove("satisfied");
            assert!(
                api.guarded("complete", "missing-new-checks", &unsigned)
                    .await
                    .is_err()
            );
        }
        let key = &format!("tested-{}", assignment.run);
        let response = api.guarded("complete", key, &done).await.unwrap();
        assert_eq!(response, api.guarded("complete", key, &done).await.unwrap());
        return response.value;
    }
    client
        .casefile()
        .await
        .unwrap()
        .guarded("complete", &format!("tested-{}", assignment.run), &done)
        .await
        .unwrap()
        .value
}

fn generic(s: &Setup, d: &Delivery) -> GuardedCommand {
    let input = &d.command.input;
    let assignment = Assignment {
        case: s.case.clone(),
        task: input["occurrence"].clone(),
        pin: input["run"].clone(),
        run: input["run"]["id"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_owned(),
    };
    let mut done = finish(&assignment, input, &d.installed, "passed", Value::Null);
    done.expected[d.run["run"]["id"].as_str().unwrap()] = d.run["run"]["rev"].clone();
    done
}

pub(super) async fn phase(s: &Setup, name: &str) {
    let output = script(s, name, None).await;
    assert!(output.status.success(), "{name}");
}

async fn script(s: &Setup, name: &str, initial: Option<&GuardedCommand>) -> std::process::Output {
    use std::process::Stdio;
    let mut process = tokio::process::Command::new(std::env::current_exe().unwrap());
    let mut child = process
        .args(["--exact", "settlement::interrupted_success", "--nocapture"])
        .env_clear()
        .env("DELIVERY_PHASE", name)
        .env("DELIVERY_ORIGIN", &s.base)
        .env("DELIVERY_CASE", s.case.id.0.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    if let Some(first) = initial {
        use tokio::io::AsyncWriteExt;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(first).unwrap())
            .await
            .unwrap();
    }
    child.wait_with_output().await.unwrap()
}

async fn scripted_client(phase: String) {
    let base = std::env::var("DELIVERY_ORIGIN").unwrap();
    let id = CaseId(Uuid::parse_str(&std::env::var("DELIVERY_CASE").unwrap()).unwrap());
    let client = Client::new(&base, "worker-key".into()).unwrap();
    let api = client.casefile().await.unwrap();
    if phase == "start" {
        // Only the originating process receives its initial dispatch. No saved
        // command, pin, lease or parent ID crosses the interruption boundary.
        let original: GuardedCommand = serde_json::from_reader(std::io::stdin()).unwrap();
        assert_eq!(original.case.id, id);
        api.start_child("launch", &original).await.unwrap();
        return;
    }
    let cut = api.recover_case(&id).await.unwrap();
    let row = &cut["bindings"][0];
    let case: Case = serde_json::from_value(cut["case"].clone()).unwrap();
    if let Some(action) = phase.strip_prefix("continuation-") {
        return continuation::client_phase(&base, &case, row, action).await;
    }
    match phase.as_str() {
        "produce" => {
            let start = &row["binding"]["body"]["child"];
            test_child(
                &base,
                &case,
                &json!({"child":start["run"],"steps":start["steps"]}),
                "passed",
            )
            .await;
        }
        "recover" => {
            assert_eq!(row["delivery"]["state"], "open");
            assert_eq!(row["ownership"]["current"]["original_active"], true);
            assert_eq!(row["run"]["body"]["state"], "completed");
            assert!(api.ready(&case).await.unwrap().ready.is_empty());
            let intent = recover(&base, &id).await;
            assert_eq!(intent.input["submission"]["commit"], SHA);
        }
        "lose" => {
            let request = recover(&base, &id).await;
            let response = reqwest::Client::new()
                .post(format!(
                    "{}/casefile/sys/packages/bpim.casefile/complete/-/call",
                    base
                ))
                .bearer_auth("other-key")
                .json(&json!({"arguments":request,"idempotencyKey":"settle"}))
                .send()
                .await
                .unwrap();
            assert!(response.status().is_success());
            let lost = response.headers()["bdp-call-id"]
                .to_str()
                .unwrap()
                .to_owned();
            drop(response);
            println!("ack={lost}");
        }
        "replay" => {
            let parent = row["parent"]["id"]["id"].as_str().unwrap();
            let retry = api.settlement_command(&id, parent).await.unwrap();
            let caller = Client::new(&base, "other-key".into()).unwrap();
            let replay = caller
                .casefile()
                .await
                .unwrap()
                .guarded("complete", "settle", &retry)
                .await
                .unwrap();
            assert_eq!(replay.value["successor"], row["delivery"]["successor"]);
        }
        "inspect" => {
            assert_eq!(row["delivery"]["state"], "completed");
            assert_eq!(row["delivery"]["ready"], true);
            assert_eq!(
                row["delivery"]["settlement"]["output"],
                row["run"]["body"]["outputs"]["commit"]
            );
            assert_eq!(row["ownership"]["current"]["original_active"], false);
            assert_eq!(
                json!(api.ready(&case).await.unwrap().ready),
                json!([row["delivery"]["successor"]])
            );
        }
        _ => panic!("unexpected phase"),
    }
}

pub(super) async fn resolve(s: &Setup, d: &Delivery) {
    let owner = s.http.casefile().await.unwrap();
    let vote = vote_command(&owner, &s.case, &d.proposal["proposal"], "reject").await;
    let human = voters(s).0;
    human
        .casefile()
        .await
        .unwrap()
        .guarded("decide-plan", "resolve", &vote)
        .await
        .unwrap();
}

pub(super) async fn recover(base: &str, id: &CaseId) -> GuardedCommand {
    let client = Client::new(base, "worker-key".into()).unwrap();
    let api = client.casefile().await.unwrap();
    let cut = api.recover_starts(id).await.unwrap();
    let origin = &cut["bindings"][0]["binding"]["body"]["parent"];
    let parent = origin["parent"]["id"].as_str().unwrap();
    let row = CasefileClient::lookup_child(
        &cut,
        parent,
        "implementation",
        &origin["plan"],
        serde_json::from_value(cut["generation"].clone()).unwrap(),
    )
    .unwrap();
    assert_eq!(row["invocation"]["body"]["parent_link"], *origin);
    api.settlement_command(id, parent).await.unwrap()
}

#[tokio::test]
async fn settlement_and_revocation_in_both_orders() {
    for revoke_first in [true, false] {
        let mut s = Setup::start().await;
        let d = Delivery::prepare(&s, 180).await;
        {
            let worker = s.agent.casefile().await.unwrap();
            let start = worker
                .start_child("launch", &d.command)
                .await
                .unwrap()
                .value;
            submit_child(&s, &start, "passed").await;
            resolve(&s, &d).await;
            let intent = recover(&s.base, &s.case.id).await;
            let mut competitor = intent.clone();
            competitor.input["submission"]["evidence"]["report"] = json!("independent acceptance");
            let mut revoke = generic(&s, &d);
            let task = &intent.input["occurrence"];
            let run = &intent.input["run"];
            let slot = &intent.input["head"];
            revoke.input = json!({"run":run["id"].as_str().unwrap().rsplit('/').next().unwrap(),"occurrence":task});
            revoke.expected = json!({(run["id"].as_str().unwrap()):run["rev"],(task["id"].as_str().unwrap()):task["rev"],(slot["id"].as_str().unwrap()):slot["rev"]});
            let owner = s.http.casefile().await.unwrap();
            let client = Client::new(&s.base, "other-key".into()).unwrap();
            let submitter = client.casefile().await.unwrap();
            let before = raw_audit(&mut s.admin, &s.case).await;
            let mut gate = ownership::Contention::block(&mut s.admin, &s.case).await;
            let first = submitter.guarded("complete", "winner", &intent);
            let cancel = owner.guarded("revoke-run", "withdraw", &revoke);
            tokio::pin!(first, cancel);
            if revoke_first {
                tokio::select! {_=&mut cancel=>panic!("revocation bypassed lock"),()=gate.waiters(1)=>{}}
            } else {
                tokio::select! {_=&mut first=>panic!("acceptance bypassed lock"),()=gate.waiters(1)=>{}}
            }
            let (accepted, revoked, other, ()) = tokio::join!(
                first,
                cancel,
                submitter.guarded("complete", "competitor", &competitor),
                gate.observe_then_commit(3)
            );
            assert_eq!(revoked.is_ok(), revoke_first, "{revoked:?}");
            assert_eq!(accepted.is_ok(), !revoke_first, "{accepted:?}");
            assert!(other.is_err());
            let after = raw_audit(&mut s.admin, &s.case).await;
            for collection in ["events", "proofs"] {
                assert_eq!(
                    after[collection].as_array().unwrap().len(),
                    before[collection].as_array().unwrap().len() + usize::from(!revoke_first)
                );
            }
            let cut = worker.recover_case(&s.case.id).await.unwrap();
            let row = &cut["bindings"][0];
            assert_eq!(row["delivery"]["hold"], revoke_first);
            assert_eq!(row["delivery"]["ready"], !revoke_first);
            let ready = json!(worker.ready(&s.case).await.unwrap().ready);
            assert_eq!(
                ready
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|id| **id == row["delivery"]["successor"])
                    .count(),
                usize::from(!revoke_first)
            );
            assert_eq!(row["run"]["body"]["state"], "completed");
        }
        s.stop().await;
    }
}

#[tokio::test]
async fn nonmatching_runs_are_not_evidence() {
    let mut s = Setup::start().await;
    let d = Delivery::prepare(&s, 180).await;
    let worker = s.agent.casefile().await.unwrap();
    let good = worker.start_child("good", &d.command).await.unwrap().value;
    let (other, gate) = d.parent(&s, "independent", 180).await;
    let bad = worker.start_child("bad", &gate).await.unwrap().value;
    submit_child(&s, &good, "passed").await;
    resolve(&s, &d).await;
    let owner = d.run["invocation"]["id"].as_str().unwrap();
    let request = worker.settlement_command(&s.case.id, owner).await.unwrap();
    let client = Client::new(&s.base, "other-key".into()).unwrap();
    let delegate = client.casefile().await.unwrap();
    let mut unrelated = request.clone();
    unrelated.case = s
        .session
        .provision(Provision {
            key: "unrelated".into(),
            title: "Unrelated".into(),
        })
        .await
        .unwrap();
    assert!(
        delegate
            .guarded("complete", "cross-case", &unrelated)
            .await
            .is_err()
    );
    let mut different = request.clone();
    different.input["submission"]["evidence"]["settlement"]["invocation"] =
        bad["invocation"].clone();
    assert!(
        delegate
            .guarded("complete", "different-child", &different)
            .await
            .is_err()
    );
    let mut other_parent = generic(&s, &d);
    other_parent.input = request.input.clone();
    other_parent.expected = json!({(ACTIVE):d.installed["active"]["rev"]});
    for key in ["occurrence", "attempt", "run", "head"] {
        let reference = &gate.input[key];
        other_parent.input[key] = reference.clone();
        other_parent.expected[reference["id"].as_str().unwrap()] = reference["rev"].clone();
    }
    other_parent.expected[other["run"]["id"].as_str().unwrap()] = other["run"]["rev"].clone();
    let task = &other_parent.input["occurrence"];
    let dispatch = s
        .http
        .casefile()
        .await
        .unwrap()
        .show(&s.case, task["id"].as_str().unwrap(), None)
        .await
        .unwrap()
        .body["dispatch"]
        .clone();
    other_parent.input["submission"]["evidence"]["result"]["producer"] = dispatch;
    other_parent.input["submission"]["evidence"]["result"]["attempt"] =
        gate.input["attempt"].clone();
    for state in ["open", "failed"] {
        if state == "failed" {
            submit_child(&s, &bad, "failed").await;
        }
        let before = raw_audit(&mut s.admin, &s.case).await;
        assert!(
            delegate
                .guarded("complete", state, &other_parent)
                .await
                .is_err()
        );
        assert_eq!(before, raw_audit(&mut s.admin, &s.case).await);
        let cut = worker.recover_case(&s.case.id).await.unwrap();
        let id = other["invocation"]["id"].as_str().unwrap();
        let row = CasefileClient::lookup_child(
            &cut,
            id,
            "implementation",
            &d.installed["plan"],
            s.case.generation,
        )
        .unwrap();
        assert_ne!(row["run"]["body"]["state"], "completed");
        assert_eq!(row["delivery"]["state"], "open");
        assert_eq!(row["delivery"]["ready"], false);
        assert!(worker.settlement_command(&s.case.id, id).await.is_err());
        assert!(
            CasefileClient::lookup_child(
                &cut,
                id,
                "cleanup",
                &d.installed["plan"],
                s.case.generation
            )
            .is_err()
        );
        assert!(
            CasefileClient::lookup_child(
                &cut,
                id,
                "implementation",
                &d.installed["plan"],
                s.case.generation + 1
            )
            .is_err()
        );
    }
    s.stop().await;
}

#[tokio::test]
async fn early_run_cannot_bypass_bound_integration_intent() {
    let mut s = Setup::start().await;
    let d = Delivery::prepare(&s, 180).await;
    let worker = s.agent.casefile().await.unwrap();
    let case = &s.case;
    let owner = s.http.casefile().await.unwrap();
    let task = &d.run["steps"]["integrate"]["occurrence"];
    let assignment = Assignment::allow(&owner, case, task, "worker", "outsider").await;
    let grant = owner
        .show(case, assignment.pin["id"].as_str().unwrap(), None)
        .await
        .unwrap();
    assert!(grant.body.get("intent").is_none());
    assert!(script(&s, "start", Some(&d.command)).await.status.success());
    phase(&s, "produce").await;
    let caller = Client::new(&s.base, "other-key".into()).unwrap();
    let delegate = caller.casefile().await.unwrap();
    resolve(&s, &d).await;
    let accepted = recover(&s.base, &case.id).await;
    delegate
        .guarded("complete", "settle-early-test", &accepted)
        .await
        .unwrap();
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
    let before = raw_audit(&mut s.admin, case).await;
    assert!(request.input["submission"]["evidence"]["observation"].is_null());
    assert!(matches!(
        delegate
            .guarded("complete", "missing-intent", &request)
            .await,
        Err(Error::Guard("invalid-outcome"))
    ));
    assert_eq!(before, raw_audit(&mut s.admin, case).await);
    s.stop().await;
}

#[tokio::test]
async fn interrupted_success() {
    if let Ok(phase) = std::env::var("DELIVERY_PHASE") {
        return scripted_client(phase).await;
    }
    let mut s = Setup::start().await;
    let d = Delivery::prepare(&s, 180).await;
    let worker = s.agent.casefile().await.unwrap();
    assert!(script(&s, "start", Some(&d.command)).await.status.success());
    assert!(worker.ready(&s.case).await.unwrap().ready.len() == 1);
    let caller = Client::new(&s.base, "other-key".into()).unwrap();
    let before = raw_audit(&mut s.admin, &s.case).await;
    assert!(matches!(
        caller
            .casefile()
            .await
            .unwrap()
            .guarded("complete", "skip", &generic(&s, &d))
            .await,
        Err(Error::Guard("invalid-outcome"))
    ));
    assert_eq!(before, raw_audit(&mut s.admin, &s.case).await);
    phase(&s, "produce").await;
    phase(&s, "recover").await;
    phase(&s, "recover").await;
    assert!(worker.ready(&s.case).await.unwrap().ready.is_empty());
    let stale = recover(&s.base, &s.case.id).await;
    let client = Client::new(&s.base, "other-key".into()).unwrap();
    let delegate = client.casefile().await.unwrap();
    let owner = s.http.casefile().await.unwrap();
    assert!(matches!(
        delegate.guarded("complete", "pending", &stale).await,
        Err(Error::Guard("pending-proposal"))
    ));
    resolve(&s, &d).await;
    // The parent can renew without changing acquisition identity. The old
    // prepared submission must fail, while the new one must survive restart.
    let input = &d.command.input;
    let parent = Assignment {
        case: s.case.clone(),
        task: input["occurrence"].clone(),
        run: input["run"]["id"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_owned(),
        pin: input["run"].clone(),
    };
    let mut heartbeat = parent.leased(input, &input["head"]);
    heartbeat.input["duration_seconds"] = json!(300);
    let renewed = worker
        .guarded("heartbeat", "parent-renewal", &heartbeat)
        .await
        .unwrap();
    let request = recover(&s.base, &s.case.id).await;
    assert_eq!(request.input["head"], renewed.value["head"]);
    assert_eq!(request.input["attempt"], stale.input["attempt"]);
    let before = raw_audit(&mut s.admin, &s.case).await;
    assert!(matches!(
        delegate.guarded("complete", "pre-renewal", &stale).await,
        Err(Error::Guard("stale-head"))
    ));
    let mut ordinary = request.clone();
    ordinary.input["submission"]["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("settlement");
    assert!(matches!(
        delegate.guarded("complete", "ordinary", &ordinary).await,
        Err(Error::Guard("invalid-outcome"))
    ));
    let native = json!({"occurrence_id":request.input["occurrence"]["id"],"attempt_id":request.input["attempt"]["id"],"token":d.command.input["token"],"submission":request.input["submission"]});
    assert!(matches!(
        s.worker
            .workflow(&s.case, "complete", "native-bypass", native)
            .await,
        Err(Error::Guard("guard-required"))
    ));
    let mut altered = request.clone();
    altered.input["submission"]["commit"] = json!("a".repeat(40));
    assert!(matches!(
        delegate.guarded("complete", "fabricated", &altered).await,
        Err(Error::Guard("invalid-outcome"))
    ));
    let mut wrong = request.clone();
    wrong.input["token"] = json!("A".repeat(43));
    assert!(matches!(
        delegate
            .guarded("complete", "incorrect-proof", &wrong)
            .await,
        Err(Error::Invalid)
    ));
    for who in [&worker, &owner, &s.human.casefile().await.unwrap()] {
        assert!(matches!(
            who.guarded("complete", "wrong-principal", &request).await,
            Err(Error::Refused("forbidden"))
        ));
    }
    for field in [
        "parent_run",
        "child",
        "invocation",
        "binding",
        "output",
        "subject",
        "evidence",
    ] {
        let mut altered = request.clone();
        altered.input["submission"]["evidence"]["settlement"][field] = json!("forged");
        let verdict = delegate.guarded("complete", field, &altered).await;
        if matches!(field, "subject" | "digest" | "value") {
            assert!(
                matches!(verdict, Err(Error::Guard("invalid-outcome"))),
                "{field}"
            );
        } else {
            assert!(matches!(verdict, Err(Error::Invalid)), "{field}");
        }
    }
    for field in ["attempt", "submission", "digest", "producer", "value"] {
        let mut altered = request.clone();
        altered.input["submission"]["evidence"]["settlement"]["output"][field] = json!("forged");
        let verdict = delegate.guarded("complete", field, &altered).await;
        if matches!(field, "subject" | "digest" | "value") {
            assert!(
                matches!(verdict, Err(Error::Guard("invalid-outcome"))),
                "{field}"
            );
        } else {
            assert!(matches!(verdict, Err(Error::Invalid)), "{field}");
        }
    }
    let mut old = request.clone();
    old.case.generation += 1;
    assert!(matches!(
        delegate.guarded("complete", "prior", &old).await,
        Err(Error::Guard("stale-generation"))
    ));
    assert_eq!(before, raw_audit(&mut s.admin, &s.case).await);
    crash_gate(&mut s.admin, true).await;
    assert!(
        delegate
            .guarded("complete", "settle", &request)
            .await
            .is_err()
    );
    crash_gate(&mut s.admin, false).await;
    assert_eq!(before, raw_audit(&mut s.admin, &s.case).await);
    let rollback = worker.recover_case(&s.case.id).await.unwrap();
    let open = &rollback["bindings"][0];
    assert_eq!(open["delivery"]["state"], "open");
    assert_eq!(open["ownership"]["current"]["original_active"], true);
    assert_eq!(open["delivery"]["ready"], false);
    assert!(open["delivery"]["submission"].is_null());
    assert!(worker.ready(&s.case).await.unwrap().ready.is_empty());
    let dropped = script(&s, "lose", None).await;
    assert!(dropped.status.success());
    let message = String::from_utf8(dropped.stdout).unwrap();
    let lost = message
        .lines()
        .find_map(|line| line.strip_prefix("ack="))
        .unwrap();
    let after = raw_audit(&mut s.admin, &s.case).await;
    assert_eq!(
        after["events"].as_array().unwrap().len(),
        before["events"].as_array().unwrap().len() + 1
    );
    assert_eq!(
        after["proofs"].as_array().unwrap().len(),
        before["proofs"].as_array().unwrap().len() + 1
    );
    assert_eq!(after["leases"], 0);
    phase(&s, "replay").await;
    phase(&s, "inspect").await;
    let accepted = delegate
        .guarded("complete", "settle", &request)
        .await
        .unwrap();
    assert_eq!(accepted.call_id.to_string(), lost);
    assert_eq!(
        accepted.value["successor"],
        d.run["steps"]["integrate"]["occurrence"]
    );
    let terminal = worker.recover_case(&s.case.id).await.unwrap();
    let delivery = &terminal["bindings"][0]["delivery"];
    assert_eq!(delivery["audit"], accepted.value["audit"]);
    assert_eq!(delivery["submission"], accepted.value["submission"]);
    assert_eq!(delivery["released"], accepted.value["successor"]);
    assert_eq!(
        delivery["settlement"],
        request.input["submission"]["evidence"]["settlement"]
    );
    assert_eq!(
        accepted,
        delegate
            .guarded("complete", "settle", &request)
            .await
            .unwrap()
    );
    assert_eq!(
        accepted,
        delegate
            .guarded("complete", "exact-recovery", &request)
            .await
            .unwrap()
    );
    let mut altered = request.clone();
    altered.input["submission"]["evidence"]["settlement"]["output"]["value"] = json!("altered");
    assert!(
        delegate
            .guarded("complete", "changed", &altered)
            .await
            .is_err()
    );
    assert_eq!(after, raw_audit(&mut s.admin, &s.case).await);
    assert_eq!(
        worker.ready(&s.case).await.unwrap().ready,
        vec![serde_json::from_value(accepted.value["successor"].clone()).unwrap()]
    );
    s.stop().await;
}
