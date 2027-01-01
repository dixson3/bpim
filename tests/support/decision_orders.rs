use super::*;
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dependency_serializes_with_submission() {
    for edge_first in [false, true] {
        let mut s = Setup::decision_fixture().await;
        {
            let base = activate(&s, false).await;
            let row = new_task(&s, &base, "work").await;
            let prior = new_task(&s, &base, "prerequisite").await;
            let (a, proof) = acquire(&s, &row).await;
            let request = finish(&a, &proof, &base, "passed", Value::Null);
            let c = &s.case;
            let edge = cmd(
                c,
                json!({"work":row["rev"],"prerequisite":prior["rev"]}),
                json!({"dependent":"work","prerequisite":"prerequisite"}),
            );
            let owner = s.http.casefile().await.unwrap();
            let peer = Client::new(&s.base, "other-key".into()).unwrap();
            let submitter = peer.casefile().await.unwrap();
            let before = raw_audit(&mut s.admin, c).await;
            let mut gate = Contention::block(&mut s.admin, c).await;
            let complete = submitter.guarded("complete", "accept", &request);
            let block = owner.guarded("add-dependency", "new-edge", &edge);
            tokio::pin!(complete, block);
            if edge_first {
                tokio::select! {_=&mut block=>panic!("edge bypassed"),()=gate.waiters(1)=>{}}
            } else {
                tokio::select! {_=&mut complete=>panic!("completion bypassed"),()=gate.waiters(1)=>{}}
            }
            let (accepted, added, ()) = tokio::join!(complete, block, gate.observe_then_commit(2));
            assert_eq!(added.is_ok(), edge_first, "{added:?}");
            assert_eq!(accepted.is_err(), edge_first, "{accepted:?}");
            if edge_first {
                s.require_guard("complete", "submitter", accepted.as_ref().unwrap_err());
            } else {
                s.require_guard("add-dependency", "owner", added.as_ref().unwrap_err());
            }
            let after = raw_audit(&mut s.admin, c).await;
            let item = owner.show(c, "work", None).await.unwrap();
            assert_eq!(
                item.body["state"],
                if edge_first { "open" } else { "completed" }
            );
            assert_eq!(
                item.body["dependencies"].as_array().unwrap().len(),
                usize::from(edge_first)
            );
            assert_eq!(after["leases"], usize::from(edge_first));
            assert_eq!(
                after["events"].as_array().unwrap().len()
                    - before["events"].as_array().unwrap().len(),
                usize::from(!edge_first)
            );
            if edge_first {
                assert_eq!(before["rows"], after["rows"]);
                assert_eq!(before["proofs"], after["proofs"]);
            }
        }
        let (winner, loser) = if edge_first {
            ("add-dependency", "complete")
        } else {
            ("complete", "add-dependency")
        };
        s.require_dispatch(
            &format!("dependency-{edge_first}"),
            &[(winner, "200", "receipt"), (loser, "409", "guard")],
        );
        s.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn complete_competes_with_transfer_and_same_identity_turnover() {
    for transfer in [true, false] {
        for submission_first in [true, false] {
            let mut s = Setup::decision_fixture().await;
            {
                let c = &s.case;
                let base = activate(&s, false).await;
                let row = new_task(&s, &base, "job").await;
                let owner = s.http.casefile().await.unwrap();
                let (a, proof) = acquire(&s, &row).await;
                let b = Assignment::allow(&owner, c, &row, "outsider", "outsider").await;
                let intake = finish(&a, &proof, &base, "passed", Value::Null);
                let executor = s.agent.casefile().await.unwrap();
                let agent = Client::new(&s.base, "other-key".into()).unwrap();
                let delegate = agent.casefile().await.unwrap();
                let change = if transfer {
                    a.transfer(&proof, &proof["head"], &b)
                } else {
                    a.leased(&proof, &proof["head"])
                };
                let before = observe(&mut s.admin, c).await;
                let mut lock = Contention::block(&mut s.admin, c).await;
                let submission = delegate.guarded("complete", "one", &intake);
                let move_lease = executor.guarded(
                    if transfer { "handoff" } else { "release" },
                    "fence",
                    &change,
                );
                tokio::pin!(submission, move_lease);
                if submission_first {
                    tokio::select! {_=&mut submission=>panic!("not blocked"),()=lock.waiters(1)=>{}}
                } else {
                    tokio::select! {_=&mut move_lease=>panic!("not blocked"),()=lock.waiters(1)=>{}}
                }
                let (ack, shift, ()) =
                    tokio::join!(submission, move_lease, lock.observe_then_commit(2));
                assert_eq!(ack.is_ok(), submission_first, "{ack:?}");
                assert_eq!(shift.is_err(), submission_first, "{shift:?}");
                if submission_first {
                    s.require_guard(
                        if transfer { "handoff" } else { "release" },
                        "worker",
                        shift.as_ref().unwrap_err(),
                    );
                } else {
                    s.require_guard("complete", "submitter", ack.as_ref().unwrap_err());
                }
                let now = observe(&mut s.admin, c).await;
                for field in ["journal", "receipts"] {
                    assert_eq!(
                        now[field].as_array().unwrap().len(),
                        before[field].as_array().unwrap().len() + 1
                    );
                }
                if let Ok(moved) = shift {
                    let new = if transfer {
                        delegate
                            .guarded("redeem", "take", &b.redeem(&moved.value))
                            .await
                            .unwrap()
                    } else {
                        executor
                            .guarded(
                                "claim",
                                "take",
                                &a.cmd(Some(&moved.value["head"]), json!({"duration_seconds":150})),
                            )
                            .await
                            .unwrap()
                    };
                    let effect = observe(&mut s.admin, c).await;
                    assert_ne!(new.value["attempt"], proof["attempt"]);
                    assert!(delegate.guarded("complete", "old", &intake).await.is_err());
                    let mut mixed = intake.clone();
                    mixed.input["head"] = new.value["head"].clone();
                    mixed.expected[new.value["head"]["id"].as_str().unwrap()] =
                        new.value["head"]["rev"].clone();
                    assert!(delegate.guarded("complete", "mixed", &mixed).await.is_err());
                    assert_eq!(observe(&mut s.admin, c).await, effect);
                    let mut live = finish(
                        if transfer { &b } else { &a },
                        &new.value,
                        &base,
                        "passed",
                        Value::Null,
                    );
                    if transfer {
                        live.input["token"] = new.value["token"].clone();
                    }
                    delegate.guarded("complete", "live", &live).await.unwrap();
                }
                assert_eq!(raw_audit(&mut s.admin, c).await["leases"], 0);
            }
            let movement = if transfer { "handoff" } else { "release" };
            let (winner, loser) = if submission_first {
                ("complete", movement)
            } else {
                (movement, "complete")
            };
            s.require_dispatch(
                &format!("movement-{transfer}-{submission_first}"),
                &[(winner, "200", "receipt"), (loser, "409", "guard")],
            );
            s.stop().await;
        }
    }
}

#[tokio::test]
async fn recovery_is_private_after_credential_and_membership_changes() {
    let mut s = Setup::start().await;
    let base = activate(&s, true).await;
    let row = new_task(&s, &base, "drop").await;
    let (a, grant) = acquire(&s, &row).await;
    let done = finish(&a, &grant, &base, "passed", Value::Null);
    let ask = propose(&s, &base, "checkpoint").await;
    let owner_http = Client::new(&s.base, "owner-key".into()).unwrap();
    let subject = owner_http.casefile().await.unwrap();
    let decided = vote_command(&subject, &s.case, &ask["proposal"], "reject").await;
    let other = Client::new(&s.base, "other-key".into()).unwrap();
    let (reviewer, _) = voters(&s);
    let vote = reviewer.casefile().await.unwrap();
    let delegate = other.casefile().await.unwrap();
    let send = |name: &str, key: &str, input: &GuardedCommand, who: &str| {
        reqwest::Client::new()
            .post(format!(
                "{}/casefile/sys/packages/bpim.casefile/{name}/-/call",
                s.base
            ))
            .bearer_auth(who)
            .json(&json!({"arguments":input,"idempotencyKey":key}))
    };
    let mut call_ids = Vec::new();
    for (op, key, who) in [
        ("complete", "lost", "other-key"),
        ("decide-plan", "review", "human-key"),
    ] {
        let input = if op == "complete" { &done } else { &decided };
        let response = send(op, key, input, who).send().await.unwrap();
        assert!(response.status().is_success(), "{op} {}", response.status());
        call_ids.push(
            response.headers()["bdp-call-id"]
                .to_str()
                .unwrap()
                .to_owned(),
        );
        drop(response);
    }
    let after = raw_audit(&mut s.admin, &s.case).await;
    let cfg = Setup::config(&s.app, &s.base);
    s.restart_with(cfg).await;
    let proof = delegate.guarded("complete", "lost", &done).await.unwrap();
    let choice = vote
        .guarded("decide-plan", "review", &decided)
        .await
        .unwrap();
    assert_eq!(
        call_ids,
        [proof.call_id.to_string(), choice.call_id.to_string()]
    );
    let facts = view(&subject, &s.case, "outcome", &proof.value["outcome"]).await;
    assert_eq!(facts["actor"], "outsider");
    assert_eq!(facts["worker"], "worker");
    let review = view(&subject, &s.case, "decision", &choice.value["decision"]).await;
    assert_eq!(review["principal"], "reviewer");
    assert_eq!(review["decision"], "reject");
    let existing = after["proofs"].as_array().unwrap();
    for (ack, name) in [(&choice, "reviewer"), (&proof, "outsider")] {
        assert!(existing.iter().any(|r| r["who"] == name
            && r["call"] == json!(ack.call_id)
            && r["transaction"] == json!(ack.transaction)
            && r["effect"] == ack.value["outcome"]));
    }
    let mut altered = decided.clone();
    altered.input["decision"] = json!("approve");
    assert!(
        vote.guarded("decide-plan", "review", &altered)
            .await
            .is_err()
    );
    let mut changed = done.clone();
    changed.input["submission"]["evidence"] = json!({"change":true});
    assert!(
        delegate
            .guarded("complete", "lost", &changed)
            .await
            .is_err()
    );
    let mut config = Setup::config(&s.app, &s.base);
    config.humans.remove("reviewer");
    config
        .credentials
        .insert("outsider".into(), "replacement-key".into());
    s.restart_with(config).await;
    assert!(
        vote.guarded("decide-plan", "review", &decided)
            .await
            .is_err()
    );
    assert!(delegate.guarded("complete", "lost", &done).await.is_err());
    assert_eq!(after, raw_audit(&mut s.admin, &s.case).await);
    s.stop().await;
}

#[tokio::test]
async fn automatic_authority_and_negative_obligations() {
    for gate in [true, false] {
        let s = Setup::start().await;
        let base = activate(&s, gate).await;
        let plan = put(&s, "rewrite", "plan").await;
        let task = new_task(&s, &base, "failed").await;
        let (a, grant) = acquire(&s, &task).await;
        let request = finish(&a, &grant, &base, "failed", amendment(&plan));
        let caller = Client::new(&s.base, "other-key".into()).unwrap();
        let delegate = caller.casefile().await.unwrap();
        let owner = s.http.casefile().await.unwrap();
        let result = delegate
            .guarded("complete", "submit", &request)
            .await
            .unwrap()
            .value;
        let ready = s.agent.casefile().await.unwrap();
        if gate {
            let ballot = vote_command(&owner, &s.case, &result["proposal"], "reject").await;
            let judge = s.human.casefile().await.unwrap();
            judge
                .guarded("decide-plan", "decline", &ballot)
                .await
                .unwrap();
            for id in ["correct", "check"] {
                assert_eq!(
                    owner.show(&s.case, id, None).await.unwrap().body["state"],
                    "rejected"
                );
            }
            assert!(ready.ready(&s.case).await.unwrap().ready.is_empty());
            assert_eq!(head(&owner, &s.case, ACTIVE).await, base["active"]);
        } else {
            let fact = view(&owner, &s.case, "decision", &result["decision"]).await;
            assert_eq!(fact["mode"], "automatic");
            assert!(fact["principal"].is_null());
            assert_eq!(fact["submitter"], "outsider");
            assert_eq!(fact["worker"], "worker");
            assert_eq!(ready.ready(&s.case).await.unwrap().ready.len(), 1);
            let correction = head(&owner, &s.case, "correct").await;
            let (repair, lease) = acquire(&s, &correction).await;
            let live = json!({"active":result["active"],"policy":base["policy"]});
            let failure = finish(&repair, &lease, &live, "failed", Value::Null);
            delegate
                .guarded("complete", "fix-failed", &failure)
                .await
                .unwrap();
            assert!(ready.ready(&s.case).await.unwrap().ready.is_empty());
            let retest = head(&owner, &s.case, "check").await;
            let tested = Assignment::allow(&owner, &s.case, &retest, "worker", "outsider").await;
            assert!(
                ready
                    .guarded(
                        "claim",
                        "blocked",
                        &tested.cmd(None, json!({"duration_seconds":30}))
                    )
                    .await
                    .is_err()
            );
        }
        s.stop().await;
    }
}

#[tokio::test]
async fn native_dispatch_survives_plan_change_but_managed_dispatch_does_not() {
    let mut s = Setup::start().await;
    let c = &s.case;
    let plan = s.put("original", "plan", json!({"text":"pin"})).await;
    let issued = s.create("native", &plan).await;
    let receipt = s.claim(&issued).await;
    let mut base = stage(&s, false).await;
    let active = s.http.casefile().await.unwrap();
    // Bind a policy to the installed plan through the native legacy_base exception.
    let loaded = active.show(c, ACTIVE, None).await.unwrap();
    if loaded.body["plan"].is_null() {
        let winning = active
            .guarded(
                "propose-plan",
                "current",
                &cmd(
                    c,
                    json!({(ACTIVE):base["active"]["rev"],(POLICY):base["policy"]["rev"]}),
                    json!({"base":base["active"],"plan":plan}),
                ),
            )
            .await
            .unwrap();
        base["active"] = winning.value["active"].clone();
    }
    base["plan"] = plan.clone();
    let subject = new_task(&s, &base, "managed").await;
    let (a, obtained) = acquire(&s, &subject).await;
    let expected = finish(&a, &obtained, &base, "passed", Value::Null);
    let changed = propose(&s, &base, "two").await;
    assert_ne!(changed["active"], base["active"]);
    let http = Client::new(&s.base, "other-key".into()).unwrap();
    let delegated = http.casefile().await.unwrap();
    let initial = observe(&mut s.admin, c).await;
    assert!(
        delegated
            .guarded("complete", "stale", &expected)
            .await
            .is_err()
    );
    let mut substitute = expected.clone();
    substitute.input["base"] = changed["active"].clone();
    substitute.expected[ACTIVE] = changed["active"]["rev"].clone();
    assert!(
        delegated
            .guarded("complete", "replacement", &substitute)
            .await
            .is_err()
    );
    assert_eq!(observe(&mut s.admin, c).await, initial);
    let worker = s.agent.casefile().await.unwrap();
    let native = cmd(
        c,
        json!({"native":issued["rev"],(receipt["attempt"]["id"].as_str().unwrap()):receipt["attempt"]["rev"]}),
        json!({"occurrence":issued,"attempt":receipt["attempt"],"token":receipt["token"],"base":null,"head":null,"run":null,"submission":expected.input["submission"]}),
    );
    let mut changed = native.clone();
    changed.input["token"] = obtained["token"].clone();
    assert!(
        worker
            .guarded("complete", "unrelated", &changed)
            .await
            .is_err()
    );
    let done = worker
        .guarded("complete", "native-first", &native)
        .await
        .unwrap();
    assert_eq!(
        worker
            .guarded("complete", "fresh-receipt", &native)
            .await
            .unwrap(),
        done
    );
    let record = view(&active, c, "submission", &done.value["submission"]).await;
    assert_eq!(record["plan"], plan);
    assert_eq!(record["acquisition"], receipt["attempt"]);
    assert_eq!(record["worker"], record["submitter"]);
    assert_eq!(record["occurrence"], issued);
    assert!(record["run"].is_null());
    s.stop().await;
}

#[tokio::test]
async fn proposal_cannot_make_its_author_an_approver() {
    let s = Setup::start().await;
    let owner = s.http.casefile().await.unwrap();
    let base = stage(&s, true).await;
    let proposed = propose(&s, &base, "new-plan").await;
    let ballot = vote_command(&owner, &s.case, &proposed["proposal"], "approve").await;
    let mut config = Setup::config(&s.app, &s.base);
    config.humans.insert("owner".into());
    let new_provider = Provider::connect(config).await.unwrap();
    let new_owner = new_provider.authenticate("owner-key").unwrap();
    assert!(
        new_owner
            .guarded("decide-plan", "mine", &ballot)
            .await
            .is_err()
    );
    s.session
        .guarded(
            "grant-worker",
            "new-worker",
            &cmd(
                &s.case,
                json!({"assigned":false}),
                json!({"worker":"reviewer"}),
            ),
        )
        .await
        .unwrap();
    assert!(
        s.human
            .casefile()
            .await
            .unwrap()
            .guarded("decide-plan", "new-worker", &ballot)
            .await
            .is_err()
    );
    assert!(
        owner
            .guarded(
                "configure-policy",
                "unfreeze",
                &policy(&s.case, false, &base)
            )
            .await
            .is_err()
    );
    let other = Client::new(&s.base, "second-key".into()).unwrap();
    other
        .casefile()
        .await
        .unwrap()
        .guarded("decide-plan", "approve", &ballot)
        .await
        .unwrap();
    new_provider.close().await;
    s.stop().await;
}
