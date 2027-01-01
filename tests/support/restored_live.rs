use super::*;

/// Leave both a live acquisition and a non-redeemed handoff at the cut.
#[tokio::test]
async fn inert_dispatch_and_unanswered_ballot() {
    let mut s = Setup::start().await;
    let root = ArchiveRoot::new();
    root.install(&s);
    let base = activate(&s, true).await;
    let row = new_task(&s, &base, "outstanding").await;
    let transfer = new_task(&s, &base, "offered").await;
    let owner = s.http.casefile().await.unwrap();
    let (assignment, lease) = acquire(&s, &row).await;
    let claim = assignment.cmd(None, json!({"duration_seconds":300}));
    let key = format!("get-{}", assignment.run);
    let actor = s.agent.casefile().await.unwrap();
    let first = actor.guarded("claim", &key, &claim).await.unwrap();
    assert_eq!(first.value, lease);
    let old = assignment.leased(&lease, &lease["head"]);
    // These are managed commands. Their occurrence is a pin and release
    // returns the ended attempt, unlike native completion receipts.
    let diagnostic = new_task(&s, &base, "renew-then-release").await;
    let (extra, held) = acquire(&s, &diagnostic).await;
    let mut renew = extra.leased(&held, &held["head"]);
    renew.input["duration_seconds"] = json!(600);
    let refreshed = actor
        .guarded("heartbeat", "renew-archive", &renew)
        .await
        .unwrap();
    assert_eq!(refreshed.value["attempt_id"], held["attempt"]["id"]);
    let drop_cmd = extra.leased(&held, &refreshed.value["head"]);
    let ended = actor
        .guarded("release", "release-archive", &drop_cmd)
        .await
        .unwrap();
    assert_eq!(ended.value["ended"], held["attempt"]["id"]);
    let submit = finish(&assignment, &lease, &base, "passed", Value::Null);
    let (second, original) = acquire(&s, &transfer).await;
    let assigned = Assignment::allow(&owner, &s.case, &transfer, "outsider", "worker").await;
    let forward = second.transfer(&original, &original["head"], &assigned);
    let handed = actor.guarded("handoff", "pass", &forward).await.unwrap();
    let reserved = assigned.redeem(&handed.value);
    let pending = propose(&s, &base, "another").await;
    let vote = vote_command(&owner, &s.case, &pending["proposal"], "approve").await;
    let plan = owner.history(&s.case, "plan").await.unwrap();
    let (_, verified) = sealing::published(&s, &root).await;
    let mut dest = Receiver::new(&root, &verified).await;
    disconnect(&mut s).await;
    dest.import_cli();
    let (p, server) = dest.serve().await;
    let http = dest.client("owner-key");
    let active = http.casefile().await.unwrap();
    let worker = dest.client("worker-key");
    let reader = worker.casefile().await.unwrap();
    let different = dest.client("other-key");
    let other = different.casefile().await.unwrap();
    let old_case = active.open(&s.case.id).await.unwrap();
    assert_eq!(plan, active.history(&old_case, "plan").await.unwrap());
    let mut replay = claim.clone();
    replay.case = old_case.clone();
    let mut recorded = forward.clone();
    recorded.case = old_case.clone();
    assert_eq!(first, reader.guarded("claim", &key, &replay).await.unwrap());
    assert_eq!(
        handed,
        reader.guarded("handoff", "pass", &recorded).await.unwrap()
    );
    assert!(other.guarded("claim", &key, &replay).await.is_err());
    let live: i64 = sqlx::query_scalar("SELECT count(*) FROM bpim.leases")
        .fetch_one(&mut dest.db)
        .await
        .unwrap();
    let inert: i64 = sqlx::query_scalar("SELECT count(*) FROM bpim.inert")
        .fetch_one(&mut dest.db)
        .await
        .unwrap();
    assert_eq!((live, inert), (0, 2));
    let human = dest.client("human-key");
    let reviewer = human.casefile().await.unwrap();
    let mut pending_vote = vote.clone();
    pending_vote.case = old_case.clone();
    assert!(
        reviewer
            .guarded("decide-plan", "answer", &pending_vote)
            .await
            .is_err()
    );
    reconnect(&mut s).await;
    let approval = dest.verify(&s, &root).await.unwrap();
    let mut bad = approval.clone();
    bad["activation_permit"] = json!("f".repeat(64));
    assert!(active.activate(&old_case, "wrong", &bad).await.is_err());
    let transition = active
        .activate(&old_case, "activate", &approval)
        .await
        .unwrap();
    let next = active.open(&s.case.id).await.unwrap();
    assert_eq!(transition.value["generation"], next.generation);
    pending_vote.case = next.clone();
    let start = raw_audit(&mut dest.db, &next).await;
    assert!(
        reviewer
            .guarded("decide-plan", "new-vote", &pending_vote)
            .await
            .is_err()
    );
    assert!(reader.guarded("claim", &key, &replay).await.is_err());
    replay.case = next.clone();
    assert!(reader.guarded("claim", &key, &replay).await.is_err());
    assert!(
        reader
            .guarded("claim", "obsolete-run", &replay)
            .await
            .is_err()
    );
    for (op, who, mut request) in [
        ("redeem", &other, reserved),
        ("release", &reader, old),
        ("complete", &other, submit),
        ("handoff", &reader, recorded),
    ] {
        request.case = next.clone();
        assert!(who.guarded(op, "unused", &request).await.is_err(), "{op}");
    }
    assert_eq!(start, raw_audit(&mut dest.db, &next).await);
    let fresh = Assignment::allow(&active, &next, &row, "worker", "outsider").await;
    let new = fresh.cmd(Some(&lease["head"]), json!({"duration_seconds":120}));
    assert!(reader.guarded("claim", &key, &new).await.is_err());
    let grant = reader.guarded("claim", "live-at-two", &new).await.unwrap();
    assert_ne!(grant.value["attempt"], lease["attempt"]);
    let mut swapped = fresh.leased(&grant.value, &grant.value["head"]);
    swapped.input["token"] = lease["token"].clone();
    assert!(
        reader
            .guarded("release", "substitute-token", &swapped)
            .await
            .is_err()
    );
    let result = finish(&fresh, &grant.value, &base, "passed", Value::Null);
    other
        .guarded("complete", "new-acceptance", &result)
        .await
        .unwrap();
    assert_eq!(
        transition,
        active
            .activate(&old_case, "activate", &approval)
            .await
            .unwrap()
    );
    server.abort();
    let _ = server.await;
    p.close().await;
    dest.db.close().await.unwrap();
    s.stop().await;
}
