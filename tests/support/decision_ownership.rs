//! The SQL observer compares protected state independently of HTTP results.
use super::*;

#[tokio::test]
async fn custody_changes_once_and_denials_preserve_the_cut() {
    let mut s = Setup::decision_fixture().await;
    let c = &s.case;
    let base = activate(&s, false).await;
    let task = new_task(&s, &base, "lease-work").await;
    let owner = s.http.casefile().await.unwrap();
    let worker = s.agent.casefile().await.unwrap();
    let other = Client::new(&s.base, "other-key".into()).unwrap();
    let peer = other.casefile().await.unwrap();
    // Keep the assignment key and input fixed: identity is the only contrast.
    let fresh = uuid::Uuid::new_v4().to_string();
    let bind = GuardedCommand {
        case: c.clone(),
        input: json!({"run":fresh,"worker":"worker","submitter":"outsider","occurrence":task}),
        expected: json!({(task["id"].as_str().unwrap()):task["rev"],(format!("workflow/run/{fresh}")):null}),
    };
    let denied = observe(&mut s.admin, c).await;
    assert!(matches!(
        worker.guarded("authorize-run", "assign", &bind).await,
        Err(Error::Refused("forbidden"))
    ));
    assert_eq!(denied, observe(&mut s.admin, c).await);
    let permit = owner
        .guarded("authorize-run", "assign", &bind)
        .await
        .unwrap();
    let authorized = observe(&mut s.admin, c).await;
    let stored = owner
        .show(c, permit.value["id"].as_str().unwrap(), None)
        .await
        .unwrap();
    assert_eq!(json!(stored.id), permit.value);
    assert_eq!(stored.body["worker"], "worker");
    assert_eq!(stored.body["occurrence"], task);
    assert_eq!(
        permit,
        owner
            .guarded("authorize-run", "assign", &bind)
            .await
            .unwrap()
    );
    assert_eq!(authorized, observe(&mut s.admin, c).await);
    let a = Assignment {
        case: c.clone(),
        task: task.clone(),
        run: fresh,
        pin: permit.value,
    };
    let b = Assignment::allow(&owner, c, &task, "outsider", "outsider").await;
    let before = observe(&mut s.admin, c).await;
    let claim = a.cmd(None, json!({"duration_seconds":300}));
    assert!(matches!(
        owner.guarded("claim", "initial", &claim).await,
        Err(Error::Refused("forbidden"))
    ));
    assert_eq!(before, observe(&mut s.admin, c).await);
    let first = worker.guarded("claim", "initial", &claim).await.unwrap();
    let grant = &first.value;
    let live = observe(&mut s.admin, c).await;
    assert_eq!(live["leases"].as_array().unwrap().len(), 1);
    assert_eq!(live["leases"][0][1], grant["attempt"]["id"]);
    assert_eq!(live["leases"][0][2], "worker");
    assert_eq!(
        first,
        worker.guarded("claim", "initial", &claim).await.unwrap()
    );
    assert_eq!(live, observe(&mut s.admin, c).await);
    let expiry = a.cmd(Some(&grant["head"]), json!({}));
    s.require_guard(
        "expire",
        "owner",
        &owner.guarded("expire", "clock", &expiry).await.unwrap_err(),
    );
    assert_eq!(live, observe(&mut s.admin, c).await);
    let mut extend = a.leased(grant, &grant["head"]);
    extend.input["duration_seconds"] = json!(600);
    let renewal = worker.guarded("heartbeat", "renew", &extend).await.unwrap();
    let renewed = observe(&mut s.admin, c).await;
    assert_eq!(renewal.value["attempt_id"], grant["attempt"]["id"]);
    assert_ne!(renewal.value["head"], grant["head"]);
    assert_eq!(renewed["leases"][0][1], grant["attempt"]["id"]);
    assert_eq!(
        renewal,
        worker.guarded("heartbeat", "renew", &extend).await.unwrap()
    );
    assert_eq!(renewed, observe(&mut s.admin, c).await);
    let offload = a.transfer(grant, &renewal.value["head"], &b);
    let offer = worker.guarded("handoff", "shift", &offload).await.unwrap();
    assert!(offer.value.get("token").is_none());
    let proposed = observe(&mut s.admin, c).await;
    let redeem = b.redeem(&offer.value);
    assert!(matches!(
        worker.guarded("redeem", "take", &redeem).await,
        Err(Error::Refused("forbidden"))
    ));
    assert_eq!(proposed, observe(&mut s.admin, c).await);
    let take = peer.guarded("redeem", "take", &redeem).await.unwrap();
    let acquired = observe(&mut s.admin, c).await;
    assert_eq!(acquired["leases"].as_array().unwrap().len(), 1);
    assert_eq!(acquired["leases"][0][1], take.value["attempt"]["id"]);
    assert_eq!(acquired["leases"][0][2], "outsider");
    assert_ne!(take.value["attempt"]["id"], grant["attempt"]["id"]);
    assert_eq!(take, peer.guarded("redeem", "take", &redeem).await.unwrap());
    assert_eq!(acquired, observe(&mut s.admin, c).await);
    let stale = a.leased(grant, &renewal.value["head"]);
    for (name, request) in [
        ("heartbeat", &extend),
        ("release", &stale),
        ("handoff", &offload),
    ] {
        let refusal = worker
            .guarded(name, "after-move", request)
            .await
            .unwrap_err();
        s.require_guard(name, "worker", &refusal);
        assert_eq!(acquired, observe(&mut s.admin, c).await);
    }
    let cancel = b.cmd(
        Some(&offer.value["head"]),
        json!({"reservation_id":offer.value["reservation"]["id"]}),
    );
    let consumed = owner
        .guarded("cancel-handoff", "old", &cancel)
        .await
        .unwrap_err();
    s.require_guard("cancel-handoff", "owner", &consumed);
    assert_eq!(acquired, observe(&mut s.admin, c).await);
    let relinquish = b.leased(&take.value, &take.value["head"]);
    let released = peer
        .guarded("release", "return", &relinquish)
        .await
        .unwrap();
    assert_eq!(released.value["ended"], take.value["attempt"]["id"]);
    let inactive = observe(&mut s.admin, c).await;
    assert_eq!(inactive["leases"], json!([]));
    assert_eq!(
        released,
        peer.guarded("release", "return", &relinquish)
            .await
            .unwrap()
    );
    assert_eq!(inactive, observe(&mut s.admin, c).await);
    let again = a.cmd(
        Some(&released.value["head"]),
        json!({"duration_seconds":300}),
    );
    let second = worker
        .guarded("claim", "again", &again)
        .await
        .unwrap()
        .value;
    let changed = a.transfer(&second, &second["head"], &b);
    let held = worker.guarded("handoff", "next", &changed).await.unwrap();
    let pending = observe(&mut s.admin, c).await;
    assert_ne!(pending, inactive);
    assert_eq!(pending["leases"].as_array().unwrap().len(), 1);
    assert_eq!(pending["leases"][0][1], held.value["reservation"]["id"]);
    assert_eq!(pending["leases"][0][2], "outsider");
    assert!(held.value.get("token").is_none());
    assert_eq!(
        held,
        worker.guarded("handoff", "next", &changed).await.unwrap()
    );
    let undo = b.cmd(
        Some(&held.value["head"]),
        json!({"reservation_id":held.value["reservation"]["id"]}),
    );
    assert_eq!(pending, observe(&mut s.admin, c).await);
    let cancelled = owner
        .guarded("cancel-handoff", "cancel", &undo)
        .await
        .unwrap();
    let backed_out = observe(&mut s.admin, c).await;
    assert_ne!(pending, backed_out);
    assert_eq!(backed_out["leases"], json!([]));
    assert_eq!(
        cancelled,
        owner
            .guarded("cancel-handoff", "cancel", &undo)
            .await
            .unwrap()
    );
    assert_eq!(backed_out, observe(&mut s.admin, c).await);
    let stale_attempt = b.redeem(&held.value);
    let late = peer
        .guarded("redeem", "after-cancel", &stale_attempt)
        .await
        .unwrap_err();
    s.require_guard("redeem", "submitter", &late);
    assert_eq!(backed_out, observe(&mut s.admin, c).await);
    let behind = b.cmd(Some(&held.value["head"]), json!({}));
    let stale_revoke = owner
        .guarded("revoke-run", "remove", &behind)
        .await
        .unwrap_err();
    s.require_guard("revoke-run", "owner", &stale_revoke);
    assert_eq!(backed_out, observe(&mut s.admin, c).await);
    let withdrawn = b.cmd(Some(&cancelled.value["head"]), json!({}));
    assert!(matches!(
        worker.guarded("revoke-run", "remove", &withdrawn).await,
        Err(Error::Refused("forbidden"))
    ));
    assert_eq!(backed_out, observe(&mut s.admin, c).await);
    let result = owner
        .guarded("revoke-run", "remove", &withdrawn)
        .await
        .unwrap();
    let disabled = observe(&mut s.admin, c).await;
    let row = owner
        .show(c, result.value["revoked"]["id"].as_str().unwrap(), None)
        .await
        .unwrap();
    assert_eq!(row.body["state"], "revoked");
    assert_eq!(row.body["revoker"], "owner");
    assert_eq!(json!(row.id), result.value["revoked"]);
    assert_eq!(
        result,
        owner
            .guarded("revoke-run", "remove", &withdrawn)
            .await
            .unwrap()
    );
    assert_eq!(disabled, observe(&mut s.admin, c).await);
    s.require_custody(
        "installed-custody",
        &[
            ("authorize-run", "owner"),
            ("revoke-run", "owner"),
            ("claim", "worker"),
            ("heartbeat", "worker"),
            ("release", "submitter"),
            ("handoff", "worker"),
            ("redeem", "submitter"),
            ("cancel-handoff", "owner"),
        ],
    );
    s.stop().await;
}

#[tokio::test]
async fn live_expiry_refusal_preserves_the_key_until_deadline() {
    let mut s = Setup::decision_fixture().await;
    let base = activate(&s, false).await;
    let task = new_task(&s, &base, "expiry-work").await;
    let c = &s.case;
    let owner = s.http.casefile().await.unwrap();
    let a = Assignment::allow(&owner, c, &task, "worker", "outsider").await;
    let agent = s.agent.casefile().await.unwrap();
    let grant = agent
        .guarded(
            "claim",
            "bounded",
            &a.cmd(None, json!({"duration_seconds":6})),
        )
        .await
        .unwrap()
        .value;
    let expiry = a.cmd(Some(&grant["head"]), json!({}));
    let before = observe(&mut s.admin, c).await;
    let early = owner
        .guarded("expire", "deadline", &expiry)
        .await
        .unwrap_err();
    s.require_guard("expire", "owner", &early);
    assert_eq!(before, observe(&mut s.admin, c).await);
    let mut wait = ownership::Contention::block(&mut s.admin, c).await;
    wait.after_deadline(c).await;
    wait.unlock().await;
    let stale = observe(&mut s.admin, c).await;
    assert_eq!(stale, before);
    let ended = owner.guarded("expire", "deadline", &expiry).await.unwrap();
    assert_eq!(ended.value["ended"], grant["attempt"]["id"]);
    let finished = observe(&mut s.admin, c).await;
    assert_eq!(finished["leases"], json!([]));
    assert_eq!(
        finished["journal"].as_array().unwrap().len(),
        before["journal"].as_array().unwrap().len() + 1
    );
    assert_eq!(
        finished["receipts"].as_array().unwrap().len(),
        before["receipts"].as_array().unwrap().len() + 1
    );
    assert_eq!(
        ended,
        owner.guarded("expire", "deadline", &expiry).await.unwrap()
    );
    assert_eq!(finished, observe(&mut s.admin, c).await);
    s.require_custody("installed-deadline", &[("expire", "owner")]);
    s.stop().await;
}
