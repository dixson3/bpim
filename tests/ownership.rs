#[allow(dead_code)]
#[path = "support/workflow.rs"]
mod fixture;
#[path = "support/ownership.rs"]
mod ownership;
#[path = "support/guards.rs"]
mod snapshot;
mod support;
use bpim::*;
use fixture::Setup;
use ownership::{Assignment, Contention};
use serde_json::json;
use snapshot::observe;

async fn seed(s: &Setup) -> (Assignment, Assignment) {
    let c = &s.case;
    s.op("grant-worker", json!({"worker":"outsider"})).await;
    let plan = s.put("plan", "plan", json!({"title":"real"})).await;
    let row = s.create("task", &plan).await;
    let owner = s.http.casefile().await.unwrap();
    owner
        .guarded(
            "enroll",
            "enable",
            &GuardedCommand {
                case: c.clone(),
                input: json!({}),
                expected: owner.guard_state(c).await.unwrap(),
            },
        )
        .await
        .unwrap();
    let first = Assignment::allow(&owner, c, &row, "worker", "outsider").await;
    let next = Assignment::allow(&owner, c, &row, "outsider", "outsider").await;
    (first, next)
}

#[tokio::test]
async fn locked_claim_and_handoff() {
    let mut s = Setup::start().await;
    let (a, b) = seed(&s).await;
    let client = Client::new(&s.base, "other-key".into()).unwrap();
    let recipient = client.casefile().await.unwrap();
    let source = s.agent.casefile().await.unwrap();
    let owner = s.http.casefile().await.unwrap();
    let one = a.cmd(None, json!({"duration_seconds":120}));
    let two = b.cmd(None, json!({"duration_seconds":120}));
    assert!(owner.guarded("claim", "owner", &one).await.is_err());
    assert!(recipient.guarded("claim", "other", &one).await.is_err());
    let hold = Contention::block(&mut s.admin, &s.case).await;
    let (left, right, ()) = tokio::join!(
        source.guarded("claim", "left", &one),
        recipient.guarded("claim", "right", &two),
        hold.observe_then_commit(2)
    );
    assert_ne!(left.is_ok(), right.is_ok(), "{left:?} {right:?}");
    let source_won = left.is_ok();
    let (old, target, from, to, original) = match (left, right) {
        (Ok(win), Err(_)) => (a, b, &source, &recipient, win),
        (Err(_), Ok(win)) => (b, a, &recipient, &source, win),
        _ => unreachable!(),
    };
    let grant = &original.value;
    let attempt: Pin = serde_json::from_value(grant["attempt"].clone()).unwrap();
    let first_head: Pin = serde_json::from_value(grant["head"].clone()).unwrap();
    let submit = recipient
        .submission_context(&s.case, &attempt, &first_head)
        .await
        .unwrap();
    assert_eq!(submit["submitter"], "outsider");
    assert!(
        owner
            .submission_context(&s.case, &attempt, &first_head)
            .await
            .is_err()
    );
    let transfer = old.transfer(grant, &grant["head"], &target);
    let notice = from.guarded("handoff", "pass", &transfer).await.unwrap();
    assert!(notice.value.get("token").is_none());
    assert!(
        recipient
            .submission_context(&s.case, &attempt, &first_head)
            .await
            .is_err()
    );
    assert!(from.ready(&s.case).await.unwrap().ready.is_empty());
    let redeem = target.redeem(&notice.value);
    let before = observe(&mut s.admin, &s.case).await;
    assert!(from.guarded("redeem", "wrong", &redeem).await.is_err());
    assert!(
        from.guarded("release", "old", &old.leased(grant, &grant["head"]))
            .await
            .is_err()
    );
    assert_eq!(observe(&mut s.admin, &s.case).await, before);
    let second_http = Client::new(
        &s.base,
        if !source_won {
            "worker-key"
        } else {
            "other-key"
        }
        .to_string(),
    )
    .unwrap();
    let second = second_http.casefile().await.unwrap();
    let hold = Contention::block(&mut s.admin, &s.case).await;
    let (l, r, ()) = tokio::join!(
        to.guarded("redeem", "take1", &redeem),
        second.guarded("redeem", "take2", &redeem),
        hold.observe_then_commit(2)
    );
    assert_ne!(l.is_ok(), r.is_ok(), "{l:?} {r:?}");
    let (key, accepted) = if let Ok(v) = l {
        ("take1", v)
    } else {
        ("take2", r.unwrap())
    };
    assert_ne!(accepted.value["token"], grant["token"]);
    assert_ne!(accepted.value["attempt"], grant["attempt"]);
    assert_eq!(accepted, to.guarded("redeem", key, &redeem).await.unwrap());
    let snapshot = owner
        .show(
            &s.case,
            accepted.value["attempt"]["id"].as_str().unwrap(),
            None,
        )
        .await
        .unwrap();
    assert!(snapshot.body.get("token").is_none());
    assert_eq!(snapshot.body["run"], target.pin);
    let released = to
        .guarded(
            "release",
            "free",
            &target.leased(&accepted.value, &accepted.value["head"]),
        )
        .await
        .unwrap();
    let again = target.cmd(
        Some(&released.value["head"]),
        json!({"duration_seconds":20}),
    );
    let latest = to.guarded("claim", "again", &again).await.unwrap();
    assert_ne!(latest.value["token"], accepted.value["token"]);
    assert!(
        !owner
            .history(&s.case, "workflow/ownership/task")
            .await
            .unwrap()
            .iter()
            .any(|r| r
                .body
                .to_string()
                .contains(grant["token"].as_str().unwrap()))
    );
    s.stop().await;
}

#[tokio::test]
async fn expiry_is_evaluated_after_lock_and_never_blocks_a_peer() {
    let mut s = Setup::start().await;
    let (a, b) = seed(&s).await;
    let owner = s.http.casefile().await.unwrap();
    let other = owner
        .provision(&Provision {
            key: "independent".into(),
            title: "parallel".into(),
        })
        .await
        .unwrap();
    let client = Client::new(&s.base, "other-key".into()).unwrap();
    let agent = s.agent.casefile().await.unwrap();
    let another = client.casefile().await.unwrap();
    let start = a.cmd(None, json!({"duration_seconds":3}));
    let grant = agent.guarded("claim", "live", &start).await.unwrap().value;
    let mut heartbeat = a.leased(&grant, &grant["head"]);
    heartbeat.input["duration_seconds"] = json!(60);
    let expiry = a.cmd(Some(&grant["head"]), json!({}));
    let mut admin_lock = Contention::block(&mut s.admin, &s.case).await;
    let peer = GuardedCommand {
        case: other,
        expected: json!({"unrelated":null}),
        input: json!({"id":"unrelated","kind":"input","body":{"progress":true}}),
    };
    let (renew, end, ()) = tokio::join!(
        agent.guarded("heartbeat", "late", &heartbeat),
        owner.guarded("expire", "cut", &expiry),
        async {
            admin_lock.waiters(2).await;
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                owner.guarded("put-revision", "progress", &peer),
            )
            .await
            .unwrap()
            .unwrap();
            admin_lock.after_deadline(&s.case).await;
            admin_lock.unlock().await;
        }
    );
    assert!(renew.is_err());
    let ended = end.unwrap().value;
    let retry = a.cmd(Some(&ended["head"]), json!({"duration_seconds":90}));
    let new = agent.guarded("claim", "new", &retry).await.unwrap().value;
    assert_ne!(grant["token"], new["token"]);
    let offer = a.transfer(&new, &new["head"], &b);
    let competing = b.cmd(Some(&new["head"]), json!({"duration_seconds":60}));
    let hold = Contention::block(&mut s.admin, &s.case).await;
    let (hijack, notice, ()) = tokio::join!(
        another.guarded("claim", "while-passing", &competing),
        agent.guarded("handoff", "pass", &offer),
        hold.observe_then_commit(2)
    );
    assert!(hijack.is_err());
    let reserved = notice.unwrap().value;
    let cancel = b.cmd(
        Some(&reserved["head"]),
        json!({"reservation_id":reserved["reservation"]["id"]}),
    );
    assert!(
        agent
            .guarded("cancel-handoff", "cancel-self", &cancel)
            .await
            .is_err()
    );
    another
        .guarded("cancel-handoff", "cancel", &cancel)
        .await
        .unwrap();
    assert!(
        another
            .guarded("redeem", "late-redeem", &b.redeem(&reserved))
            .await
            .is_err()
    );
    assert_eq!(agent.ready(&s.case).await.unwrap().ready.len(), 1);
    s.stop().await;
}

#[tokio::test]
async fn private_recovery_revocation_and_atomic_transfer() {
    let mut f = Setup::start().await;
    let (a, b) = seed(&f).await;
    let main = Client::new(&f.base, "owner-key".into()).unwrap();
    let agent = Client::new(&f.base, "worker-key".into()).unwrap();
    let owner = main.casefile().await.unwrap();
    let lead = agent.casefile().await.unwrap();
    let second = Client::new(&f.base, "other-key".into()).unwrap();
    let delegate = second.casefile().await.unwrap();
    let cmd = a.cmd(None, json!({"duration_seconds":120}));
    let mut stale = cmd.clone();
    stale.case.generation += 1;
    let initial = observe(&mut f.admin, &a.case).await;
    assert!(lead.guarded("claim", "stale", &stale).await.is_err());
    for duration in [json!(0), json!(3601), json!(1.25), json!("20"), json!(-10)] {
        assert!(
            lead.guarded(
                "claim",
                "bounds",
                &a.cmd(None, json!({"duration_seconds":duration}))
            )
            .await
            .is_err()
        );
    }
    let actor_request = request_inspector(&f.base);
    let sql = "CREATE FUNCTION public.fail_lease() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'injected';END$$; CREATE CONSTRAINT TRIGGER fail_lease AFTER INSERT ON bpim.receipts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.fail_lease()";
    let clear = "DROP TRIGGER fail_lease ON bpim.receipts; DROP FUNCTION public.fail_lease()";
    sqlx::raw_sql(sql).execute(&mut f.admin).await.unwrap();
    assert!(lead.guarded("claim", "sample", &cmd).await.is_err());
    sqlx::raw_sql(clear).execute(&mut f.admin).await.unwrap();
    assert_eq!(initial, observe(&mut f.admin, &a.case).await);
    let drop_reply = actor_request
        .call("claim", json!(cmd))
        .bearer_auth("worker-key")
        .send()
        .await
        .unwrap();
    assert!(drop_reply.status().is_success());
    let id = drop_reply.headers()["bdp-call-id"].clone();
    drop(drop_reply);
    let claimed = observe(&mut f.admin, &a.case).await;
    let config = Setup::config(&f.app, &f.base);
    f.restart_with(config).await;
    let original = lead.guarded("claim", "sample", &cmd).await.unwrap();
    assert_eq!(original.call_id.to_string(), id.to_str().unwrap());
    let grant = &original.value;
    let snapshot = owner
        .show(&a.case, grant["attempt"]["id"].as_str().unwrap(), None)
        .await
        .unwrap();
    assert_eq!(snapshot.body["worker"], "worker");
    assert_eq!(snapshot.body["submitter"], "outsider");
    assert_eq!(snapshot.body["occurrence"], a.task);
    assert_eq!(snapshot.body["run"], a.pin);
    let attempt = serde_json::from_value(grant["attempt"].clone()).unwrap();
    let head = serde_json::from_value(grant["head"].clone()).unwrap();
    assert!(
        lead.submission_context(&f.case, &attempt, &head)
            .await
            .is_err()
    );
    delegate
        .submission_context(&f.case, &attempt, &head)
        .await
        .unwrap();
    assert!(delegate.guarded("claim", "sample", &cmd).await.is_err());
    let mut changed = cmd.clone();
    changed.input["duration_seconds"] = json!(90);
    assert!(lead.guarded("claim", "sample", &changed).await.is_err());
    let mut swapped = a.leased(grant, &grant["head"]);
    swapped.input["token"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    assert!(lead.guarded("release", "fake", &swapped).await.is_err());
    let revoke = a.cmd(Some(&grant["head"]), json!({}));
    assert!(
        lead.guarded("revoke-run", "impostor", &revoke)
            .await
            .is_err()
    );
    assert!(
        lead.guarded(
            "grant-worker",
            "wrong",
            &GuardedCommand {
                case: a.case.clone(),
                input: json!({"worker":"second"}),
                expected: json!({"assigned":false})
            }
        )
        .await
        .is_err()
    );
    assert!(
        f.worker
            .workflow(&f.case, "configure-policy", "sudo", json!({}))
            .await
            .is_err()
    );
    assert_eq!(observe(&mut f.admin, &a.case).await, claimed);
    let pass = a.transfer(grant, &grant["head"], &b);
    sqlx::raw_sql(sql).execute(&mut f.admin).await.unwrap();
    assert!(lead.guarded("handoff", "direction", &pass).await.is_err());
    sqlx::raw_sql(clear).execute(&mut f.admin).await.unwrap();
    assert_eq!(observe(&mut f.admin, &a.case).await, claimed);
    let mut extend = a.leased(grant, &grant["head"]);
    extend.input["duration_seconds"] = json!(1);
    let hold = Contention::block(&mut f.admin, &a.case).await;
    let (pulse, transfer, ()) = tokio::join!(
        lead.guarded("heartbeat", "alive", &extend),
        lead.guarded("handoff", "transfer", &pass),
        hold.observe_then_commit(2)
    );
    assert_ne!(pulse.is_ok(), transfer.is_ok());
    let notice = if let Ok(updated) = pulse {
        assert!(updated.value["deadline"].as_str().unwrap() > grant["deadline"].as_str().unwrap());
        lead.guarded(
            "handoff",
            "retry",
            &a.transfer(grant, &updated.value["head"], &b),
        )
        .await
        .unwrap()
    } else {
        transfer.unwrap()
    };
    assert!(
        !notice
            .value
            .to_string()
            .contains(grant["token"].as_str().unwrap())
    );
    assert!(
        delegate
            .submission_context(&f.case, &attempt, &head)
            .await
            .is_err()
    );
    assert_eq!(
        original,
        lead.guarded("claim", "sample", &cmd).await.unwrap()
    );
    let mut refresh = a.leased(grant, &notice.value["head"]);
    refresh.input["duration_seconds"] = json!(1);
    assert!(
        lead.guarded("heartbeat", "invalid", &refresh)
            .await
            .is_err()
    );
    let confirm = b.redeem(&notice.value);
    let acquired = delegate.guarded("redeem", "come", &confirm).await.unwrap();
    let second_attempt = serde_json::from_value(acquired.value["attempt"].clone()).unwrap();
    let second_head = serde_json::from_value(acquired.value["head"].clone()).unwrap();
    delegate
        .submission_context(&b.case, &second_attempt, &second_head)
        .await
        .unwrap();
    assert!(
        delegate
            .submission_context(&b.case, &attempt, &second_head)
            .await
            .is_err()
    );
    let mut expired = Setup::config(&f.app, &f.base);
    expired
        .credentials
        .insert("outsider".into(), "replacement-key".into());
    f.restart_with(expired).await;
    assert!(delegate.guarded("redeem", "come", &confirm).await.is_err());
    let fresh_http = Client::new(&f.base, "replacement-key".into()).unwrap();
    let fresh = fresh_http.casefile().await.unwrap();
    assert_eq!(
        acquired,
        fresh.guarded("redeem", "come", &confirm).await.unwrap()
    );
    let ended = owner
        .guarded(
            "revoke-run",
            "revoke",
            &b.cmd(Some(&acquired.value["head"]), json!({})),
        )
        .await
        .unwrap();
    assert_eq!(ended.value["ended"], acquired.value["attempt"]["id"]);
    assert!(fresh.guarded("redeem", "come", &confirm).await.is_err());
    assert!(
        fresh
            .submission_context(&b.case, &second_attempt, &second_head)
            .await
            .is_err()
    );
    assert_eq!(lead.ready(&a.case).await.unwrap().ready.len(), 1);
    f.stop().await;
}

fn request_inspector(origin: &str) -> public::Public {
    public::Public::new(origin, "worker-key")
}
#[allow(dead_code)]
#[path = "support/casefile.rs"]
mod public;

#[tokio::test]
async fn native_invocation_has_exact_role_and_historical_input_binding() {
    use bpim::definitions::{Definition, FORMATS};
    let mut s = Setup::start().await;
    let doc = Definition {
        name: "checks".into(),
        format: FORMATS[0].into(),
        source_id: "checks.toml".into(),
        source: include_str!("fixtures/definitions/checks.toml").into(),
    };
    let definition = s
        .http
        .publish_definition(&s.case, "contract", &doc)
        .await
        .unwrap();
    let plan = s
        .put("plan", "plan", json!({"formula_pins":[definition]}))
        .await;
    let created=s.op("invoke-definition",json!({"definition":definition,"plan":plan,"target":"process","bindings":{"repo":"one"}})).await;
    let task = &created["steps"]["lint"]["occurrence"];
    let blocked = &created["steps"]["report"]["occurrence"];
    let owner = s.http.casefile().await.unwrap();
    let worker = s.agent.casefile().await.unwrap();
    owner
        .guarded(
            "enroll",
            "enter",
            &GuardedCommand {
                case: s.case.clone(),
                expected: owner.guard_state(&s.case).await.unwrap(),
                input: json!({}),
            },
        )
        .await
        .unwrap();
    let a = Assignment::allow(&owner, &s.case, task, "worker", "worker").await;
    let b = Assignment::allow(&owner, &s.case, blocked, "worker", "worker").await;
    let before = observe(&mut s.admin, &s.case).await;
    let denied = b.cmd(None, json!({"duration_seconds":60}));
    assert!(worker.guarded("claim", "blocked", &denied).await.is_err());
    let mut replace = a.cmd(None, json!({"duration_seconds":60}));
    replace.input["run"] = json!(b.run);
    replace
        .expected
        .as_object_mut()
        .unwrap()
        .remove(a.pin["id"].as_str().unwrap());
    replace.expected[b.pin["id"].as_str().unwrap()] = b.pin["rev"].clone();
    assert!(worker.guarded("claim", "swapped", &replace).await.is_err());
    let mut foreign = a.cmd(None, json!({"duration_seconds":60}));
    foreign.input["occurrence"]["scope"] = json!("https://invalid.example/scope/");
    assert!(worker.guarded("claim", "scope", &foreign).await.is_err());
    let mut label = a.cmd(None, json!({"duration_seconds":60}));
    label.input["worker"] = json!("worker");
    assert!(worker.guarded("claim", "label", &label).await.is_err());
    assert!(
        s.worker
            .workflow(
                &s.case,
                "decide-plan",
                "bypass",
                json!({"decision":"approve","base":task,"proposal":task})
            )
            .await
            .is_err()
    );
    assert_eq!(before, observe(&mut s.admin, &s.case).await);
    let grant = worker
        .guarded(
            "claim",
            "allowed",
            &a.cmd(None, json!({"duration_seconds":60})),
        )
        .await
        .unwrap()
        .value;
    let snapshot = worker
        .show(&s.case, grant["attempt"]["id"].as_str().unwrap(), None)
        .await
        .unwrap();
    let row = worker
        .show(&s.case, task["id"].as_str().unwrap(), None)
        .await
        .unwrap();
    for k in ["plan", "inputs", "guidance", "dispatch"] {
        assert_eq!(snapshot.body[k], row.body[k], "{k}");
    }
    assert!(snapshot.body["dispatch"].is_object());
    let attempt = serde_json::from_value(grant["attempt"].clone()).unwrap();
    let head = serde_json::from_value(grant["head"].clone()).unwrap();
    let ctx = worker
        .submission_context(&s.case, &attempt, &head)
        .await
        .unwrap();
    assert_eq!(ctx["worker"], ctx["submitter"]);
    let mut heartbeat = a.leased(&grant, &grant["head"]);
    heartbeat.input["duration_seconds"] = json!(3600);
    let renewed = worker
        .guarded("heartbeat", "pulse", &heartbeat)
        .await
        .unwrap();
    assert_eq!(
        renewed,
        worker
            .guarded("heartbeat", "pulse", &heartbeat)
            .await
            .unwrap()
    );
    assert!(
        worker
            .submission_context(&s.case, &attempt, &head)
            .await
            .is_err()
    );
    let end = a.leased(&grant, &renewed.value["head"]);
    let done = worker.guarded("release", "end", &end).await.unwrap();
    let again = a.cmd(Some(&done.value["head"]), json!({"duration_seconds":120}));
    let next = worker.guarded("claim", "fresh", &again).await.unwrap();
    let mut stale = a.leased(&grant, &next.value["head"]);
    assert!(worker.guarded("release", "swapped", &stale).await.is_err());
    stale = a.leased(&next.value, &next.value["head"]);
    stale.input["token"] = grant["token"].clone();
    assert!(
        worker
            .guarded("release", "old-secret", &stale)
            .await
            .is_err()
    );
    s.stop().await;
}
