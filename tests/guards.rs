#[path = "support/guards.rs"]
mod observation;
#[allow(dead_code)]
#[path = "support/casefile.rs"]
mod public;
mod support;
use observation::observe;
#[allow(dead_code)]
#[path = "support/workflow.rs"]
mod fixture;
use bpim::*;
use fixture::Setup;
use serde_json::{Value, json};

fn request(case: &Case, expected: Value, input: Value) -> GuardedCommand {
    GuardedCommand {
        case: case.clone(),
        expected,
        input,
    }
}

#[tokio::test]
async fn cutover() {
    let mut s = Setup::start().await;
    let c = &s.case.clone();
    let http = Client::new(&s.base, "owner-key".into()).unwrap();
    let service = http.casefile().await.unwrap();
    let baseline = service.guard_state(c).await.unwrap();
    let transition = request(c, baseline, json!({}));
    let call = service.guarded("enroll", "cut", &transition).await.unwrap();
    let before = observe(&mut s.admin, c).await;
    assert_eq!(
        service.guarded("enroll", "cut", &transition).await.unwrap(),
        call
    );
    let args = json!({"id":"policy","kind":"input","body":{"evidence":{"scope":"urn:untouched"}}});
    assert!(
        s.session
            .workflow(c, "put-revision", "legacy", args.clone())
            .await
            .is_err()
    );
    assert!(
        s.http
            .workflow(c, "put-revision", "legacy", args.clone())
            .await
            .is_err()
    );
    assert_eq!(before, observe(&mut s.admin, c).await);
    let put = request(c, json!({"policy":null}), args.clone());
    let first = service
        .guarded("put-revision", "insert", &put)
        .await
        .unwrap();
    let head = first.value["rev"].clone();
    let mut a = request(c, json!({"policy":head}), args.clone());
    let mut b = a.clone();
    a.input["body"] = json!({"update":"a"});
    b.input["body"] = json!({"update":"b"});
    let (one, two) = tokio::join!(
        service.guarded("put-revision", "one", &a),
        service.guarded("put-revision", "two", &b)
    );
    assert_ne!(one.is_ok(), two.is_ok(), "{one:?} {two:?}");
    assert_eq!(service.history(c, "policy").await.unwrap().len(), 2);
    let after = observe(&mut s.admin, c).await;
    assert_eq!(
        s.session
            .guarded("put-revision", "insert", &put)
            .await
            .unwrap(),
        first
    );
    let mut different = put.clone();
    different.expected = json!({"policy":head});
    assert!(matches!(
        service.guarded("put-revision", "insert", &different).await,
        Err(Error::Conflict)
    ));
    assert!(
        s.worker
            .guarded("put-revision", "insert", &put)
            .await
            .is_err()
    );
    assert_eq!(after, observe(&mut s.admin, c).await);
    let provider = Provider::connect(Setup::config(&s.app, &s.base))
        .await
        .unwrap();
    let session = provider.authenticate("owner-key").unwrap();
    assert_eq!(
        session
            .guarded("put-revision", "insert", &put)
            .await
            .unwrap(),
        first
    );
    provider.close().await;
    s.stop().await;
}

#[tokio::test]
async fn lost_reply_and_competing_transports() {
    let mut f = Setup::start().await;
    let actor = public::Public::new(&f.base, "owner-key");
    let api = actor.negotiate().await;
    let c = api
        .provision(&Provision {
            key: "new-guard".into(),
            title: "Managed".into(),
        })
        .await
        .unwrap();
    let write = request(
        &c,
        json!({"item":null}),
        json!({"id":"item","kind":"input","body":{"proof":{"scope":"opaque","amount":1}}}),
    );
    let baseline = observe(&mut f.admin, &c).await;
    let send = |input: &GuardedCommand| {
        actor
            .call("put-revision", json!(input))
            .bearer_auth("owner-key")
    };
    let mut refused = write.clone();
    refused.case.address = f.case.address.clone();
    assert_eq!(send(&refused).send().await.unwrap().status(), 400);
    let mut unrelated = write.clone();
    unrelated.expected = json!({"item":null,"other":null});
    assert_eq!(send(&unrelated).send().await.unwrap().status(), 400);
    assert_eq!(observe(&mut f.admin, &c).await, baseline);
    // The server committed, but the caller discarded the entire terminal body.
    let lost = send(&write).send().await.unwrap();
    assert!(lost.status().is_success());
    drop(lost);
    let stored = observe(&mut f.admin, &c).await;
    let replacement = Provider::connect(Setup::config(&f.app, &f.base))
        .await
        .unwrap();
    let owner = replacement.authenticate("owner-key").unwrap();
    let replay = owner
        .guarded("put-revision", "sample", &write)
        .await
        .unwrap();
    assert_eq!(
        replay,
        api.guarded("put-revision", "sample", &write).await.unwrap()
    );
    assert!(
        stored["receipts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row[3] == json!(replay.call_id) && row[4] == json!(replay.transaction))
    );
    assert_eq!(
        send(&write)
            .header("bdp-cause", "changed-proof")
            .send()
            .await
            .unwrap()
            .status(),
        409
    );
    let mut opaque = write.clone();
    opaque.input["body"]["proof"]["scope"] = Value::Null;
    assert_eq!(send(&opaque).send().await.unwrap().status(), 409);
    assert!(
        f.session
            .guarded(
                "grant-worker",
                "sample",
                &request(&c, json!({"assigned":false}), json!({"worker":"worker"}))
            )
            .await
            .is_err()
    );
    assert_eq!(observe(&mut f.admin, &c).await, stored);
    let expected = json!({"item":replay.value["rev"]});
    let mut native = write.input.clone();
    native["body"] = json!({"writer":"native"});
    native["expected"] = expected.clone();
    let mut package = write.clone();
    package.expected = expected;
    package.input["body"] = json!({"writer":"package"});
    let (a, b) = tokio::join!(
        f.http.workflow(&c, "put-revision", "legacy-cas", native),
        api.guarded("put-revision", "extension-cas", &package)
    );
    assert_ne!(a.is_ok(), b.is_ok(), "{a:?} {b:?}");
    let after = observe(&mut f.admin, &c).await;
    for field in ["journal", "receipts"] {
        assert_eq!(
            after[field].as_array().unwrap().len(),
            stored[field].as_array().unwrap().len() + 1
        );
    }
    assert_eq!(
        after["history"].as_i64(),
        stored["history"].as_i64().map(|n| n + 1)
    );
    assert_eq!(api.history(&c, "item").await.unwrap().len(), 2);
    replacement.close().await;
    f.stop().await;
}

#[tokio::test]
async fn enrollment_and_rollback() {
    let mut f = Setup::start().await;
    let client = f.http.casefile().await.unwrap();
    let c = &f.case;
    let mut enrollment = request(c, client.guard_state(c).await.unwrap(), json!({}));
    f.put("base", "plan", json!({"version":2})).await;
    let snapshot = observe(&mut f.admin, c).await;
    assert!(matches!(
        client.guarded("enroll", "adopt", &enrollment).await,
        Err(Error::Guard("stale-head"))
    ));
    assert_eq!(observe(&mut f.admin, c).await, snapshot);
    enrollment.expected = client.guard_state(c).await.unwrap();
    client
        .guarded("enroll", "adopt", &enrollment)
        .await
        .unwrap();
    let before = observe(&mut f.admin, c).await;
    let cmd = request(
        c,
        json!({"fault":null}),
        json!({"id":"fault","kind":"input","body":{"opaque":{"scope":"urn:untouched"}}}),
    );
    sqlx::raw_sql("CREATE FUNCTION public.fail_guard() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'injected'; END$$;CREATE CONSTRAINT TRIGGER abort_guard AFTER INSERT ON bpim.receipts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.fail_guard()").execute(&mut f.admin).await.unwrap();
    assert!(client.guarded("put-revision", "lost", &cmd).await.is_err());
    assert_eq!(observe(&mut f.admin, c).await, before);
    sqlx::raw_sql("DROP TRIGGER abort_guard ON bpim.receipts;DROP FUNCTION public.fail_guard()")
        .execute(&mut f.admin)
        .await
        .unwrap();
    let native =
        json!({"id":"fault","kind":"input","body":cmd.input["body"],"expected":cmd.expected});
    let pin = f
        .http
        .workflow(c, "put-revision", "lost", native)
        .await
        .unwrap();
    assert_eq!(
        client
            .guarded("put-revision", "lost", &cmd)
            .await
            .unwrap()
            .value,
        pin
    );
    assert_eq!(
        client.history(c, "fault").await.unwrap()[0].body,
        cmd.input["body"]
    );
    f.stop().await;
}

#[tokio::test]
async fn guard_boundaries() {
    let mut f = Setup::start().await;
    let c = &f.case;
    let svc = f.http.casefile().await.unwrap();
    let snapshot = svc.guard_state(c).await.unwrap();
    svc.guarded("enroll", "manage", &request(c, snapshot, json!({})))
        .await
        .unwrap();
    let grant = request(c, json!({"assigned":false}), json!({"worker":"second"}));
    svc.guarded("grant-worker", "assign", &grant).await.unwrap();
    assert!(
        svc.guarded("grant-worker", "duplicate", &grant)
            .await
            .is_err()
    );
    let plan = svc
        .guarded(
            "put-revision",
            "pin",
            &request(
                c,
                json!({"plan":null}),
                json!({"id":"plan","kind":"plan","body":{"title":"initial"}}),
            ),
        )
        .await
        .unwrap()
        .value;
    let input = svc
        .guarded(
            "put-revision",
            "input",
            &request(
                c,
                json!({"input":null}),
                json!({"id":"input","kind":"input","body":{"v":1}}),
            ),
        )
        .await
        .unwrap()
        .value;
    svc.guarded(
        "put-revision",
        "modified",
        &request(
            c,
            json!({"input":input["rev"]}),
            json!({"id":"input","kind":"input","body":{"v":2}}),
        ),
    )
    .await
    .unwrap();
    let create = |name: &str| {
        request(
            c,
            json!({name:null,"workflow/active-plan":null}),
            json!({"id":name,"plan":plan,"inputs":[input],"guidance":[]}),
        )
    };
    let a = create("child");
    let b = create("parent");
    let child = svc.guarded("create-occurrence", "child", &a).await.unwrap();
    let parent = svc
        .guarded("create-occurrence", "parent", &b)
        .await
        .unwrap();
    let mut qualified = a.clone();
    qualified.input["inputs"][0]["scope"] = json!(c.address);
    assert_eq!(
        svc.guarded("create-occurrence", "child", &qualified)
            .await
            .unwrap(),
        child
    );
    let edge = request(
        c,
        json!({"child":child.value["rev"],"parent":parent.value["rev"]}),
        json!({"dependent":"child","prerequisite":"parent"}),
    );
    let relation = svc.guarded("add-dependency", "link", &edge).await.unwrap();
    let history = svc.history(c, "child").await.unwrap();
    let current = history.last().unwrap();
    assert_eq!(current.body["inputs"], json!([input]));
    assert_eq!(current.body["dependencies"], json!([relation.value]));
    let worker = f.agent.casefile().await.unwrap();
    assert_eq!(
        json!(worker.ready(c).await.unwrap().ready),
        json!([parent.value])
    );
    let unchanged = observe(&mut f.admin, c).await;
    let cycle = request(
        c,
        json!({"child":current.id.rev,"parent":parent.value["rev"]}),
        json!({"dependent":"parent","prerequisite":"child"}),
    );
    assert!(
        svc.guarded("add-dependency", "cycle", &cycle)
            .await
            .is_err()
    );
    let mut pin = a.clone();
    pin.input["plan"]["scope"] = json!("https://example.invalid/scopes/other/");
    assert!(
        svc.guarded("create-occurrence", "fake", &pin)
            .await
            .is_err()
    );
    for invalid in [
        json!({}),
        json!({"child":"bad"}),
        json!({"child":null,"extra":null}),
    ] {
        let bad = request(c, invalid, json!({"id":"child","kind":"input","body":{}}));
        assert!(svc.guarded("put-revision", "bad", &bad).await.is_err());
        assert!(
            f.session
                .guarded("put-revision", "bad", &bad)
                .await
                .is_err()
        );
    }
    let mut stale = grant.clone();
    stale.case.generation += 1;
    assert!(svc.guarded("grant-worker", "assign", &stale).await.is_err());
    stale.case.generation = 0;
    assert!(
        f.session
            .guarded("grant-worker", "assign", &stale)
            .await
            .is_err()
    );
    assert!(worker.guard_state(c).await.is_err());
    assert_eq!(observe(&mut f.admin, c).await, unchanged);
    f.stop().await;
}
