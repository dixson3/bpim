#[path = "support/workflow.rs"]
mod harness;
mod support;
use bpim::*;
use harness::*;
use serde_json::{Value, json};
use sqlx::Connection;
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claims_and_dependencies() {
    let mut f = Setup::start().await;
    let case = &f.case;
    let plan = f.put("plan", "plan", json!({"goal":"scope"})).await;
    let input = f.put("input", "input", json!({"version":1})).await;
    let guidance = f.put("guide", "guidance", json!({"repo":"local"})).await;
    let work = f
        .op(
            "create-occurrence",
            json!({"id":"work","plan":plan,"inputs":[input],"guidance":[guidance]}),
        )
        .await;
    f.put("input", "input", json!({"version":2})).await;
    assert_eq!(
        f.worker.candidates().await.unwrap(),
        f.agent.candidates().await.unwrap()
    );
    assert_eq!(
        json!(f.agent.ready(case).await.unwrap().ready),
        json!([work])
    );
    let request = json!({"occurrence":work,"duration_seconds":45});
    let (a, b) = tokio::join!(
        f.worker.workflow(case, "claim", "take", request.clone()),
        f.agent.workflow(case, "claim", "race", request.clone())
    );
    assert_ne!(a.is_ok(), b.is_ok(), "{a:?} {b:?}");
    let key = if a.is_ok() { "take" } else { "race" };
    let grant = a.or(b).unwrap();
    assert_eq!(
        grant,
        f.agent
            .workflow(case, "claim", key, request.clone())
            .await
            .unwrap()
    );
    let attempt = f.read(&grant["attempt"]).await;
    assert_eq!(attempt.body["inputs"], json!([input]));
    assert_eq!(attempt.body["guidance"], json!([guidance]));
    assert_eq!(attempt.body["plan"], plan);
    assert_eq!(f.read(&input).await.body["version"], 1);
    assert!(matches!(
        f.session
            .workflow(case, "claim", key, request.clone())
            .await,
        Err(Error::Refused(_))
    ));
    let mut heartbeat = lease(&work, &grant);
    heartbeat["duration_seconds"] = json!(90);
    let renewed = f
        .worker
        .workflow(case, "heartbeat", "longer", heartbeat.clone())
        .await
        .unwrap();
    assert_eq!(
        renewed,
        f.agent
            .workflow(case, "heartbeat", "longer", heartbeat.clone())
            .await
            .unwrap()
    );
    let parse =
        |v: &Value| chrono::DateTime::parse_from_rfc3339(v["deadline"].as_str().unwrap()).unwrap();
    assert_eq!((parse(&renewed) - parse(&grant)).num_seconds(), 90);
    let before = f.counts().await;
    for changed in [
        json!({"duration_seconds":0}),
        json!({"duration_seconds":true}),
        json!({"duration_seconds":3601}),
        json!({"duration_seconds":1.5}),
        json!({"duration_seconds":null}),
        json!({"unexpected":{}}),
    ] {
        let mut args = request.clone();
        args.as_object_mut()
            .unwrap()
            .extend(changed.as_object().unwrap().clone());
        assert!(
            f.worker
                .workflow(&f.case, "claim", "bad", args)
                .await
                .is_err()
        );
    }
    assert_eq!(before, f.counts().await);
    let release = lease(&work, &grant);
    f.worker
        .workflow(&f.case, "release", "drop", release.clone())
        .await
        .unwrap();
    let second = f.claim(&work).await;
    assert_ne!(second["attempt"], grant["attempt"]);
    assert_ne!(second["token"], grant["token"]);
    assert!(
        f.worker
            .workflow(&f.case, "heartbeat", "old", heartbeat)
            .await
            .is_err()
    );
    f.create("prior", &plan).await;
    let edge = f
        .op(
            "add-dependency",
            json!({"dependent":"work","prerequisite":"prior"}),
        )
        .await;
    assert!(
        f.session
            .workflow(
                &f.case,
                "add-dependency",
                "cycle",
                json!({"prerequisite":"work","dependent":"prior"})
            )
            .await
            .is_err()
    );
    assert!(
        f.worker
            .workflow(
                &f.case,
                "complete",
                "blocked",
                submission(&work, &second, "passed")
            )
            .await
            .is_err()
    );
    let prior = f.head("prior").await;
    let pin = json!(prior.id);
    let prior_grant = f.claim(&pin).await;
    f.complete(&pin, &prior_grant, "passed").await;
    let accepted = f.complete(&work, &second, "passed").await;
    assert_eq!(
        f.read(&accepted["occurrence"]).await.body["dependencies"],
        json!([edge])
    );
    assert!(f.worker.ready(&f.case.id).await.unwrap().ready.is_empty());
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plans_and_completion() {
    let mut f = Setup::start().await;
    let plan = f.put("plan", "plan", json!({"version":1})).await;
    let test = f.create("test", &plan).await;
    let config = json!({"plan_gate":"review","legacy_base":plan,"gates":{"review":{"required":true,"approvers":["reviewer","second"]}}});
    let policy = f.op("configure-policy", config.clone()).await;
    let next = f.put("plan", "plan", json!({"version":2})).await;
    let revision = f.claim(&test).await;
    let mut args = submission(&test, &revision, "failed");
    args["submission"]["amendment"] = json!({"plan":next,"fix":"fix","retest":"retest"});
    let before = f.counts().await;
    sqlx::raw_sql("CREATE FUNCTION public.inject() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fault'; END$$; CREATE CONSTRAINT TRIGGER inject AFTER INSERT ON bpim.receipts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.inject()").execute(&mut f.admin).await.unwrap();
    assert!(matches!(
        f.worker
            .workflow(&f.case, "complete", "failure", args.clone())
            .await,
        Err(Error::Unavailable)
    ));
    assert_eq!(before, f.counts().await);
    sqlx::raw_sql("DROP TRIGGER inject ON bpim.receipts; DROP FUNCTION public.inject()")
        .execute(&mut f.admin)
        .await
        .unwrap();
    let ack = f
        .agent
        .workflow(&f.case, "complete", "failure", args.clone())
        .await
        .unwrap();
    assert!(ack["decision"].is_null());
    assert_eq!(ack["active"], policy["active"]);
    let recovered = Provider::connect(Setup::config(&f.app, &f.base))
        .await
        .unwrap();
    let restarted = recovered.authenticate("worker-key").unwrap();
    assert_eq!(
        restarted
            .workflow(&f.case, "complete", "recovered", args.clone())
            .await
            .unwrap(),
        ack
    );
    let mut changed = args.clone();
    changed["submission"]["evidence"] = json!({"change":true});
    assert!(matches!(
        restarted
            .workflow(&f.case, "complete", "new", changed)
            .await,
        Err(Error::Guard("submission-conflict"))
    ));
    let mut wrong = args.clone();
    wrong["token"] = json!("bad");
    assert!(
        restarted
            .workflow(&f.case, "complete", "wrong", wrong)
            .await
            .is_err()
    );
    assert_eq!(f.head("fix").await.body["state"], "pending");
    assert!(f.worker.ready(&f.case.id).await.unwrap().ready.is_empty());
    assert!(
        f.session
            .workflow(
                &f.case,
                "configure-policy",
                "reconfigure",
                json!({"legacy_base":null,"plan_gate":"review","gates":config["gates"]})
            )
            .await
            .is_err()
    );
    let decide = json!({"proposal":ack["proposal"],"base":policy["active"],"decision":"approve"});
    let human = f
        .human
        .workflow(&f.case, "decide-plan", "approve", decide.clone())
        .await
        .unwrap();
    assert_eq!(
        f.reviewer
            .workflow(&f.case, "decide-plan", "approve", decide.clone())
            .await
            .unwrap(),
        human
    );
    assert!(
        f.reviewer
            .workflow(&f.case, "decide-plan", "late", decide)
            .await
            .is_err()
    );
    assert_eq!(f.read(&human["active"]).await.body["plan"], next);
    let fix = json!(f.head("fix").await.id);
    let retest = json!(f.head("retest").await.id);
    let grant = f.claim(&fix).await;
    f.complete(&fix, &grant, "passed").await;
    let grant = f.claim(&retest).await;
    let snapshot = f.read(&grant["attempt"]).await;
    assert_eq!(snapshot.body["expected_commit"], "a".repeat(40));
    let mut wrong = submission(&retest, &grant, "passed");
    wrong["submission"]["commit"] = json!("b".repeat(40));
    assert!(matches!(
        f.worker
            .workflow(&f.case, "complete", "wrong-commit", wrong)
            .await,
        Err(Error::Guard("commit-mismatch"))
    ));
    f.complete(&retest, &grant, "passed").await;
    assert_eq!(
        f.worker
            .workflow(&f.case, "complete", "again", args)
            .await
            .unwrap(),
        ack
    );
    recovered.close().await;
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_waiter_uses_fresh_database_time() {
    let mut f = Setup::start().await;
    let plan = f.put("plan", "plan", json!({})).await;
    let first = f.create("task", &plan).await;
    let token = f.claim(&first).await;
    let mut admin = f.admin.begin().await.unwrap();
    let id = f.case.id.0.to_string();
    sqlx::query("UPDATE bpim.leases SET deadline=clock_timestamp()+interval '500 milliseconds' WHERE case_id=$1").bind(&id).execute(&mut *admin).await.unwrap();
    sqlx::query("SELECT FROM bpim.cases WHERE id=$1 FOR UPDATE")
        .bind(&id)
        .execute(&mut *admin)
        .await
        .unwrap();
    let mut a = lease(&first, &token);
    a["duration_seconds"] = json!(20);
    let waiting = tokio::spawn({
        let user = f.worker.clone();
        let case = f.case.clone();
        async move { user.workflow(&case, "heartbeat", "late", a).await }
    });
    tokio::time::timeout(Duration::from_secs(4),async{loop{let blocked:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE pg_backend_pid()=ANY(pg_blocking_pids(pid)))").fetch_one(&mut *admin).await.unwrap();if blocked{break}tokio::time::sleep(Duration::from_millis(5)).await;}}).await.unwrap();
    let other = tokio::time::timeout(Duration::from_secs(2), async {
        let other = f
            .session
            .provision(Provision {
                key: "other".into(),
                title: "Independent".into(),
            })
            .await
            .unwrap();
        f.session
            .workflow(&other, "grant-worker", "grant", json!({"worker":"worker"}))
            .await
            .unwrap();
        other
    })
    .await
    .unwrap();
    assert_ne!(other.id, f.case.id);
    sqlx::query("SELECT pg_sleep(greatest(0,extract(epoch FROM deadline-clock_timestamp())::float8)) FROM bpim.leases WHERE case_id=$1").bind(id).execute(&mut *admin).await.unwrap();
    admin.commit().await.unwrap();
    assert!(matches!(
        waiting.await.unwrap(),
        Err(Error::Guard("stale-acquisition"))
    ));
    let new = f.claim(&first).await;
    assert_ne!(new["attempt"], token["attempt"]);
    assert!(
        f.worker
            .workflow(&f.case, "release", "lost", lease(&first, &token))
            .await
            .is_err()
    );
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn authorization_and_replay_after_disconnect() {
    let mut f = Setup::start().await;
    let plan = f.put("plan", "plan", json!({})).await;
    let task = f.create("resource", &plan).await;
    let other = f.provider.authenticate("second-key").unwrap();
    f.op("grant-worker", json!({"worker":"second"})).await;
    assert_eq!(f.worker.candidates().await.unwrap().len(), 1);
    let before = f.counts().await;
    for input in [
        json!({"id":"workflow/active-plan","kind":"plan","body":{}}),
        json!({"id":"../x","kind":"input","body":{}}),
        json!({"id":"casefile","kind":"input","body":{}}),
        json!({"id":"x","kind":"input","body":{},"unknown":[]}),
        json!({"id":"x","kind":true,"body":{}}),
        json!({"id":"x","kind":"sketch","body":{}}),
    ] {
        assert!(
            f.session
                .workflow(&f.case, "put-revision", "no", input)
                .await
                .is_err()
        );
    }
    let mut foreign = task.clone();
    foreign["scope"] = json!("https://invalid.local/scopes/foreign/");
    assert!(matches!(
        f.worker
            .workflow(
                &f.case,
                "claim",
                "blocked",
                json!({"occurrence":foreign,"duration_seconds":10})
            )
            .await,
        Err(Error::Missing)
    ));
    let args = json!({"occurrence":task,"duration_seconds":30});
    sqlx::raw_sql("CREATE FUNCTION public.abort_attempt() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.operation='claim' THEN RAISE EXCEPTION 'interrupt';END IF;RETURN NEW;END$$;CREATE TRIGGER abort_attempt BEFORE INSERT ON bpim.receipts FOR EACH ROW EXECUTE FUNCTION public.abort_attempt()").execute(&mut f.admin).await.unwrap();
    assert!(matches!(
        f.worker
            .workflow(&f.case, "claim", "dropped", args.clone())
            .await,
        Err(Error::Unavailable)
    ));
    assert_eq!(f.counts().await, before);
    sqlx::raw_sql(
        "DROP TRIGGER abort_attempt ON bpim.receipts;DROP FUNCTION public.abort_attempt()",
    )
    .execute(&mut f.admin)
    .await
    .unwrap();
    let (left, right) = tokio::join!(
        f.worker.workflow(&f.case, "claim", "dropped", args.clone()),
        other.workflow(&f.case, "claim", "dropped", args.clone())
    );
    assert_ne!(left.is_ok(), right.is_ok());
    let (principal, token, rival, acquisition) = match left {
        Ok(reply) => ("worker", "worker-key", other, reply),
        Err(_) => ("second", "second-key", f.worker.clone(), right.unwrap()),
    };
    let state = f.counts().await;
    assert_eq!(state[3], 1);
    assert_eq!(state[2], before[2] + 1);
    let proof: String = sqlx::query_scalar("SELECT proof FROM bpim.leases WHERE principal=$1")
        .bind(principal)
        .fetch_one(&mut f.admin)
        .await
        .unwrap();
    let snapshot = f.read(&acquisition["attempt"]).await;
    assert_eq!(snapshot.body["worker"], principal);
    assert!(
        !snapshot
            .body
            .to_string()
            .contains(acquisition["token"].as_str().unwrap())
    );
    assert!(!snapshot.body.to_string().contains(&proof));
    assert_eq!(acquisition["token"].as_str().unwrap().len(), 43);
    let fresh = Provider::connect(Setup::config(&f.app, &f.base))
        .await
        .unwrap();
    let caller = fresh.authenticate(token).unwrap();
    let client = Client::new(&f.base, token.into()).unwrap();
    assert_eq!(
        caller
            .workflow(&f.case, "claim", "dropped", args.clone())
            .await
            .unwrap(),
        acquisition
    );
    let mut qualified = args.clone();
    qualified["occurrence"]["scope"] = json!(f.case.address);
    assert_eq!(
        client
            .workflow(&f.case, "claim", "dropped", qualified)
            .await
            .unwrap(),
        acquisition
    );
    assert!(
        rival
            .workflow(&f.case, "claim", "dropped", args)
            .await
            .is_err()
    );
    let submitted = submission(&task, &acquisition, "passed");
    assert!(matches!(
        rival
            .workflow(&f.case, "complete", "proof", submitted.clone())
            .await,
        Err(Error::Guard("stale-acquisition"))
    ));
    let mut tampered = submitted.clone();
    tampered["submission"]["refs"] = json!([plan]);
    assert!(
        caller
            .workflow(&f.case, "complete", "malformed", tampered)
            .await
            .is_err()
    );
    assert_eq!(f.counts().await, state);
    let ack = client
        .workflow(&f.case, "complete", "proof", submitted.clone())
        .await
        .unwrap();
    fresh.close().await;
    let recovered = Provider::connect(Setup::config(&f.app, &f.base))
        .await
        .unwrap();
    let worker = recovered.authenticate(token).unwrap();
    assert_eq!(
        worker
            .workflow(&f.case, "complete", "lost", submitted.clone())
            .await
            .unwrap(),
        ack
    );
    let mut changed = submitted.clone();
    changed["submission"]["commit"] = json!("f".repeat(40));
    assert!(matches!(
        worker.workflow(&f.case, "complete", "lost", changed).await,
        Err(Error::Guard("submission-conflict"))
    ));
    let delta = f.counts().await;
    assert_eq!(delta[2], state[2] + 2);
    assert_eq!(delta[3], 0);
    recovered.close().await;
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn visible_revision_fences_and_missing_inputs() {
    let mut f = Setup::start().await;
    let original = f.put("plan", "plan", json!({"v":1})).await;
    let input = f.put("one", "input", json!({"value":1})).await;
    let guidance = f
        .put("two", "guidance", json!({"instruction":"review"}))
        .await;
    let mut args = json!({"id":"X","plan":original,"inputs":[input],"guidance":[guidance]});
    let before = f.counts().await;
    for (key, bad) in [
        ("inputs", json!([guidance])),
        ("guidance", json!([input])),
        ("plan", input.clone()),
        ("inputs", json!([{"id":"input","rev":"absent"}])),
        ("guidance", json!([{"id":"two","rev":false}])),
        (
            "inputs",
            json!([{"id":"one","rev":input["rev"],"scope":null}]),
        ),
    ] {
        let mut change = args.clone();
        change[key] = bad;
        assert!(
            f.session
                .workflow(&f.case, "create-occurrence", "bad", change)
                .await
                .is_err()
        );
    }
    assert_eq!(before, f.counts().await);
    args["inputs"][0]["scope"] = json!(f.case.address);
    let x = f
        .http
        .workflow(&f.case, "create-occurrence", "create", args.clone())
        .await
        .unwrap();
    args["inputs"][0].as_object_mut().unwrap().remove("scope");
    assert_eq!(
        x,
        f.session
            .workflow(&f.case, "create-occurrence", "create", args)
            .await
            .unwrap()
    );
    let y = f.create("Y", &original).await;
    let _ = f.create("Z", &original).await;
    let dependency = |a: &str, b: &str| json!({"dependent":a,"prerequisite":b});
    f.op("add-dependency", dependency("X", "Y")).await;
    f.op("add-dependency", dependency("Y", "Z")).await;
    let before = f.counts().await;
    for pair in [("Z", "X"), ("Z", "Z"), ("Y", "Z"), ("X", "missing")] {
        assert!(
            f.session
                .workflow(
                    &f.case,
                    "add-dependency",
                    "fail",
                    dependency(pair.0, pair.1)
                )
                .await
                .is_err()
        );
    }
    for v in [&x, &y] {
        assert!(
            f.worker
                .workflow(
                    &f.case,
                    "claim",
                    "outdated",
                    json!({"occurrence":v,"duration_seconds":25})
                )
                .await
                .is_err()
        );
    }
    assert_eq!(before, f.counts().await);
    let ready = f.agent.ready(&f.case).await.unwrap().ready;
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].id, "Z");
    let cmd = std::process::Command::new(env!("CARGO_BIN_EXE_bpim"))
        .env("BPIM_BASE_URL", &f.base)
        .env("BPIM_TOKEN", "worker-key")
        .args(["candidates"])
        .output()
        .unwrap();
    assert!(cmd.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&cmd.stdout).unwrap(),
        json!(f.worker.candidates().await.unwrap())
    );
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn typed_worker_and_immutable_attempts() {
    let mut f = Setup::start().await;
    let plan = f.put("plan", "plan", json!({"revision":"original"})).await;
    let input = f.put("input", "input", json!({"content":"old"})).await;
    let path = f
        .op(
            "create-occurrence",
            json!({"id":"batch","plan":plan,"inputs":[input],"guidance":[]}),
        )
        .await;
    let pinned: Pin = serde_json::from_value(path.clone()).unwrap();
    let foreign = f
        .session
        .provision(Provision {
            key: "separate".into(),
            title: "Another scope".into(),
        })
        .await
        .unwrap();
    let before = f.counts().await;
    let scoped = |reference: &Value, scope: &str| {
        let mut result = reference.clone();
        result["scope"] = json!(scope);
        result
    };
    assert!(matches!(f.session.workflow(&f.case,"create-occurrence","denied",json!({"id":"wrong","plan":scoped(&plan,&foreign.address),"inputs":[],"guidance":[]})).await,Err(Error::Missing)));
    assert!(f.worker.claim(&f.case, "zero", &pinned, 0).await.is_err());
    assert_eq!(before, f.counts().await);
    let grant = f.worker.claim(&f.case, "first", &pinned, 1).await.unwrap();
    assert!(!format!("{grant:?}").contains(&grant.token));
    let deadline = f
        .agent
        .heartbeat(&f.case, "extend", "batch", &grant, 3600)
        .await
        .unwrap();
    assert_eq!(
        deadline.deadline - grant.deadline,
        chrono::TimeDelta::hours(1)
    );
    f.worker
        .release(&f.case, "free", "batch", &grant)
        .await
        .unwrap();
    f.agent
        .release(&f.case, "free", "batch", &grant)
        .await
        .unwrap();
    let active = f
        .agent
        .claim(&f.case, "second", &pinned, 120)
        .await
        .unwrap();
    let replay = f.worker.claim(&f.case, "first", &pinned, 1).await.unwrap();
    assert_eq!(grant, replay);
    assert!(
        f.worker
            .release(&f.case, "late", "batch", &grant)
            .await
            .is_err()
    );
    f.put("input", "input", json!({"content":"new"})).await;
    let body = f
        .session
        .show(&f.scope, &active.attempt.id, Some(active.attempt.rev))
        .await
        .unwrap()
        .body;
    assert_eq!(body["inputs"], json!([input]));
    assert_eq!(f.read(&body["inputs"][0]).await.body["content"], "old");
    let report = Submission {
        verdict: "passed".into(),
        commit: "b".repeat(64),
        evidence: json!({"test":"fixture"}),
        refs: vec![serde_json::from_value(scoped(&input, &f.case.address)).unwrap()],
        amendment: None,
    };
    let ack = f
        .agent
        .complete(&f.case, "send", "batch", &active, &report)
        .await
        .unwrap();
    assert_eq!(
        f.worker
            .complete(&f.case, "recover", "batch", &active, &report)
            .await
            .unwrap(),
        ack
    );
    assert_eq!(
        f.read(&json!(ack.evidence)).await.body["refs"],
        json!([input])
    );
    assert!(!json!(ack).to_string().contains(&active.token));
    assert_eq!(f.head("batch").await.body["state"], "completed");
    f.stop().await;
}
