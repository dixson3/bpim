#[path = "support/workflow.rs"]
mod harness;
mod support;
use bpim::{definitions::*, *};
use harness::*;
use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Stdio};

fn checks() -> Definition {
    Definition {
        name: "checks".into(),
        format: FORMATS[0].into(),
        source_id: "checks.toml".into(),
        source: include_str!("fixtures/definitions/checks.toml").into(),
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn capability_and_wire_boundaries() {
    let mut f = Setup::start().await;
    let ready = f.worker.ready(&f.case.id).await.unwrap();
    let counts = f.counts().await;
    let url = format!(
        "{}/bpim/v1/casefiles/{}/definitions/validate",
        f.base, f.case.id.0
    );
    let client = reqwest::Client::new();
    let mut data = serde_json::to_value(checks()).unwrap();
    data["generation"] = json!(1);
    let mut payload = serde_json::to_vec(&data).unwrap();
    payload.resize(MAX_WIRE, b' ');
    let request = |b: Vec<u8>| client.post(&url).bearer_auth("owner-key").body(b);
    let response = request(payload.clone()).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.json::<Value>().await.unwrap(),
        validate(&checks()).unwrap()
    );
    payload.push(b' ');
    let error = request(payload).send().await.unwrap();
    assert_eq!(error.status(), 400);
    assert_eq!(error.json::<Value>().await.unwrap()["cause"], "size-limit");
    for (fault, status) in [
        (json!({"generation":2}), 409),
        (json!({"generation":true}), 400),
        (json!({"generation":0}), 400),
        (json!({"extra":null}), 400),
        (json!({"source":false}), 400),
        (json!({"source":"a".repeat(MAX_BYTES+1)}), 400),
        (json!({"format":"deferred"}), 400),
        (json!({"source":"\u{0000}"}), 400),
    ] {
        let mut v = data.clone();
        v.as_object_mut()
            .unwrap()
            .extend(fault.as_object().unwrap().clone());
        assert_eq!(
            request(serde_json::to_vec(&v).unwrap())
                .send()
                .await
                .unwrap()
                .status(),
            status
        );
    }
    assert_eq!(f.counts().await, counts);
    assert_eq!(f.worker.ready(&f.case.id).await.unwrap(), ready);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let mut case = f.case.clone();
    case.address = case.address.replace(&f.base, &origin);
    let calls = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
    let app = axum::Router::new().fallback({
        let calls = calls.clone();
        move |r: axum::extract::Request| {
            calls.lock().unwrap().push(r.method().clone());
            async move { axum::Json(json!({"profile":"future"})) }
        }
    });
    let server = tokio::spawn(axum::serve(listener, app).into_future());
    let sdk = Client::new(&origin, "guard".into()).unwrap();
    assert!(
        sdk.publish_definition(&case, "guard", &checks())
            .await
            .is_err()
    );
    assert_eq!(*calls.lock().unwrap(), [axum::http::Method::GET]);
    server.abort();
    let _ = server.await;
    let current = checks();
    let cap = f.http.definition_profile(&f.case).await.unwrap();
    assert!(supports(
        &cap,
        &f.case.address,
        &current.format,
        Some("process")
    ));
    let mut cap = cap;
    cap["targets"] = json!(["future"]);
    assert!(!supports(
        &cap,
        &f.case.address,
        &current.format,
        Some("process")
    ));
    f.stop().await;
}

async fn run_graph(target: &str) {
    let mut f = Setup::start().await;
    let doc = checks();
    let snapshot = f.counts().await;
    let local = f.session.validate_definition(&f.case, &doc).await.unwrap();
    let validated = f.http.validate_definition(&f.case, &doc).await.unwrap();
    assert_eq!(validated, local);
    assert!(matches!(
        f.worker.validate_definition(&f.case, &doc).await,
        Err(Error::Refused(_))
    ));
    let mut bad = doc.clone();
    bad.source.push_str("\nchildren = [{id='child'}]");
    assert!(matches!(
        f.http.publish_definition(&f.case, "bad", &bad).await,
        Err(Error::Definition { .. })
    ));
    assert_eq!(f.counts().await, snapshot);
    let p = serde_json::to_value(&doc).unwrap();
    let (a, b) = tokio::join!(
        f.http.publish_definition(&f.case, "http", &doc),
        f.session
            .workflow(&f.case, "publish-definition", "embed", p.clone())
    );
    let pin = json!(a.unwrap());
    assert_eq!(pin, b.unwrap());
    let ref_: Reference = serde_json::from_value(pin.clone()).unwrap();
    let item = f.http.get_definition(&f.case, &ref_).await.unwrap();
    assert_eq!(item.body, validated);
    let plan = f.put("plan", "plan", json!({"formula_pins":[pin]})).await;
    let args = json!({"definition":pin,"plan":plan,"target":target,"bindings":{"repo":"one"}});
    let before = f.counts().await;
    sqlx::raw_sql("CREATE FUNCTION public.abort_generation() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.kind='bpim/occurrence' THEN RAISE EXCEPTION 'rollback'; END IF;RETURN NEW; END$$; CREATE TRIGGER abort_generation AFTER INSERT ON bpim.revisions FOR EACH ROW EXECUTE FUNCTION public.abort_generation()").execute(&mut f.admin).await.unwrap();
    assert!(matches!(
        f.http
            .workflow(&f.case, "invoke-definition", "recover", args.clone())
            .await,
        Err(Error::Unavailable)
    ));
    assert_eq!(f.counts().await, before);
    sqlx::raw_sql(
        "DROP TRIGGER abort_generation ON bpim.revisions;DROP FUNCTION public.abort_generation()",
    )
    .execute(&mut f.admin)
    .await
    .unwrap();
    for bad in [
        json!({"unknown":"x"}),
        json!({}),
        json!({"repo":false}),
        json!({"repo":"x".repeat(MAX_BYTES)}),
    ] {
        let mut data = args.clone();
        data["bindings"] = bad;
        assert!(
            f.session
                .workflow(&f.case, "invoke-definition", "fail", data)
                .await
                .is_err()
        )
    }
    assert_eq!(before, f.counts().await);
    let (a, b) = tokio::join!(
        f.http
            .workflow(&f.case, "invoke-definition", "same", args.clone()),
        f.session
            .workflow(&f.case, "invoke-definition", "same", args.clone())
    );
    let first = a.unwrap();
    assert_eq!(first, b.unwrap());
    let mut equivalent = args.clone();
    equivalent["definition"]["scope"] = json!(f.case.address);
    let retry = f
        .session
        .workflow(&f.case, "invoke-definition", "same", equivalent)
        .await
        .unwrap();
    assert_eq!(first, retry);
    let mut changed = args.clone();
    changed["bindings"]["repo"] = json!("different");
    assert!(matches!(
        f.session
            .workflow(&f.case, "invoke-definition", "same", changed)
            .await,
        Err(Error::Conflict)
    ));
    let (x, y) = tokio::join!(
        f.http
            .workflow(&f.case, "invoke-definition", "parallel-a", args.clone()),
        f.http
            .workflow(&f.case, "invoke-definition", "parallel-b", args.clone())
    );
    let x = x.unwrap();
    let y = y.unwrap();
    assert_ne!(x["invocation"], y["invocation"]);
    assert_eq!(x["template"], first["template"]);
    assert_eq!(x["template"], y["template"]);
    let steps = &first["steps"];
    let lint = &steps["lint"]["occurrence"];
    let test = &steps["test"]["occurrence"];
    let report = &steps["report"]["occurrence"];
    assert_eq!(
        f.read(&steps["lint"]["input"]).await.body["step"]["title"],
        "Lint one"
    );
    let invocation = f.read(&first["invocation"]).await;
    assert_eq!(invocation.body["steps"], *steps);
    assert_eq!(invocation.body["bindings"]["resolved"]["repo"], "one");
    assert_eq!(
        f.read(report).await.body["dependencies"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(
        f.session
            .workflow(
                &f.case,
                "add-dependency",
                "rewrite",
                json!({"dependent":lint["id"],"prerequisite":test["id"]})
            )
            .await
            .is_err()
    );
    let ready = json!(f.worker.ready(&f.case.id).await.unwrap().ready);
    assert!(ready.as_array().unwrap().contains(lint));
    assert!(ready.as_array().unwrap().contains(test));
    assert!(!ready.as_array().unwrap().contains(report));
    let one = f.claim(lint).await;
    let two = f.claim(test).await;
    let outcome = f.complete(lint, &one, "passed").await;
    assert_eq!(
        f.read(&one["attempt"]).await.body["dispatch"],
        f.read(&outcome["outcome"]).await.body["dispatch"]
    );
    assert!(
        f.worker
            .workflow(
                &f.case,
                "claim",
                "blocked",
                json!({"occurrence":report,"duration_seconds":30})
            )
            .await
            .is_err()
    );
    f.complete(test, &two, "passed").await;
    let report_grant = f.claim(report).await;
    f.complete(report, &report_grant, "passed").await;
    assert_eq!(f.read(&first["invocation"]).await, invocation);
    if target == "process" {
        assert_ne!(first["run"], x["run"]);
        let prior = f.read(&first["run"]).await;
        let head = f.head(first["run"]["id"].as_str().unwrap()).await;
        assert_ne!(prior.id, head.id);
        for id in ["lint", "test", "report"] {
            assert_eq!(head.body["steps"][id]["state"], "completed");
            assert_eq!(prior.body["steps"][id]["state"], "open")
        }
        assert_eq!(
            f.read(&first["template"]).await.body["graph"],
            validated["graph"]
        );
    } else {
        assert!(first["template"].is_null() && first["run"].is_null())
    }
    let other = &x["steps"]["lint"]["occurrence"];
    let lease = f.claim(other).await;
    f.complete(other, &lease, "failed").await;
    let other_test = &x["steps"]["test"]["occurrence"];
    let lease = f.claim(other_test).await;
    f.complete(other_test, &lease, "passed").await;
    assert!(
        !json!(f.worker.ready(&f.case.id).await.unwrap().ready)
            .as_array()
            .unwrap()
            .contains(&x["steps"]["report"]["occurrence"])
    );
    let updated = Definition {
        source_id: "new".into(),
        source: doc.source.replace("Lint", "Review"),
        ..doc.clone()
    };
    let pin2 = f
        .http
        .publish_definition(&f.case, "edition-2", &updated)
        .await
        .unwrap();
    assert_ne!(pin, json!(pin2));
    assert_eq!(
        f.http
            .publish_definition(&f.case, "old", &doc)
            .await
            .unwrap(),
        item.id
    );
    assert_eq!(f.head(&pin2.id).await.id, pin2);
    assert_eq!(f.read(&pin).await, item);
    let mut next = args.clone();
    next["definition"] = json!(pin2);
    let other = f.op("invoke-definition", next).await;
    if target == "process" {
        assert_ne!(other["template"], first["template"])
    }
    let old = f.op("invoke-definition", args.clone()).await;
    assert_eq!(old["template"], first["template"]);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bpim"))
        .env("BPIM_BASE_URL", &f.base)
        .env("BPIM_TOKEN", "owner-key")
        .args([
            "workflow",
            &f.case.id.to_string(),
            "invoke-definition",
            "--generation",
            "1",
            "--request-id",
            "same",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    cmd.stdin
        .take()
        .unwrap()
        .write_all(args.to_string().as_bytes())
        .unwrap();
    let output = cmd.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        first
    );
    f.stop().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_and_process_history() {
    for target in TARGETS {
        run_graph(target).await;
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guarded_editions() {
    let mut f = Setup::start().await;
    let doc = checks();
    let ed1 = f
        .http
        .publish_definition(&f.case, "one", &doc)
        .await
        .unwrap();
    let mut alt = doc.clone();
    alt.source.push_str("\n# updated\n");
    let ed2 = f
        .http
        .publish_definition(&f.case, "two", &alt)
        .await
        .unwrap();
    let legacy = f.put("plan", "plan", json!({"formula_pins":[ed1]})).await;
    let task = f.create("check", &legacy).await;
    let active=f.op("configure-policy",json!({"plan_gate":"gate","legacy_base":legacy,"gates":{"gate":{"required":true,"approvers":["reviewer"]}}})).await;
    let plan = f.put("plan", "plan", json!({"formula_pins":[ed2]})).await;
    let invoke = |definition: &Pin, plan: &Value| json!({"definition":definition,"plan":plan,"target":"process","bindings":{"repo":""}});
    let blocked = f.counts().await;
    assert!(
        f.session
            .workflow(&f.case, "invoke-definition", "bad", invoke(&ed2, &legacy))
            .await
            .is_err()
    );
    assert!(
        f.session
            .workflow(&f.case, "invoke-definition", "bad", invoke(&ed2, &plan))
            .await
            .is_err()
    );
    assert_eq!(blocked, f.counts().await);
    let first = f.op("invoke-definition", invoke(&ed1, &legacy)).await;
    let generated = &first["steps"]["lint"]["occurrence"];
    let grant = f.claim(generated).await;
    let mut failure = submission(generated, &grant, "failed");
    failure["submission"]["amendment"] = json!({"plan":plan,"fix":"repair","retest":"verify"});
    let pending = f
        .worker
        .workflow(&f.case, "complete", "amend", failure)
        .await
        .unwrap();
    let other = f.op("invoke-definition", invoke(&ed1, &legacy)).await;
    let inflight = &other["steps"]["lint"]["occurrence"];
    let held = f.claim(inflight).await;
    f.reviewer
        .workflow(
            &f.case,
            "decide-plan",
            "ok",
            json!({"proposal":pending["proposal"],"base":active["active"],"decision":"approve"}),
        )
        .await
        .unwrap();
    assert!(
        f.session
            .workflow(
                &f.case,
                "invoke-definition",
                "historical",
                invoke(&ed1, &legacy)
            )
            .await
            .is_err()
    );
    assert!(
        f.worker
            .workflow(
                &f.case,
                "claim",
                "late",
                json!({"occurrence":task,"duration_seconds":60})
            )
            .await
            .is_err()
    );
    let result = f.complete(inflight, &held, "passed").await;
    assert_eq!(f.read(&result["occurrence"]).await.body["plan"], legacy);
    let new = f.op("invoke-definition", invoke(&ed2, &plan)).await;
    assert_ne!(first["template"], new["template"]);
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn native_literals_and_defaults() {
    let f = Setup::start().await;
    let plan = f.put("plan", "plan", json!({})).await;
    for (name, source) in [
        (
            "linear",
            include_str!("fixtures/definitions/linear.pim.edn"),
        ),
        (
            "adapted",
            include_str!("fixtures/definitions/momotron-adapted.edn"),
        ),
    ] {
        let edition = Definition {
            name: name.into(),
            source_id: name.into(),
            source: source.replace("Lint (literal)", "{{repo}}"),
            format: FORMATS[2].into(),
        };
        let description = f
            .http
            .publish_definition(&f.case, name, &edition)
            .await
            .unwrap();
        let graph = f
            .session
            .validate_definition(&f.case, &edition)
            .await
            .unwrap()["graph"]
            .clone();
        for target in TARGETS {
            let key = format!("{name}/{target}");
            let mut args =
                json!({"definition":description,"plan":plan,"target":target,"bindings":{}});
            let ack = f
                .http
                .workflow(&f.case, "invoke-definition", &key, args.clone())
                .await
                .unwrap();
            if target == "process" {
                assert_eq!(f.read(&ack["template"]).await.body["graph"], graph);
            }
            for step in graph["steps"].as_array().unwrap() {
                let name = step["id"].as_str().unwrap();
                let record = &ack["steps"][name];
                let work = &record["occurrence"];
                let input = &record["input"];
                assert_eq!(f.read(input).await.body["step"], *step);
                assert!(
                    json!(f.worker.ready(&f.case.id).await.unwrap().ready)
                        .as_array()
                        .unwrap()
                        .contains(work)
                );
                let grant = f.claim(work).await;
                let mut args = submission(work, &grant, "passed");
                args["submission"]["refs"] = json!([input]);
                f.worker
                    .workflow(&f.case, "complete", &uuid::Uuid::new_v4().to_string(), args)
                    .await
                    .unwrap();
            }
            if name == "linear" {
                args["bindings"]["repo"] = json!("");
                assert!(matches!(
                    f.session
                        .workflow(&f.case, "invoke-definition", &key, args.clone())
                        .await,
                    Err(Error::Conflict)
                ));
                let ack2 = f.op("invoke-definition", args.clone()).await;
                assert_eq!(ack2["template"], ack["template"]);
                assert_ne!(ack2["invocation"], ack["invocation"]);
                args["bindings"]["repo"] = json!("not-substituted");
                let other = f.op("invoke-definition", args).await;
                assert_eq!(
                    f.read(&other["steps"]["lint"]["input"]).await.body["step"]["title"],
                    "{{repo}}"
                );
            }
        }
    }
    f.stop().await;
}
