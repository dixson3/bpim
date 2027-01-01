#[allow(dead_code)]
#[path = "support/workflow.rs"]
mod fixture;
#[path = "support/casefile.rs"]
mod public;
mod support;
use axum::{
    body::{Body, to_bytes},
    extract::Request,
    middleware::{Next, from_fn},
    response::Response,
};
use bpim::*;
use fixture::Setup;
use public::Public;
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering::SeqCst},
};
use tokio::net::TcpListener;
use uuid::Uuid;

#[tokio::test]
async fn registry() {
    let s = Setup::start().await;
    let client = s.http.casefile_from_scope(&s.case.address).await.unwrap();
    assert!(
        s.http
            .casefile_from_scope(
                "https://example.invalid/scopes/00000000-0000-4000-8000-000000000001/"
            )
            .await
            .is_err()
    );
    assert_eq!(client.reflect().await.unwrap().len(), 65);
    let request = Provision {
        key: "registry-test".into(),
        title: "Registry".into(),
    };
    let case = client.provision(&request).await.unwrap();
    assert_eq!(client.provision(&request).await.unwrap(), case);
    assert_eq!(client.open(&case.id).await.unwrap(), case);
    assert_eq!(client.list().await.unwrap().len(), 2);
    let other = Client::new(&s.base, "other-key".into()).unwrap();
    let foreign = other.casefile().await.unwrap();
    assert!(foreign.list().await.unwrap().is_empty());
    assert!(matches!(foreign.open(&case.id).await, Err(Error::Missing)));
    let initial = client.show(&case, "casefile", None).await.unwrap();
    assert_eq!(initial.body, json!({"title":"Registry"}));
    let exact = Reference {
        id: "casefile".into(),
        scope: Some(case.address.clone()),
        rev: Some(initial.id.rev),
    };
    assert_eq!(client.resolve_pin(&case, &exact).await.unwrap(), initial);
    let changed = Provision {
        title: "changed".into(),
        ..request
    };
    assert!(matches!(
        client.provision(&changed).await,
        Err(Error::Conflict)
    ));
    let plan = s.put("plan", "plan", json!({"goal":"registry"})).await;
    let work = s.create("work", &plan).await;
    let worker = s.agent.casefile().await.unwrap();
    assert_eq!(
        json!(worker.ready(&s.case).await.unwrap().ready),
        json!([work])
    );
    assert_eq!(
        worker.candidates().await.unwrap(),
        s.worker.candidates().await.unwrap()
    );
    for (op, args) in [
        ("grant-worker", json!({"worker":"worker"})),
        (
            "put-revision",
            json!({"id":"plan","kind":"plan","body":{"goal":"second"}}),
        ),
    ] {
        let expected = if op == "grant-worker" {
            json!({"assigned":false})
        } else {
            json!({"plan":null})
        };
        client
            .guarded(
                op,
                &Uuid::new_v4().to_string(),
                &GuardedCommand {
                    case: case.clone(),
                    expected,
                    input: args,
                },
            )
            .await
            .unwrap();
    }
    let current = client.show(&case, "plan", None).await.unwrap();
    client
        .guarded(
            "create-occurrence",
            "work",
            &GuardedCommand {
                case: case.clone(),
                expected: json!({"work":null,"workflow/active-plan":null}),
                input: json!({"id":"work","plan":current.id,"inputs":[],"guidance":[]}),
            },
        )
        .await
        .unwrap();
    let found = worker.candidates().await.unwrap();
    assert_eq!(found.len(), 2);
    for d in found {
        assert_eq!(worker.ready(&d.case).await.unwrap(), d);
    }
    assert!(foreign.candidates().await.unwrap().is_empty());
    assert!(foreign.ready(&s.case).await.is_err());
    let before = client.show(&s.case, "plan", None).await.unwrap();
    s.put("plan", "plan", json!({"goal":"new"})).await;
    assert_ne!(
        client.show(&s.case, "plan", None).await.unwrap().id,
        before.id
    );
    let mut pin = Reference {
        id: "plan".into(),
        scope: Some(s.case.address.clone()),
        rev: Some(before.id.rev),
    };
    assert_eq!(client.resolve_pin(&s.case, &pin).await.unwrap(), before);
    assert_eq!(client.show(&s.case, "plan", pin.rev).await.unwrap(), before);
    pin.rev = Some(Uuid::new_v4());
    assert!(matches!(
        client.resolve_pin(&s.case, &pin).await,
        Err(Error::Missing)
    ));
    pin.scope = Some(case.address.clone());
    assert!(client.resolve_pin(&s.case, &pin).await.is_err());
    let mut stale = s.case.clone();
    stale.generation += 1;
    assert!(client.show(&stale, "plan", None).await.is_err());
    let mut forged = s.case.clone();
    forged.address = case.address;
    assert!(client.show(&forged, "plan", None).await.is_err());
    s.stop().await;
}

async fn corrupt(request: Request, next: Next, mode: usize, posts: &AtomicUsize) -> Response {
    let path = request.uri().path().to_owned();
    if request.method() == "POST" {
        posts.fetch_add(1, SeqCst);
    }
    let mut reply = next.run(request).await;
    if path == "/casefile/" && mode == 1 {
        reply.headers_mut().insert(
            "link",
            "<https://example.invalid/>; rel=\"urn:bpim:casefile\""
                .parse()
                .unwrap(),
        );
    }
    if path.ends_with("/catalog") && (2..=9).contains(&mode) {
        let bytes = to_bytes(std::mem::take(reply.body_mut()), usize::MAX)
            .await
            .unwrap();
        let mut rep: Value = serde_json::from_slice(&bytes).unwrap();
        let body = &mut rep["body"];
        match mode {
            2 => *reply.status_mut() = axum::http::StatusCode::NOT_FOUND,
            3 => *body = Value::Null,
            4 => body["version"] = json!("2.0.0"),
            5 => body["authority"]["id"] = json!("https://example.invalid/"),
            6 => body["members"][1]["arguments"] = json!({}),
            7 => body["members"][1]["rev"] = json!("forged"),
            8 => {
                body["members"].as_array_mut().unwrap().pop();
            }
            9 => body["required"] = json!(["unsupported"]),
            _ => unreachable!(),
        }
        reply.headers_mut().remove("content-length");
        *reply.body_mut() = Body::from(rep.to_string());
    }
    if mode == 12 && path.ends_with("/capabilities") {
        reply.headers_mut().insert(
            "link",
            "<https://example.invalid/catalog>; rel=\"service-desc\""
                .parse()
                .unwrap(),
        );
    }
    if (13..=17).contains(&mode) && path.ends_with("/show/-/call") {
        let bytes = to_bytes(std::mem::take(reply.body_mut()), usize::MAX)
            .await
            .unwrap();
        let mut result: Value = serde_json::from_slice(&bytes).unwrap();
        let value = &mut result["outcome"]["value"];
        match mode {
            13 => {
                value["case"]["address"] =
                    json!("https://example.invalid/scopes/00000000-0000-4000-8000-000000000002/")
            }
            14 => value["resource"]["id"]["rev"] = json!(Uuid::new_v4()),
            15 => value["resource"]["id"]["id"] = json!("other"),
            16 => {
                value["resource"].as_object_mut().unwrap().remove("body");
            }
            17 => result["callId"] = json!(Uuid::new_v4()),
            _ => unreachable!(),
        }
        reply.headers_mut().remove("content-length");
        *reply.body_mut() = Body::from(result.to_string());
    }
    if mode == 10 && path.ends_with("/ready") {
        *reply.status_mut() = axum::http::StatusCode::NOT_FOUND;
    }
    if mode == 11 && path.ends_with("/casefile/") {
        *reply.status_mut() = axum::http::StatusCode::TEMPORARY_REDIRECT;
        reply
            .headers_mut()
            .insert("location", "/bpim/v1/casefiles".parse().unwrap());
    }
    reply
}

#[tokio::test]
async fn negotiation_before_dispatch() {
    let cluster = support::Cluster::start().await;
    bootstrap(&cluster.url("postgres")).await.unwrap();
    install(&cluster.url("bpim_installer")).await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let provider = Provider::connect(Setup::config(&cluster.url("bpim_app"), &base))
        .await
        .unwrap();
    let owner = provider.authenticate("owner-key").unwrap();
    let mode = Arc::new(AtomicUsize::new(0));
    let posts = Arc::new(AtomicUsize::new(0));
    let app = router(provider.clone()).layer(from_fn({
        let mode = mode.clone();
        let posts = posts.clone();
        move |request: Request, next: Next| {
            let mode = mode.load(SeqCst);
            let posts = posts.clone();
            async move { corrupt(request, next, mode, &posts).await }
        }
    }));
    let server = tokio::spawn(axum::serve(listener, app).into_future());
    let user = Public::new(&base, "owner-key");
    let service = user.negotiate().await;
    assert!(owner.list().await.unwrap().is_empty());
    for count in 0..=1 {
        let request = Provision {
            key: format!("case-{count}"),
            title: "Test".into(),
        };
        let baseline = posts.load(SeqCst);
        for fault in 1..=12 {
            mode.store(fault, SeqCst);
            assert!(user.client.casefile().await.is_err(), "fault {fault}");
            assert!(service.provision(&request).await.is_err());
            assert_eq!(posts.load(SeqCst), baseline);
            assert_eq!(owner.list().await.unwrap().len(), count);
        }
        mode.store(0, SeqCst);
        service.provision(&request).await.unwrap();
    }
    let http = reqwest::Client::new();
    let known = service.list().await.unwrap();
    let head = service.show(&known[0], "casefile", None).await.unwrap();
    for fault in 13..=17 {
        mode.store(fault, SeqCst);
        assert!(
            matches!(
                service.show(&known[0], "casefile", Some(head.id.rev)).await,
                Err(Error::Installation)
            ),
            "fault {fault}"
        );
    }
    mode.store(0, SeqCst);
    for (name, arguments) in [
        (
            "show",
            json!({"case":known[0],"reference":{"id":"casefile","scope":known[1].address}}),
        ),
        (
            "resolve-pin",
            json!({"case":known[0],"reference":{"id":"casefile","scope":"https://example.invalid/","rev":Uuid::new_v4()}}),
        ),
        (
            "show",
            json!({"case":known[0],"reference":{"id":"casefile","rev":null}}),
        ),
    ] {
        assert_eq!(
            user.call(name, arguments)
                .bearer_auth("owner-key")
                .send()
                .await
                .unwrap()
                .status(),
            400
        );
    }
    let url = user.member("catalog");
    let response = http.get(&url).send().await.unwrap();
    let tag = response.headers()["etag"].clone();
    assert_eq!(
        response.json::<Value>().await.unwrap()["body"],
        *service.catalog()
    );
    assert_eq!(
        http.get(url)
            .header("if-none-match", tag)
            .send()
            .await
            .unwrap()
            .status(),
        304
    );
    assert_eq!(
        user.call("list", json!({})).send().await.unwrap().status(),
        401
    );
    assert_eq!(
        user.call("unregistered", json!({}))
            .bearer_auth("owner-key")
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    for raw in [
        r#"{"arguments":{},"arguments":{},"idempotencyKey":"a"}"#,
        r#"{"arguments":{"title":"a","ti\u0074le":"b"},"idempotencyKey":"a"}"#,
        r#"{"arguments":{},"idempotencyKey":"a","unknown":1}"#,
        r#"{"arguments":[]}"#,
        r#"{"arguments":{"title":null},"idempotencyKey":"a"}"#,
    ] {
        let result = http
            .post(format!("{}/-/call", user.member("provision")))
            .bearer_auth("owner-key")
            .header("content-type", "application/json")
            .body(raw)
            .send()
            .await
            .unwrap();
        assert_eq!(result.status(), 400, "{raw}");
    }
    assert_eq!(owner.list().await.unwrap().len(), 2);
    validate_contract(&user, service.catalog()).await;
    server.abort();
    let _ = server.await;
    provider.close().await;
}

async fn validate_contract(user: &Public, catalog: &Value) {
    let spec: Value = serde_json::from_str(CORE).unwrap();
    let core = |name: &str| {
        let mut schema = spec["components"]["schemas"][name].clone();
        schema["components"] = spec["components"].clone();
        jsonschema::draft202012::options()
            .should_validate_formats(true)
            .build(&schema)
            .unwrap()
    };
    let request = core("Request");
    let reply = core("Reply");
    let resource = core("Resource");
    let operation = core("Operation");
    let http = reqwest::Client::new();
    let root = format!("{}/casefile/", user.base);
    let descriptor = http.get(&root).send().await.unwrap();
    let tag = descriptor.headers()["etag"].clone();
    core("ServiceDescriptor")
        .validate(&descriptor.json::<Value>().await.unwrap())
        .unwrap();
    assert_eq!(
        http.get(root)
            .header("if-none-match", tag)
            .send()
            .await
            .unwrap()
            .status(),
        304
    );
    let registry = http
        .get(user.member("catalog"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    resource.validate(&registry).unwrap();
    assert_eq!(registry["body"], *catalog);
    core("Outcome")
        .validate(&catalog["failureExample"])
        .unwrap();
    jsonschema::validator_for(&catalog["failure"])
        .unwrap()
        .validate(&catalog["failureExample"]["error"])
        .unwrap();
    let mut inventory = std::collections::BTreeSet::new();
    for entry in catalog["members"].as_array().unwrap() {
        let name = entry["name"].as_str().unwrap();
        assert!(inventory.insert(name));
        let rep = http
            .get(user.member(name))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        resource.validate(&rep).unwrap();
        operation.validate(&rep["body"]).unwrap();
        assert_eq!(rep["id"]["rev"], entry["rev"]);
        let example = &entry["example"];
        request.validate(&example["request"]).unwrap();
        reply.validate(&example["reply"]).unwrap();
        let arguments = &example["request"]["arguments"];
        jsonschema::validator_for(&entry["arguments"])
            .unwrap()
            .validate(arguments)
            .unwrap();
        let value = &example["reply"]["outcome"]["value"];
        jsonschema::validator_for(&entry["success"])
            .unwrap()
            .validate(value)
            .unwrap();
        let signature = &rep["body"]["signature"];
        let validate = |ty: &Value, v: &Value| {
            let schema: Value =
                serde_json::from_str(ty["jsonSchema"]["text"].as_str().unwrap()).unwrap();
            jsonschema::validator_for(&schema)
                .unwrap()
                .validate(v)
                .unwrap();
        };
        for param in signature["parameters"].as_array().unwrap() {
            validate(&param["type"], &arguments[param["name"].as_str().unwrap()]);
        }
        validate(&signature["success"], value);
        validate(
            &signature["failure"],
            &json!({"kind":"bpim.casefile","code":"request-conflict","retry":"after-state-change"}),
        );
    }
    assert_eq!(
        inventory.into_iter().collect::<Vec<_>>(),
        [
            "activate",
            "add-dependency",
            "answer-request",
            "audit",
            "authorize-run",
            "cancel-handoff",
            "candidates",
            "case-evidence",
            "case-recovery",
            "claim",
            "claim-observer",
            "close",
            "close-occurrence",
            "complete",
            "configure-policy",
            "create-occurrence",
            "decide-plan",
            "decision",
            "definition-profile",
            "enable-guard",
            "enroll",
            "evidence",
            "evidence-authority",
            "expire",
            "export",
            "failed-submissions",
            "grant-worker",
            "guard-state",
            "handoff",
            "heartbeat",
            "history",
            "invoke-definition",
            "list",
            "open",
            "outcome",
            "owner-status",
            "process-checkpoint",
            "process-result",
            "proposal",
            "propose-plan",
            "provision",
            "publish-definition",
            "put-revision",
            "ready",
            "recover-start",
            "redeem",
            "reflect",
            "register-blob",
            "release",
            "reopen-occurrence",
            "resolve-pin",
            "restore-status",
            "retire",
            "revoke-run",
            "seal",
            "seal-guard",
            "show",
            "start-child",
            "status",
            "submission",
            "submission-context",
            "submit-observer",
            "tombstone",
            "validate-definition",
            "verify"
        ]
    );
}
