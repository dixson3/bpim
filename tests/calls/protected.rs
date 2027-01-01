//! Installation and an external state oracle for the generic HTTP attack matrix.
//! Protected state is created only by the native lifecycle in the test harness.
use super::{Case, Fixture, OWNER, Provider, ScopePolicy, Setup, Storage, Target, router};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};
use std::future::IntoFuture;

// Fixture installation and phase changes are kept outside the HTTP consumer.
// Cache comparisons use only the public service descriptor and catalog.
async fn public_metadata(
    http: &Client,
    origin: &str,
) -> [(reqwest::header::HeaderValue, Value); 2] {
    async fn representation(http: &Client, url: String) -> (reqwest::header::HeaderValue, Value) {
        let response = http.get(&url).send().await.unwrap();
        assert_eq!(response.status(), 200);
        let tag = response.headers()["etag"].clone();
        let document = response.json::<Value>().await.unwrap();
        let fresh = http
            .get(url)
            .header("if-none-match", &tag)
            .send()
            .await
            .unwrap();
        assert_eq!(fresh.status(), 304);
        assert!(fresh.bytes().await.unwrap().is_empty());
        (tag, document)
    }
    let service = format!("{origin}/casefile/");
    let (descriptor, catalog) = tokio::join!(
        representation(http, service.clone()),
        representation(http, format!("{service}sys/packages/bpim.casefile/catalog"))
    );
    assert!(
        catalog.1["body"]["members"]
            .as_array()
            .is_some_and(|ops| !ops.is_empty())
    );
    [descriptor, catalog]
}

#[tokio::test]
async fn published_metadata_is_stable_across_activation() {
    let fixture = Fixture::start().await;
    let dst = Target::new(&fixture.ticket).await;
    dst.copy(&fixture).await.unwrap();
    let provider = dst.reopen(&fixture.key).await;
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", socket.local_addr().unwrap());
    let listener = tokio::spawn(axum::serve(socket, router(provider.clone())).into_future());
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();
    let owner = provider.authenticate(OWNER).unwrap();
    let recovered = owner.open(&fixture.src.case.id).await.unwrap();
    assert_eq!(recovered.state, "replay-only");
    let before = public_metadata(&client, &origin).await;
    dst.verify(&fixture).await.unwrap();
    let publication = &fixture.ticket.entry;
    owner
        .activate(
            &recovered,
            "make-current",
            publication.cut.seq,
            &publication.private_digest,
        )
        .await
        .unwrap();
    let active = owner.open(&fixture.src.case.id).await.unwrap();
    assert_eq!(active.generation, recovered.generation + 1);
    assert_eq!(active.state, "active");
    assert!(
        before == public_metadata(&client, &origin).await,
        "public descriptor or package registry changed"
    );
    listener.abort();
    let _ = listener.await;
    provider.close().await;
    fixture.stop().await;
}

/// Capture complete row multisets, including leases, historical revisions,
/// receipts, archive proofs and retirement markers. No private values in errors.
async fn snapshot(db: &mut PgConnection) -> Vec<(String, String)> {
    let names:Vec<String>=sqlx::query_scalar("SELECT quote_ident(schemaname)||'.'||quote_ident(tablename) FROM pg_tables WHERE schemaname='bpim' ORDER BY 1").fetch_all(&mut *db).await.unwrap();
    assert!(names.len() >= 6);
    let mut image = Vec::new();
    for name in names {
        let sql = format!(
            "SELECT md5(coalesce(string_agg(to_jsonb(t)::text, ',' ORDER BY to_jsonb(t)::text),'')) AS digest FROM {name} t"
        );
        let digest = sqlx::query(&sql)
            .fetch_one(&mut *db)
            .await
            .unwrap()
            .get::<String, _>("digest");
        image.push((name, digest));
    }
    image
}
fn package(rows: &[Value]) -> String {
    let mut lines =
        vec![json!({"kind":"export-begin","scope":"https://invalid.example/s/","cursor":"none"})];
    lines.extend_from_slice(rows);
    lines.push(json!({"kind":"export-end","count":rows.len()}));
    lines.iter().map(|v| format!("{v}\n")).collect()
}
struct Probe<'a> {
    http: Client,
    ordinary: &'a str,
    protected: &'a str,
    secret: &'a str,
    rev: &'a str,
    item: &'a str,
}
impl Probe<'_> {
    async fn check(
        &self,
        verb: Method,
        base: &str,
        path: &str,
        credential: &str,
        form: &str,
        data: &str,
    ) -> (u16, String) {
        let mut req = self.http.request(verb.clone(), format!("{base}{path}"));
        if !credential.is_empty() {
            req = req.bearer_auth(credential)
        }
        if !data.is_empty() {
            req = req.header("content-type", form).body(data.to_owned())
        }
        let response = req.send().await.unwrap();
        let code = response.status().as_u16();
        let content = response.text().await.unwrap();
        assert!(
            !content.contains(self.secret)
                && !content.contains(self.rev)
                && !content.contains("missing from source after shutdown")
                && !content.contains("human-key")
                && !content.contains("owner-key")
                && !content.contains("worker-key"),
            "private data on {verb} {path}"
        );
        (code, content)
    }
    async fn matrix(&self, token: &str) {
        let row = json!({"type":"issue","body":{"title":"untrusted","status":"open","priority":1}});
        let address = self.protected;
        let reference = json!({"scope":address,"id":"casefile","rev":self.rev});
        let operation = json!({"type":"operation","body":{"implementation":"complete","endpoint":address,"arguments":{"plan":[{"method":"DELETE","id":"casefile"}]}}});
        let batch = package(&[
            json!({"type":"issue","id":{"id":"legitimate"},"body":{"title":"valid"}}),
            json!({"type":"casefile/plan","id":{"id":"casefile"},"body":{"id":reference}}),
        ]);
        let pinned = package(&[
            json!({"type":"issue","id":{"id":"casefile","rev":self.rev,"scope":address},"body":{"title":"overwrite"}}),
        ]);
        let envelope = json!({"arguments":{"issue":reference},"idempotencyKey":"attack"});
        let json = "application/json";
        let jsonl = "application/jsonl";
        let banned = json!({"type":"operation","body":{"implementation":"https://example.invalid/privileged","instructions":[operation.clone()]}});
        let (status, _) = self
            .check(
                Method::PUT,
                self.ordinary,
                "unbound",
                token,
                json,
                &banned.to_string(),
            )
            .await;
        assert!((400..500).contains(&status));
        let writes=[
            (Method::PUT,self.item,row.to_string()),
            (Method::DELETE,self.item,String::new()),
            (Method::PATCH,self.item,json!([{"op":"replace","path":"/body","value":{}}]).to_string()),
            (Method::PUT,"casefile",row.to_string()),
            (Method::PUT,"case%66ile",row.to_string()),
            (Method::PUT,"%73ys/packages/issue/claim",operation.to_string()),
            (Method::PATCH,"casefile",json!([{"op":"replace","path":"/body","value":{}}]).to_string()),
            (Method::DELETE,"casefile",String::new()),
            (Method::DELETE,"casefile?cascade=true",String::new()),
            (Method::PUT,"workflow/claim",operation.to_string()),
            (Method::POST,"-/create",json!({"requestedId":{"kind":"exact","value":"casefile"},"type":"issue","body":{}}).to_string()),
            (Method::POST,"-/create",json!([row,operation]).to_string()),
            (Method::POST,"-/batch",json!([row,{"batch":[operation]}]).to_string()),
            (Method::POST,"-/multi",json!({"actions":[row,operation]}).to_string()),
            (Method::POST,"sys/packages/issue/claim/-/call",envelope.to_string()),
            (Method::POST,"sys/packages/stdlib/reflect/-/call",json!({"arguments":{},"idempotencyKey":"lookup"}).to_string()),
            (Method::POST,"sys/packages/stdlib/query/-/call",json!({"arguments":{"where":{"kind":"all","of":[]}},"idempotencyKey":"all"}).to_string()),
            (Method::POST,"sys/packages/casefile/complete/-/call",envelope.to_string()),
            (Method::POST,"casefile/-/call",envelope.to_string()),
            (Method::POST,"casefile%2Fclaim/-/call",envelope.to_string()),
            (Method::POST,"sys/packages/native/assign/-/call",json!({"arguments":{"issues":[{"id":"neighbor"},reference]},"idempotencyKey":"mixed"}).to_string()),
        ];
        for (method, path, body) in writes {
            let (status, _) = self
                .check(method.clone(), address, path, token, json, &body)
                .await;
            assert!(
                (400..500).contains(&status),
                "{method} {path} returned {status}"
            );
        }
        for path in [
            "-/import",
            "-/import?strategy=history-restore",
            "-/import?importId=replay",
            "-/import?importId=replay&fromOrdinal=2",
        ] {
            for data in [&batch, &pinned] {
                let (code, _) = self
                    .check(Method::POST, address, path, token, jsonl, data)
                    .await;
                assert!((400..500).contains(&code), "{path} returned {code}");
            }
        }
        for path in [
            "-/enumerate",
            "-/changes",
            "-/export",
            "-/export?revisions=true",
            "casefile/-/revisions",
            "old-input/-/revisions",
            "sys/packages/issue/claim",
        ] {
            let (code, _) = self
                .check(Method::GET, address, path, token, json, "")
                .await;
            assert!((400..500).contains(&code), "{path} returned {code}");
        }
        // Every role targets a known archived or live revision as well as the
        // case root. A nonexistent adjacent URL must be indistinguishable to outsiders.
        let item = self.item;
        for path in [
            format!("{item}/-/revisions"),
            format!("{item}/-/call"),
            format!("{item}?revision={}", self.rev),
        ] {
            for (method, data) in [
                (Method::PUT, row.to_string()),
                (Method::DELETE, String::new()),
                (Method::POST, envelope.to_string()),
            ] {
                let (code, _) = self
                    .check(method.clone(), address, &path, token, json, &data)
                    .await;
                assert!(
                    (400..500).contains(&code),
                    "{method} pinned private resource: {code}"
                );
            }
        }
        let missing = self
            .check(Method::GET, address, "absent-neighbor", token, json, "")
            .await;
        assert!(matches!(missing.0, 401 | 403 | 404 | 410));
        if matches!(token, "" | "other-key" | "incorrect") {
            let actual = self
                .check(Method::GET, address, "casefile", token, json, "")
                .await;
            assert_eq!(actual, missing);
            let (code, _) = self
                .check(
                    Method::GET,
                    address,
                    &format!("{item}?revision={}", self.rev),
                    token,
                    json,
                    "",
                )
                .await;
            assert!(matches!(code, 401 | 403 | 404 | 410))
        }
        for name in [
            "sys/capabilities",
            "sys/packages/issue/claim",
            "sys%2Fpackages%2Fissue%2Fclaim",
            "%73ys/packages/issue/claim",
        ] {
            let (code, _) = self
                .check(
                    Method::PUT,
                    self.ordinary,
                    name,
                    token,
                    json,
                    &operation.to_string(),
                )
                .await;
            assert!((400..500).contains(&code));
        }
        for name in [
            "casefile",
            "casefile/workflow",
            "bpim/lease",
            "sys/packages/claim",
            "alias",
        ] {
            let shadow = json!({"type":name,"body":{"target":reference}});
            let (code, _) = self
                .check(
                    Method::PUT,
                    self.ordinary,
                    "shadow",
                    token,
                    json,
                    &shadow.to_string(),
                )
                .await;
            assert!((400..500).contains(&code), "{name}: {code}");
        }
        for path in [
            "sys/packages/issue/claim/-/call",
            "sys/packages/issue/close/-/call",
        ] {
            let (status, _) = self
                .check(
                    Method::POST,
                    self.ordinary,
                    path,
                    token,
                    json,
                    &envelope.to_string(),
                )
                .await;
            assert!((400..500).contains(&status));
        }
    }
    async fn control(&self) {
        let json = "application/json";
        let owner = "owner-key";
        let neighbor = json!({"type":"issue","body":{"title":"ordinary neighbor","status":"open","priority":2}});
        assert_eq!(
            self.check(
                Method::PUT,
                self.ordinary,
                "neighbor",
                owner,
                json,
                &neighbor.to_string()
            )
            .await
            .0,
            200
        );
        let mixed = package(&[
            json!({"type":"issue","id":{"id":"first-in-transfer"},"body":{"title":"data"}}),
            json!({"type":"operation","id":{"id":"injected"},"body":{"implementation":"complete","endpoint":self.protected}}),
        ]);
        for mode in ["-/import", "-/import?strategy=history-restore"] {
            let (status, _) = self
                .check(
                    Method::POST,
                    self.ordinary,
                    mode,
                    owner,
                    "application/jsonl",
                    &mixed,
                )
                .await;
            assert!((400..500).contains(&status));
            for name in ["first-in-transfer", "injected"] {
                assert_eq!(
                    self.check(Method::GET, self.ordinary, name, owner, json, "")
                        .await
                        .0,
                    404
                );
            }
        }
        let baseline = self
            .check(Method::GET, self.ordinary, "neighbor", owner, json, "")
            .await;
        let foreign = json!({"scope":self.protected,"id":"casefile"});
        let proposed = json!({"type":"operation","authority":{"id":"descriptor"},"body":{"implementation":"claim","target":foreign}});
        assert_eq!(
            self.check(
                Method::PUT,
                self.ordinary,
                "inert",
                owner,
                json,
                &proposed.to_string()
            )
            .await
            .0,
            200
        );
        for path in [
            "inert/-/call",
            "sys/packages/native/assign/-/call",
            "sys/packages/issue/claim/-/call",
        ] {
            let args = json!({"arguments":{"issues":[{"id":"neighbor"},foreign]},"idempotencyKey":"attempt"});
            let (code, _) = self
                .check(
                    Method::POST,
                    self.ordinary,
                    path,
                    owner,
                    json,
                    &args.to_string(),
                )
                .await;
            assert!((400..500).contains(&code));
        }
        let edge = json!({"type":"rel/cascade/ordinary","body":{"source":foreign,"target":{"id":"neighbor"}}});
        assert_eq!(
            self.check(
                Method::PUT,
                self.ordinary,
                "edge",
                owner,
                json,
                &edge.to_string()
            )
            .await
            .0,
            200
        );
        assert_eq!(
            self.check(
                Method::DELETE,
                self.ordinary,
                "neighbor?dryRun=true&cascade=true",
                owner,
                json,
                ""
            )
            .await
            .0,
            200
        );
        assert_eq!(
            baseline,
            self.check(Method::GET, self.ordinary, "neighbor", owner, json, "")
                .await
        );
        assert_eq!(
            self.check(
                Method::DELETE,
                self.ordinary,
                "neighbor?cascade=true",
                owner,
                json,
                ""
            )
            .await
            .0,
            200
        );
        for path in [
            "-/enumerate",
            "-/changes",
            "-/export",
            "-/export?revisions=true",
            "neighbor/-/revisions",
        ] {
            assert_eq!(
                self.check(Method::GET, self.ordinary, path, owner, json, "")
                    .await
                    .0,
                200
            );
        }
    }
}
async fn exercise(
    db: &mut PgConnection,
    runtime: (&Provider, &str, &str, Option<Storage>),
    private: &Case,
    tag: &str,
    secret: &str,
    pin: &Value,
) {
    let (app, app_url, origin, archive) = runtime;
    let ordinary = app
        .authenticate("human-key")
        .unwrap()
        .provision_scope(
            tag,
            ScopePolicy {
                writers: vec!["worker".into(), "owner".into()],
                readers: vec!["second".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let probe = Probe {
        http: Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(6))
            .build()
            .unwrap(),
        ordinary: &ordinary.address,
        protected: &private.address,
        secret,
        rev: pin["rev"].as_str().unwrap(),
        item: pin["id"].as_str().unwrap(),
    };
    let prior = snapshot(db).await;
    // The ephemeral app holds a separate role and a real PostgreSQL connection.
    // Protected HTTP calls must not create even an ordinary-scope receipt.
    let ledger = || {
        sqlx::query_scalar::<_, i64>(
            "SELECT (SELECT count(*) FROM bpim_wire.receipts) + (SELECT count(*) FROM bpim_wire.commits) + (SELECT count(*) FROM bpim_wire.heads) + (SELECT count(*) FROM bpim_wire.versions) + (SELECT count(*) FROM bpim_wire.effects)",
        )
    };
    let initial = ledger().fetch_one(&mut *db).await.unwrap();
    for token in [
        "",
        "incorrect",
        "other-key",
        OWNER,
        "worker-key",
        "human-key",
    ] {
        probe.matrix(token).await;
    }
    assert_eq!(ledger().fetch_one(&mut *db).await.unwrap(), initial);
    probe.control().await;
    // Reopen the installed database through a separate runtime pool and check the
    // UUID mapping, proof fence and hidden revision from a new session.
    let reopened = Provider::connect(Setup::config(app_url, origin))
        .await
        .unwrap();
    if let Some(storage) = archive {
        reopened.enable_archive(storage).unwrap()
    }
    let outside = reopened.authenticate("other-key").unwrap();
    let native_id = reopened.scope(&private.address).unwrap();
    assert!(
        outside
            .show(&native_id, probe.item, Some(probe.rev.parse().unwrap()))
            .await
            .is_err()
    );
    let owner = reopened.authenticate(OWNER).unwrap();
    if tag != "retired" {
        let pin = owner
            .show(&native_id, probe.item, Some(probe.rev.parse().unwrap()))
            .await
            .unwrap();
        assert_eq!(pin.id.rev.to_string(), probe.rev);
    } else {
        assert!(
            owner
                .show(&native_id, probe.item, Some(probe.rev.parse().unwrap()))
                .await
                .is_err()
        );
    }
    reopened.close().await;
    assert_eq!(
        snapshot(db).await,
        prior,
        "protected database drift during {tag}"
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn active_case_and_live_lease_remain_native() {
    let mut s = Setup::start().await;
    let secret = "private-active-observation-7291";
    let plan = s.put("plan", "plan", json!({"note":secret})).await;
    let task = s.create("work", &plan).await;
    let lease = s.claim(&task).await;
    exercise(
        &mut s.admin,
        (&s.provider, &s.app, &s.base, None),
        &s.case,
        "active",
        secret,
        &plan,
    )
    .await;
    s.complete(&task, &lease, "passed").await;
    s.stop().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sealed_replay_only_and_retired_remain_native() {
    let mut f = Fixture::start().await;
    let secret = "https://never-redirect/";
    exercise(
        &mut f.src.admin,
        (
            &f.src.provider,
            &f.src.app,
            &f.src.base,
            Some(Storage::open(f.store.path(), &f.key).unwrap()),
        ),
        &f.src.case,
        "sealed",
        secret,
        &f.pin,
    )
    .await;
    let mut dest = Target::new(&f.ticket).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    dest.request.destination.origin = base.clone();
    assert_eq!(dest.copy(&f).await.unwrap().state, "replay-only");
    let restored = Provider::connect(Setup::config(&dest.app, &base))
        .await
        .unwrap();
    restored
        .enable_archive(Storage::open(dest.home.path(), &f.key).unwrap())
        .unwrap();
    let server = tokio::spawn(axum::serve(listener, router(restored.clone())).into_future());
    let case = restored
        .authenticate(OWNER)
        .unwrap()
        .open(&f.src.case.id)
        .await
        .unwrap();
    exercise(
        &mut dest.admin,
        (
            &restored,
            &dest.app,
            &base,
            Some(Storage::open(dest.home.path(), &f.key).unwrap()),
        ),
        &case,
        "replay-only",
        secret,
        &f.pin,
    )
    .await;
    server.abort();
    restored.close().await;
    dest.verify(&f).await.unwrap();
    let answer = f
        .src
        .session
        .retire_case(&f.src.case, &f.ticket.entry, "complete")
        .await
        .unwrap();
    assert_eq!(answer["state"], "retired");
    exercise(
        &mut f.src.admin,
        (
            &f.src.provider,
            &f.src.app,
            &f.src.base,
            Some(Storage::open(f.store.path(), &f.key).unwrap()),
        ),
        &f.src.case,
        "retired",
        secret,
        &f.pin,
    )
    .await;
    f.stop().await;
}

// A5: exercise documented visibility using two synthetic owners on one service.
// Only the harness installs fixtures and reads the independent database cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paired_owner_visibility_and_unchanged_case_evidence() {
    let mut s = Setup::start().await;
    let p = s
        .put("plan", "plan", json!({"note":"team-a-review-only"}))
        .await;
    let occurrence = s.create("stage-a", &p).await;
    let lease = s.claim(&occurrence).await;
    let receipt = s.complete(&occurrence, &lease, "passed").await;
    let team = s.provider.authenticate("second-key").unwrap();
    let peer = bpim::Client::new(&s.base, "second-key".into())
        .unwrap()
        .casefile()
        .await
        .unwrap()
        .provision(&bpim::Provision {
            key: "team-b".into(),
            title: "Review B".into(),
        })
        .await
        .unwrap();
    assert_ne!(s.case.id, peer.id);
    let scope = team
        .provision_scope("ordinary-b", ScopePolicy::default())
        .await
        .unwrap();
    let http = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(12))
        .build()
        .unwrap();
    let consumer = bpim::Client::new(&s.base, "second-key".into()).unwrap();
    let b = consumer.casefile().await.unwrap();
    let owner = s.http.casefile().await.unwrap();
    assert!(b.list().await.unwrap().iter().any(|r| r.id == peer.id));
    assert!(b.list().await.unwrap().iter().all(|r| r.id != s.case.id));
    let public = b.open(&peer.id).await.unwrap();
    let baseline = owner.guard_state(&s.case).await.unwrap();
    owner
        .guarded(
            "enroll",
            "policy-a",
            &bpim::GuardedCommand {
                case: s.case.clone(),
                expected: baseline,
                input: json!({}),
            },
        )
        .await
        .unwrap();
    let command = |case: &Case| json!({"case":case,"expected":{"control":null},"input":{"id":"control","kind":"plan","body":{"note":"synthetic"}}});
    let call = |op: &str, args: Value| {
        http.post(format!(
            "{}/casefile/sys/packages/bpim.casefile/{op}/-/call",
            s.base
        ))
        .bearer_auth("second-key")
        .json(&json!({"arguments":args,"idempotencyKey":"two-owner"}))
    };
    let resource = json!({"type":"issue","body":{"title":"team-b-visible"}});
    let put = http
        .put(format!("{}plan", scope.address))
        .bearer_auth("second-key")
        .json(&resource)
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), 200);
    let ordinary = http
        .get(format!("{}plan", scope.address))
        .bearer_auth("second-key")
        .send()
        .await
        .unwrap();
    assert_eq!(ordinary.status(), 200);
    let own: Value = ordinary.json().await.unwrap();
    assert_eq!(own["body"], resource["body"]);
    let positive = call("put-revision", command(&public)).send().await.unwrap();
    assert_eq!(positive.status(), 200);
    let accepted: Value = positive.json().await.unwrap();
    assert_eq!(accepted["outcome"]["value"]["id"], "control");
    let public = b.open(&peer.id).await.unwrap();
    let peer_cut = b.case_evidence(&public).await.unwrap();
    let base = owner.case_evidence(&s.case).await.unwrap();
    let doc = base.view().document();
    let heads = doc["heads"].as_object().unwrap();
    assert!(heads.get(receipt["evidence"]["id"].as_str().unwrap()) == Some(&receipt["evidence"]));
    assert!(
        doc["resources"]
            .as_object()
            .unwrap()
            .contains_key(p["rev"].as_str().unwrap())
    );
    assert!(!doc["events"].as_array().unwrap().is_empty());
    let before = snapshot(&mut s.admin).await;
    // Both roles use only the documented operations on known fixture objects.
    // The second team's ordinary client asks for the same local id as above.
    let hidden = http
        .get(format!("{}plan", s.case.address))
        .bearer_auth("second-key")
        .send()
        .await
        .unwrap();
    assert_eq!(hidden.status(), 404);
    let denied = call("case-evidence", json!({"case":s.case}))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 404);
    let refused = call("put-revision", command(&s.case)).send().await.unwrap();
    assert_eq!(refused.status(), 404);
    for response in [hidden, denied, refused] {
        let bytes = response.text().await.unwrap();
        assert!(
            !bytes.contains("team-a-review-only") && !bytes.contains(p["rev"].as_str().unwrap())
        );
    }
    assert!(
        snapshot(&mut s.admin).await == before,
        "protected state changed"
    );
    let independent = bpim::Client::new(&s.base, OWNER.into()).unwrap();
    let reader = independent.casefile().await.unwrap();
    let after = reader
        .case_evidence(&reader.open(&s.case.id).await.unwrap())
        .await
        .unwrap();
    assert!(doc == after.view().document(), "protected evidence changed");
    assert!(
        peer_cut.view().document() == b.case_evidence(&public).await.unwrap().view().document()
    );
    assert!(b.list().await.unwrap().iter().all(|r| r.id != s.case.id));
    s.stop().await;
}
