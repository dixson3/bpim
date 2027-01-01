//! Independent black-box adapter. Request and response shapes here come from
//! Core/D and are deliberately independent of the staged gate and subject.
mod support;
use bpim::*;
use reqwest::{Client as Http, RequestBuilder, Response, StatusCode};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection, Row};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::{
    io::AsyncWriteExt,
    net::TcpStream,
    process::{Child, Command},
};
use uuid::Uuid;

mod calls;
mod history;

struct Fixture {
    cluster: support::Cluster,
    origin: String,
    addr: SocketAddr,
    credentials: std::collections::HashMap<String, String>,
    server: Child,
    private: String,
    main: OrdinaryScope,
    other: OrdinaryScope,
    restricted: OrdinaryScope,
    http: Http,
}
impl Fixture {
    async fn start() -> Self {
        Self::configured(Default::default()).await
    }
    async fn configured(defaults: ScopePolicy) -> Self {
        let cluster = support::Cluster::start().await;
        bootstrap(&cluster.url("postgres")).await.unwrap();
        install(&cluster.url("bpim_installer")).await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = format!("http://{addr}");
        let credentials: std::collections::HashMap<_, _> =
            ["owner", "editor", "observer", "outside"]
                .into_iter()
                .map(|p| (String::from(p), Uuid::new_v4().to_string()))
                .collect();
        let app_db = cluster.url("bpim_app");
        let host = Provider::connect(Config {
            database_url: app_db.clone(),
            origin: origin.clone(),
            credentials: credentials.clone(),
            humans: ["owner".into()].into(),
        })
        .await
        .unwrap();
        let owner = host.authenticate(&credentials["owner"]).unwrap();
        let actor = host.authenticate(&credentials["outside"]).unwrap();
        assert!(
            actor
                .provision_scope("no-owner", ScopePolicy::default())
                .await
                .is_err()
        );
        let protected = owner
            .provision(Provision {
                key: "protected".into(),
                title: "Internal case".into(),
            })
            .await
            .unwrap();
        let policy = ScopePolicy {
            readers: vec!["observer".into()],
            writers: vec!["editor".into()],
            ..defaults
        };
        let main = owner
            .provision_scope("first", policy.clone())
            .await
            .unwrap();
        assert_eq!(main, owner.provision_scope("first", policy).await.unwrap());
        assert!(matches!(
            owner.provision_scope("first", ScopePolicy::default()).await,
            Err(Error::Conflict)
        ));
        let other = owner
            .provision_scope("other", ScopePolicy::default())
            .await
            .unwrap();
        let restricted = owner
            .provision_scope(
                "restricted",
                ScopePolicy {
                    restricted: true,
                    current_only: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        host.close().await;
        let http = Http::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .build()
            .unwrap();
        drop(listener);
        let server = Self::launch(&cluster, &origin, addr, &credentials, &http).await;
        Self {
            cluster,
            origin,
            addr,
            credentials,
            server,
            private: protected.address,
            main,
            other,
            restricted,
            http,
        }
    }
    async fn launch(
        cluster: &support::Cluster,
        origin: &str,
        addr: SocketAddr,
        credentials: &std::collections::HashMap<String, String>,
        http: &Http,
    ) -> Child {
        let executable = std::env::var_os("BPIM_INSTALL_ROOT")
            .map(|prefix| std::path::PathBuf::from(prefix).join("bin/bpimd"))
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_bpimd").into());
        let mut server = Command::new(executable)
            .env("BPIM_DATABASE_URL", cluster.url("bpim_app"))
            .env("BPIM_BASE_URL", origin)
            .env(
                "BPIM_CREDENTIALS",
                serde_json::to_string(credentials).unwrap(),
            )
            .env("BPIM_HUMANS", r#"["owner"]"#)
            .env_remove("BPIM_ARCHIVE_ROOT")
            .env("BPIM_BIND", addr.to_string())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                assert!(
                    server.try_wait().unwrap().is_none(),
                    "bpimd terminated during startup"
                );
                if http
                    .get(format!("{origin}/health"))
                    .send()
                    .await
                    .is_ok_and(|r| r.status() == 200)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(35)).await;
            }
        })
        .await
        .unwrap();
        server
    }
    async fn restart(&mut self) {
        self.server.kill().await.unwrap();
        self.server = Self::launch(
            &self.cluster,
            &self.origin,
            self.addr,
            &self.credentials,
            &self.http,
        )
        .await;
    }
    fn http(&self, verb: &str, scope: &str, path: &str, actor: &str) -> RequestBuilder {
        let request = self
            .http
            .request(verb.parse().unwrap(), format!("{scope}{path}"));
        if actor.is_empty() {
            request
        } else {
            request.bearer_auth(self.credentials.get(actor).map_or(actor, String::as_str))
        }
    }
    fn request(&self, verb: &str, path: &str) -> RequestBuilder {
        self.http(verb, &self.main.address, path, "owner")
    }
    async fn db(&self) -> PgConnection {
        PgConnection::connect(&self.cluster.url("bpim_app"))
            .await
            .unwrap()
    }
    async fn counts(&self) -> [i64; 5] {
        let mut db = self.db().await;
        let mut counts = [0; 5];
        for (i, table) in ["commits", "versions", "effects", "receipts", "heads"]
            .iter()
            .enumerate()
        {
            counts[i] = sqlx::query_scalar(&format!(
                "SELECT count(*) FROM bpim_wire.{table} WHERE scope=$1"
            ))
            .bind(self.main.scope)
            .fetch_one(&mut db)
            .await
            .unwrap();
        }
        counts
    }
    async fn get(&self, id: &str) -> Value {
        success(self.request("GET", id), 200).await
    }
    async fn put(&self, id: &str, body: Value) -> String {
        let pin = success(
            self.request("PUT", id)
                .json(&json!({"type":"Issue","body":body})),
            200,
        )
        .await;
        pin["rev"].as_str().unwrap().into()
    }
    async fn close(mut self) {
        self.server.kill().await.unwrap();
    }
}
async fn sent(request: RequestBuilder, expected: u16) -> Response {
    let at = request.try_clone().and_then(|r| r.build().ok()).map(|r| {
        format!(
            "{} {}",
            r.method(),
            r.url().path().splitn(4, '/').nth(3).unwrap_or_default()
        )
    });
    let out = request.send().await.expect("owned loopback request");
    let code = out.status().as_u16();
    assert_eq!(code, expected, "{at:?}: unexpected HTTP status");
    out
}
async fn success(req: RequestBuilder, expected: u16) -> Value {
    sent(req, expected).await.json().await.unwrap()
}
async fn problem(req: RequestBuilder, expected: u16, code: &str) -> Value {
    let at = req.try_clone().and_then(|r| r.build().ok()).map(|r| {
        format!(
            "{} {}",
            r.method(),
            r.url().path().splitn(4, '/').nth(3).unwrap_or_default()
        )
    });
    let res = sent(req, expected).await;
    assert_eq!(res.headers()["content-type"], "application/problem+json");
    if expected == 401 {
        assert_eq!(res.headers()["www-authenticate"], "Bearer");
    }
    if matches!(
        code,
        "unauthenticated" | "resource-not-found" | "forbidden" | "capability-not-supported"
    ) {
        return standard_problem(res, expected, code)
            .await
            .unwrap_or_else(|| panic!("{at:?}: unexpected problem representation"));
    }
    let body = res.json::<Value>().await.unwrap();
    assert_eq!(body["status"], expected);
    assert_eq!(body["code"], code, "{at:?}");
    assert_eq!(body["type"], format!("tag:bdp.dev,2026:problem/{code}"));
    body
}
// The baseline permission errors have a fixed public representation. Check the
// whole response, without interpolating private response bytes into failures.
fn plain_problem(status: u16, code: &str) -> Value {
    json!({"status":status,"code":code,"title":code,"detail":code,"type":format!("tag:bdp.dev,2026:problem/{code}"),"retry":"never"})
}
fn standard_fields(
    received: StatusCode,
    headers: &reqwest::header::HeaderMap,
    body: &Value,
    status: u16,
    code: &str,
) -> bool {
    let auth = headers.get("www-authenticate");
    let allowed = headers.keys().all(|h| {
        matches!(
            h.as_str(),
            "content-type"
                | "content-length"
                | "date"
                | "www-authenticate"
                | "cache-control"
                | "vary"
                | "bdp-revision"
                | "bdp-cause"
        ) && headers.get_all(h).iter().count() == 1
    });
    received.as_u16() == status
        && allowed
        && headers
            .get("content-type")
            .is_some_and(|v| v == "application/problem+json")
        && headers
            .get("cache-control")
            .is_some_and(|v| v == "no-store")
        && headers
            .get("vary")
            .is_some_and(|v| v == "Accept, Authorization")
        && headers
            .get("bdp-revision")
            .is_some_and(|v| v == "8d9cab6765af898f67e88cd91fd2e09aa3767eaa")
        && headers
            .get("bdp-cause")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| Uuid::parse_str(v).is_ok_and(|id| id.to_string() == v))
        && headers.get_all("www-authenticate").iter().count() == usize::from(status == 401)
        && (status != 401 || auth.is_some_and(|v| v == "Bearer"))
        && body == &plain_problem(status, code)
}
async fn standard_problem(res: Response, status: u16, code: &str) -> Option<Value> {
    let received = res.status();
    let headers = res.headers().clone();
    let data = res.bytes().await.ok()?;
    if headers
        .get("content-length")
        .is_some_and(|length| length.as_bytes() != data.len().to_string().as_bytes())
    {
        return None;
    }
    let doc = serde_json::from_slice::<Value>(&data).ok()?;
    standard_fields(received, &headers, &doc, status, code).then_some(doc)
}

#[test]
fn problem_contract_detects_added_fields_and_links() {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("content-type", "application/problem+json".parse().unwrap());
    headers.insert("cache-control", "no-store".parse().unwrap());
    headers.insert("vary", "Accept, Authorization".parse().unwrap());
    headers.insert(
        "bdp-revision",
        "8d9cab6765af898f67e88cd91fd2e09aa3767eaa".parse().unwrap(),
    );
    headers.insert("bdp-cause", Uuid::new_v4().to_string().parse().unwrap());
    let problem = plain_problem(404, "resource-not-found");
    let accepted = |h: &reqwest::header::HeaderMap, b: &Value| {
        standard_fields(StatusCode::NOT_FOUND, h, b, 404, "resource-not-found")
    };
    assert!(accepted(&headers, &problem));
    // Exercise the status independently of the JSON. A 200 carrying an old
    // problem document is still a success response on the wire.
    assert!(!standard_fields(
        StatusCode::OK,
        &headers,
        &problem,
        404,
        "resource-not-found"
    ));
    let mut extra = problem.clone();
    extra["detail"] = json!("fixture-only diagnostic");
    assert!(!accepted(&headers, &extra));
    for name in [
        "link",
        "etag",
        "location",
        "bdp-cursor",
        "bdp-count",
        "last-modified",
    ] {
        let mut modified = headers.clone();
        modified.insert(name, "fixture".parse().unwrap());
        assert!(!accepted(&modified, &problem));
    }
    assert!(!accepted(&headers, &json!({"status":200})));
}
/// Discovery is a public service resource. An ordinary history update and
/// credential rotation leave its representation and cache tag stable.
#[tokio::test]
async fn public_catalog_is_stable_across_principals_and_restart() {
    let mut f = Fixture::start().await;
    let service = format!("{}/casefile/", f.origin);
    let catalog = "sys/packages/bpim.casefile/catalog";
    let initial = sent(f.http("GET", &service, catalog, ""), 200).await;
    let tag = initial.headers()["etag"].clone();
    let template = initial.json::<Value>().await.unwrap();
    let members = template["body"]["members"].as_array().unwrap();
    let names: std::collections::BTreeMap<_, _> = members
        .iter()
        .map(|m| (m["name"].as_str().unwrap(), m))
        .collect();
    assert_eq!(names.len(), members.len());
    for op in [
        "start-child",
        "recover-start",
        "case-recovery",
        "complete",
        "decide-plan",
        "register-blob",
        "seal",
        "export",
        "verify",
        "restore-status",
        "activate",
        "retire",
    ] {
        assert!(names.contains_key(op), "catalog missing {op}");
    }
    // Discovery describes the role and replay class; fetching a description
    // never dispatches the operation represented by that member.
    for (name, role, read_only) in [
        ("reflect", "public", true),
        ("case-recovery", "owner or participating worker", true),
        ("recover-start", "original worker", true),
        ("process-checkpoint", "owner", true),
        ("restore-status", "owner", true),
        ("start-child", "parent worker", false),
        ("complete", "named submitter", false),
        ("decide-plan", "eligible human", false),
        ("activate", "owner", false),
        ("retire", "source owner", false),
    ] {
        let entry = names[name];
        assert_eq!(entry["binding"], role, "{name}");
        assert_eq!(entry["safe"], read_only, "{name}");
        assert_eq!(entry["key"] == "correlation only", read_only, "{name}");
        let command = success(
            f.http(
                "GET",
                &service,
                &format!("sys/packages/bpim.casefile/{name}"),
                "",
            ),
            200,
        )
        .await;
        assert_eq!(command["id"]["rev"], entry["rev"], "{name}");
    }
    let title = uuid::Uuid::new_v4().to_string();
    f.put("work", json!({"title":title,"status":"open"})).await;
    f.restart().await;
    for who in ["", "owner", "observer", "editor", "outside"] {
        let response = sent(f.http("GET", &service, catalog, who), 200).await;
        assert!(response.headers()["etag"] == tag);
        assert!(response.json::<Value>().await.unwrap() == template);
        let cached = sent(
            f.http("GET", &service, catalog, who)
                .header("if-none-match", &tag),
            304,
        )
        .await;
        assert!(cached.bytes().await.unwrap().is_empty());
    }
    assert_eq!(f.get("work").await["body"]["title"], title);
    f.close().await;
}

// Ordinary use of the three registry operations advertised at this origin.
// Only each provisioner's own descriptors are opened. No provider model or
// private storage is needed to check the two independent visible-case sets.
#[tokio::test]
async fn provider_registry_preserves_ordinary_owner_membership() {
    let mut f = Fixture::start().await;
    let root = format!("{}/casefile/", f.origin);
    let installed = success(
        f.http("GET", &root, "sys/packages/bpim.casefile/catalog", ""),
        200,
    )
    .await;
    let catalog = installed["body"]["members"].as_array().unwrap();
    for (name, flag) in [("provision", false), ("list", true), ("open", true)] {
        let spec = catalog
            .iter()
            .find(|member| member["name"] == name)
            .unwrap();
        assert_eq!(spec["safe"], flag);
        let member = success(f.http("GET", &root, spec["id"].as_str().unwrap(), ""), 200).await;
        assert_eq!(member["id"]["rev"], spec["rev"]);
    }
    let call = |server: &Fixture, who: &str, name: &str, args: Value| {
        let spec = catalog.iter().find(|m| m["name"] == name).unwrap();
        let path = format!("{}/-/call", spec["id"].as_str().unwrap());
        let input = json!({"idempotencyKey":format!("schedule-{name}"),"arguments":args});
        let request = server
            .http("POST", &root, &path, who)
            .header("accept", "application/json")
            .json(&input);
        success(request, 200)
    };
    let (mut a, mut b) = tokio::join!(
        call(&f, "owner", "list", json!({})),
        call(&f, "editor", "list", json!({}))
    );
    let mut visible = [a["outcome"]["value"].take(), b["outcome"]["value"].take()];
    for (idx, who) in ["owner", "editor"].into_iter().enumerate() {
        let args = json!({"title":"Release review"});
        let issued = call(&f, who, "provision", args.clone()).await;
        let case = &issued["outcome"]["value"];
        assert_eq!(case["state"], "active");
        assert!(case["id"].is_string());
        let repeat = call(&f, who, "provision", args).await;
        assert!(repeat["outcome"]["value"] == *case);
        visible[idx].as_array_mut().unwrap().push(case.clone());
    }
    f.restart().await;
    for (idx, who) in ["owner", "editor"].into_iter().enumerate() {
        let mut reply = call(&f, who, "list", json!({})).await;
        let listed = reply["outcome"]["value"].as_array_mut().unwrap();
        let expected = visible[idx].as_array_mut().unwrap();
        let local = expected.last().unwrap().clone();
        for rows in [&mut *listed, &mut *expected] {
            rows.sort_by_key(|row| row["id"].as_str().unwrap().to_owned());
        }
        assert!(listed == expected, "owner-visible case set changed");
        assert!(
            call(&f, who, "open", json!({"id":local["id"]})).await["outcome"]["value"] == local
        );
    }
    f.close().await;
}

fn proposed(id: &str) -> Value {
    json!({"requestedId":{"kind":"exact","value":id},"type":"Issue","body":{"title":"owned","status":"open","priority":2}})
}
#[tokio::test]
async fn discovery_and_authority_are_scope_local() {
    let s = Fixture::start().await;
    let registry = format!("{}/casefile/", s.origin);
    let service = success(s.http("GET", &registry, "", ""), 200).await;
    assert_eq!(service["scope"], registry);
    let meta = sent(s.http("GET", &registry, "sys/capabilities", ""), 200).await;
    sent(
        s.http("GET", &registry, "sys/capabilities", "")
            .header("if-none-match", &meta.headers()["etag"]),
        304,
    )
    .await;
    for url in [&s.main.address, &s.private, &s.restricted.address] {
        let response = sent(s.http("GET", url, "", ""), 200).await;
        assert_eq!(
            response.headers()["link"],
            "</casefile/>; rel=\"urn:bpim:casefile\"; type=\"application/json\""
        );
        let descriptor = response.json::<Value>().await.unwrap();
        assert_eq!(descriptor["version"], "0.2.3");
        assert_eq!(descriptor["revision"], BDP_REVISION);
        assert_eq!(descriptor["scope"], *url);
        let ordinary = url != &s.private;
        let r = sent(s.http("GET", url, "sys/capabilities", "bad-token"), 200).await;
        let tag = r.headers()["etag"].clone();
        assert!(r.headers()["vary"].to_str().unwrap().contains("Accept"));
        let rep = r.json::<Value>().await.unwrap();
        assert_eq!(rep["id"]["id"], "sys/capabilities");
        assert_eq!(rep["body"]["core"].get("put").is_some(), ordinary);
        if ordinary {
            assert_eq!(
                rep["body"]["core"]["put"]["ifRevision"],
                url != &s.restricted.address
            );
        }
        let cached = sent(
            s.http("GET", url, "sys/capabilities", "")
                .header("if-none-match", &tag),
            304,
        )
        .await;
        assert_eq!(cached.headers()["etag"], tag);
        assert!(cached.bytes().await.unwrap().is_empty());
        problem(
            s.http("GET", url, "sys/capabilities?revision=r1", ""),
            400,
            "invalid-parameter",
        )
        .await;
    }
    let rep = json!({"type":"Issue","body":{"title":"ordinary","status":"open","priority":3}});
    let key = "casefile";
    for verb in ["PUT", "POST", "PATCH", "DELETE"] {
        let path = if verb == "POST" { "-/create" } else { key };
        problem(
            s.http(verb, &s.main.address, path, "").json(&rep),
            401,
            "unauthenticated",
        )
        .await;
    }
    let frozen = success(s.http("GET", &s.private, key, "owner"), 200).await;
    success(s.request("PUT", key).json(&rep), 200).await;
    assert_eq!(s.get(key).await["body"], rep["body"]);
    for token in ["", "incorrect"] {
        problem(
            s.http("GET", &s.main.address, key, token),
            401,
            "unauthenticated",
        )
        .await;
    }
    for name in [key, "absent"] {
        problem(
            s.http("GET", &s.main.address, name, "outside"),
            404,
            "resource-not-found",
        )
        .await;
        problem(
            s.http("DELETE", &s.main.address, name, "outside"),
            404,
            "resource-not-found",
        )
        .await;
        problem(
            s.http("GET", &s.private, name, "outside"),
            404,
            "resource-not-found",
        )
        .await;
    }
    for url in [&s.private, &s.main.address] {
        for method in ["PUT", "PATCH", "DELETE"] {
            let expected = if url == &s.private { 405 } else { 403 };
            let actor = if url == &s.private {
                "owner"
            } else {
                "observer"
            };
            let code = if url == &s.private {
                "capability-not-supported"
            } else {
                "forbidden"
            };
            problem(s.http(method, url, key, actor).json(&rep), expected, code).await;
        }
    }
    for variant in [&s.private, &s.main.address] {
        problem(
            s.http("POST", variant, "-/unknown", "owner"),
            404,
            "resource-not-found",
        )
        .await;
        if variant != &s.private {
            continue;
        }
        problem(
            s.http("GET", variant, "-/export", "owner")
                .header("accept", "application/jsonl"),
            405,
            "capability-not-supported",
        )
        .await;
    }
    let absent = problem(
        s.http("GET", &s.other.address, key, "owner"),
        404,
        "resource-not-found",
    )
    .await;
    assert_eq!(
        absent,
        problem(
            s.http("GET", &s.main.address, key, "outside"),
            404,
            "resource-not-found"
        )
        .await
    );
    problem(
        s.http("POST", &s.main.address, "-/create", "outside")
            .json(&proposed(key)),
        409,
        "identity-taken",
    )
    .await;
    problem(
        s.http("PUT", &s.main.address, key, "outside").json(&rep),
        409,
        "identity-taken",
    )
    .await;
    problem(
        s.http("POST", &s.main.address, "-/create", "observer")
            .json(&proposed(key)),
        409,
        "identity-taken",
    )
    .await;
    problem(
        s.http("PUT", &s.main.address, "never", "observer")
            .json(&rep),
        403,
        "forbidden",
    )
    .await;
    assert_eq!(
        frozen,
        success(s.http("GET", &s.private, key, "owner"), 200).await
    );
    assert_eq!(s.counts().await, [1, 1, 1, 0, 1]);
    s.close().await;
}

#[tokio::test]
async fn wire_lifecycle_and_pins() {
    let s = Fixture::start().await;
    let input=br#"{"type":"Issue","body":{"title":"x","many":1234567891234567891234567891234567891234567891,"ratio":1.500,"parts":[1,2,3]},"metadata":{"n":-1.3e-2047}}"#;
    let created = sent(
        s.request("POST", "-/create")
            .header("content-type", "application/json")
            .body(input.as_slice()),
        201,
    )
    .await;
    let url = created.headers()["location"].to_str().unwrap().to_owned();
    let cause = created.headers()["bdp-cause"].to_str().unwrap().to_string();
    let mut audit = s.db().await;
    let durable_cause: String =
        sqlx::query_scalar("SELECT cause FROM bpim_wire.commits WHERE scope=$1")
            .bind(s.main.scope)
            .fetch_one(&mut audit)
            .await
            .unwrap();
    assert_eq!(durable_cause, cause);
    let pin = created.json::<Value>().await.unwrap();
    let key = pin["id"].as_str().unwrap();
    assert_eq!(url, format!("{}{key}", s.main.address));
    let first = s.get(key).await;
    assert_eq!(first["id"], pin);
    assert_eq!(
        first["body"]["many"].to_string(),
        "1234567891234567891234567891234567891234567891"
    );
    assert_eq!(first["metadata"]["n"].to_string(), "-1.3e-2047");
    assert_eq!(
        first["provenance"]["principals"][0]["basis"],
        "channel-authenticated"
    );
    let mut again = first.clone();
    again["body"]["ratio"] = json!(1.5);
    again["body"]["parts"][0] = json!(1.0);
    again["provenance"] = json!({"message":"forged"});
    let unchanged = sent(s.request("PUT", key).json(&again), 200).await;
    assert!(!unchanged.headers().contains_key("bdp-transaction"));
    assert_eq!(unchanged.json::<Value>().await.unwrap(), pin);
    assert_eq!(s.get(key).await, first);
    assert_eq!(s.counts().await, [1, 1, 1, 0, 1]);
    problem(
        s.request("PUT", "over")
            .header("content-type", "application/json")
            .body(vec![b' '; 6 * 1024 * 1024 + 1]),
        413,
        "request-too-large",
    )
    .await;
    let before = format!("\"{}\"", pin["rev"].as_str().unwrap());
    let patch = json!([{"op":"test","path":"/body/ratio","value":1.50},{"op":"remove","path":"/body/parts/1"},{"op":"replace","path":"/body/title","value":"changed"}]);
    let filter = json!([{"kind":"compare","field":["body","parts", "0"],"op":"eq","value":1}]);
    let execute = |guard: &Value| {
        s.request("PATCH", key)
            .header("content-type", "application/json-patch+json")
            .header("if-match", &before)
            .query(&[("precondition", guard.to_string())])
            .json(&patch)
    };
    problem(
        execute(&json!([{"kind":"missing","field":["type"]}])),
        412,
        "precondition-failed",
    )
    .await;
    problem(
        execute(&json!([{"kind":"has","field":["madeUp"]}])),
        400,
        "invalid-parameter",
    )
    .await;
    let second = success(execute(&filter), 200).await;
    assert_ne!(pin, second);
    assert_eq!(s.get(key).await["body"]["parts"], json!([1, 3]));
    problem(execute(&filter), 412, "revision-mismatch").await;
    let old = format!("{key}?revision={}", pin["rev"].as_str().unwrap());
    assert_eq!(first, s.get(&old).await);
    let del = success(s.request("DELETE", key), 200).await;
    assert_eq!(del, success(s.request("DELETE", key), 200).await);
    assert_eq!(s.counts().await, [3, 3, 3, 0, 1]);
    problem(s.request("GET", key), 410, "resource-erased").await;
    problem(s.request("PUT", key).json(&again), 410, "resource-erased").await;
    problem(
        s.request("POST", "-/create").json(&proposed(key)),
        409,
        "identity-taken",
    )
    .await;
    problem(s.request("DELETE", "absent"), 404, "resource-not-found").await;
    let erased = s
        .get(&format!("{key}?revision={}", del["rev"].as_str().unwrap()))
        .await;
    assert_eq!(erased["retired"], true);
    assert!(erased["body"].is_null());
    assert_eq!(erased["provenance"]["previousRevision"], second["rev"]);
    assert_eq!(s.get(&old).await, first);
    s.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_guards_receipts_rollback_and_lost_reply() {
    let mut s = Fixture::start().await;
    let rev = s.put("shared", json!({"state":"new"})).await;
    let attempt = |new: &'static str| {
        s.request("PUT", "shared")
            .json(&json!({"type":"Issue","body":{"state":new}}))
            .header("if-match", format!("\"{rev}\""))
    };
    let (a, b) = tokio::join!(attempt("north").send(), attempt("south").send());
    let mut pair = [a.unwrap().status(), b.unwrap().status()];
    pair.sort();
    assert_eq!(pair, [StatusCode::OK, StatusCode::PRECONDITION_FAILED]);
    assert_eq!(s.counts().await, [2, 2, 2, 0, 1]);
    let body = proposed("once");
    let create = || {
        s.request("POST", "-/create")
            .header("idempotency-key", "retry-me")
            .json(&body)
    };
    let (x, y) = tokio::join!(success(create(), 201), success(create(), 201));
    assert_eq!(x, y);
    assert_eq!(s.counts().await, [3, 3, 3, 1, 2]);
    assert_eq!(
        success(create().header("bdp-cause", "changed"), 201).await,
        x
    );
    assert_eq!(
        success(
            s.request("POST", "-/create")
                .header("idempotency-key", "retry-me")
                .json(&proposed("never-created")),
            201
        )
        .await,
        x
    );
    assert_eq!(s.counts().await, [3, 3, 3, 1, 2]);
    let created_by_editor = success(
        s.http("POST", &s.main.address, "-/create", "editor")
            .header("idempotency-key", "retry-me")
            .json(&proposed("editor-only")),
        201,
    )
    .await;
    assert_ne!(created_by_editor, x);
    let other = success(
        s.http("POST", &s.other.address, "-/create", "owner")
            .header("idempotency-key", "retry-me")
            .json(&body),
        201,
    )
    .await;
    assert_ne!(other["rev"], x["rev"]);
    let mut db = s.db().await;
    let mut held = db.begin().await.unwrap();
    sqlx::query("SELECT bpim_wire.acquire($1)")
        .bind(s.main.scope)
        .execute(&mut *held)
        .await
        .unwrap();
    let blocked = tokio::spawn(
        s.request("PUT", "probe")
            .json(&json!({"type":"Issue","body":{"label":"progress"}}))
            .send(),
    );
    tokio::time::timeout(Duration::from_secs(4),async{
        let mut watch=s.db().await;
        loop {
            let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE 'SELECT bpim_wire.acquire(%')").fetch_one(&mut watch).await.unwrap();
            if waiting{break;}
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }).await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(2),
        success(s.http("GET", &s.other.address, "once", "owner"), 200),
    )
    .await
    .unwrap();
    assert!(!blocked.is_finished());
    held.rollback().await.unwrap();
    assert_eq!(blocked.await.unwrap().unwrap().status(), 200);
    let before = s.counts().await;
    let bad_patch = json!([{"op":"add","path":"/body/a","value":9},{"op":"test","path":"/body/state","value":"never"}]);
    problem(
        s.request("PATCH", "shared")
            .header("content-type", "application/json-patch+json")
            .json(&bad_patch),
        412,
        "precondition-failed",
    )
    .await;
    assert_eq!(s.counts().await, before);
    assert!(s.get("shared").await["body"].get("a").is_none());
    let forbidden = sqlx::query("DELETE FROM bpim_wire.versions")
        .execute(&mut db)
        .await
        .unwrap_err();
    assert_eq!(
        forbidden.as_database_error().unwrap().code().unwrap(),
        "42501"
    );
    // Inject a plan whose second predecessor is false through the real restricted
    // database login. The first head, commit, effects AND receipt must roll back.
    let changes = vec![
        json!({"id":"rollback","rev":"new","document":"{}","event":"created"}).to_string(),
        json!({"id":"shared","rev":"forged","previous":"wrong","document":"{}","event":"updated"})
            .to_string(),
    ];
    let failure = sqlx::query(
        "SELECT bpim_wire.publish($1,'owner',$2,now(),'abort',$3,'test','aborted','invalid','{}')",
    )
    .bind(s.main.scope)
    .bind(Uuid::new_v4())
    .bind(changes)
    .execute(&mut db)
    .await
    .unwrap_err();
    assert_eq!(
        failure.as_database_error().unwrap().code().unwrap(),
        "BP001"
    );
    assert_eq!(s.counts().await, before);
    // Hold the response unread until a separate connection confirms the durable
    // receipt. Drop the socket and restart the daemon before any HTTP retry.
    let payload = json!({"type":"Issue","body":{"title":"lost"}}).to_string();
    let base = s.main.address.strip_prefix(&s.origin).unwrap();
    let mut socket = TcpStream::connect(s.addr).await.unwrap();
    let frame = format!(
        "POST {base}-/create HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nIdempotency-Key: commit-before-read\r\nContent-Length: {}\r\n\r\n{payload}",
        s.addr,
        s.credentials["owner"],
        payload.len()
    );
    socket.write_all(frame.as_bytes()).await.unwrap();
    let saved=tokio::time::timeout(Duration::from_secs(5),async{
        loop {
            let receipt:Option<String>=sqlx::query_scalar("SELECT reply FROM bpim_wire.receipts WHERE scope=$1 AND replay_key='commit-before-read'").bind(s.main.scope).fetch_optional(&mut db).await.unwrap();
            if let Some(pin)=receipt{break serde_json::from_str::<Value>(&pin).unwrap();}
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await.unwrap();
    drop(socket);
    let after = s.counts().await;
    assert_eq!(after, before.map(|n| n + 1));
    s.restart().await;
    let replay = sent(
        s.request("POST", "-/create")
            .header("idempotency-key", "commit-before-read")
            .header("content-type", "application/json")
            .body(payload),
        201,
    )
    .await;
    assert!(!replay.headers().contains_key("bdp-transaction"));
    assert_eq!(replay.json::<Value>().await.unwrap(), saved);
    assert_eq!(s.get(saved["id"].as_str().unwrap()).await["id"], saved);
    assert_eq!(after, s.counts().await);
    let row=sqlx::query("SELECT count(*) n,count(distinct scope) groups,count(distinct (scope,id,rev)) images FROM bpim_wire.effects WHERE scope=$1").bind(s.main.scope).fetch_one(&mut db).await.unwrap();
    assert_eq!(row.get::<i64, _>("n"), row.get::<i64, _>("images"));
    assert_eq!(row.get::<i64, _>("groups"), 1);
    s.close().await;
}

#[tokio::test]
async fn relationships_plan_atomically_and_preserve_lineage() {
    let s = Fixture::start().await;
    let head = s.put("parent", json!({"title":"P"})).await;
    let add = |id: &str, kind: &str, reference: Value| {
        s.request("PUT", id)
            .json(&json!({"type":kind,"body":{"source":{"id":"parent"},"target":reference}}))
    };
    let blocks = "dependency/ready-affecting/hard-blocking/blocks";
    let baseline = s.counts().await;
    problem(
        add("cycle", blocks, json!({"id":"parent"})),
        400,
        "validation-failed",
    )
    .await;
    assert_eq!(s.counts().await, baseline);
    // This fixture requires a loop and a relationship-valued endpoint. Keep
    // cascade behavior independent of the acyclic Issue subtype.
    let link = "rel/cascade/resource";
    success(add("link", link, json!({"id":"parent"})), 200).await;
    success(add("other", link, json!({"id":"link"})), 200).await;
    success(s.request("PUT","pin").json(&json!({"type":link,"body":{"source":{"id":"parent","rev":head},"target":{"id":"parent","scope":s.other.address}}})),200).await;
    success(
        s.request("PUT", "soft").json(&json!({
            "type":"dependency/authored-by",
            "body":{"source":{"id":"note-author"},"target":{"id":"parent"}}
        })),
        200,
    )
    .await;
    let unchanged = s.counts().await;
    let checked = success(s.request("DELETE", "parent?dryRun=true"), 200).await;
    assert_eq!(checked["dryRun"], true);
    assert_eq!(checked["cascaded"], json!([{"id":"link"},{"id":"other"}]));
    assert!(checked.get("rev").is_none());
    problem(s.request("DELETE", "parent"), 409, "referential-integrity").await;
    assert_eq!(s.get("parent").await["id"]["rev"], head);
    assert_eq!(s.counts().await, unchanged);
    let out = sent(
        s.request("DELETE", "parent?cascade=true")
            .header("BDP-Cause", "resource-test"),
        200,
    )
    .await;
    let tx = out.headers()["bdp-transaction"]
        .to_str()
        .unwrap()
        .parse::<Uuid>()
        .unwrap();
    let reaped = out.json::<Value>().await.unwrap();
    let ids = reaped["cascaded"].as_array().unwrap();
    assert_eq!(ids.len(), 2);
    for pin in ids {
        assert_eq!(
            s.get(&format!(
                "{}?revision={}",
                pin["id"].as_str().unwrap(),
                pin["rev"].as_str().unwrap()
            ))
            .await["retired"],
            true
        );
    }
    assert_eq!(s.get("pin").await["body"]["source"]["rev"], head);
    assert_eq!(s.get("soft").await["body"]["target"]["id"], "parent");
    let mut db = s.db().await;
    let resources:Vec<String>=sqlx::query_scalar("SELECT id FROM bpim_wire.commits JOIN bpim_wire.effects USING(scope,ordinal) WHERE scope=$1 AND tx=$2 AND cause='resource-test' AND actor='owner' AND event='deleted' ORDER BY position")
        .bind(s.main.scope).bind(tx).fetch_all(&mut db).await.unwrap();
    assert_eq!(resources, ["parent", "link", "other"]);
    assert_eq!(s.counts().await, [6, 8, 8, 0, 5]);
    s.close().await;
}

#[tokio::test]
async fn request_boundary_and_negative_options() {
    let s = Fixture::start().await;
    let put = |path: &str| {
        s.request("PUT", path)
            .json(&json!({"type":"Note","body":{"text":"ordinary"}}))
    };
    for path in [
        "sys/packages/issue/Issue",
        "%73ys%2Fpackages%2Fissue",
        "bdp%2Fscope",
        "sys/aliases/f",
        "sys/capabilities",
    ] {
        problem(put(path), 400, "invalid-parameter").await;
    }
    for bad in [
        "sys/aliases/impersonate",
        "%62dp/contract",
        "a/-/edge",
        "sys%2Fcapabilities",
        "a/../b",
    ] {
        problem(
            s.request("POST", "-/create").json(&proposed(bad)),
            400,
            "invalid-parameter",
        )
        .await;
    }
    for ty in ["capabilities", "beadtype", "operation", "alias"] {
        problem(
            s.request("PUT", "steal")
                .json(&json!({"type":ty,"body":{}})),
            400,
            "invalid-parameter",
        )
        .await;
    }
    let input = json!({"type":"note","authority":{"scope":"uri","id":"https://example.invalid/types","rev":"opaque"},"body":{"value":2},"metadata":{"private":false}});
    let response = sent(
        s.request("PUT", "folder/%2D/caf%C3%A9%3A%20%25")
            .json(&input),
        200,
    )
    .await;
    let h = response.headers();
    assert!(h.contains_key("bdp-cause") && h.contains_key("bdp-transaction"));
    let result = response.json::<Value>().await.unwrap();
    assert_eq!(result["id"], "folder/-/café: %");
    let fresh = s.get("folder/%2D/caf%C3%A9%3A%20%25").await;
    assert_eq!(fresh["authority"], input["authority"]);
    assert_eq!(s.get("folder%2F-%2Fcaf%C3%A9%3A%20%25").await, fresh);
    problem(
        s.request("GET", "folder/-/caf%C3%A9%3A%20%25"),
        404,
        "resource-not-found",
    )
    .await;
    for endpoint in ["abc%f", "abc%ff", "a//b"] {
        problem(put(endpoint), 400, "invalid-parameter").await;
    }
    let before = s.counts().await;
    problem(
        put("x").header("if-match", "W/\"opaque\""),
        400,
        "malformed-request",
    )
    .await;
    problem(
        put("x")
            .header("if-match", "\"opaque\"")
            .header("if-match", "\"opaque\""),
        400,
        "invalid-parameter",
    )
    .await;
    problem(
        put("x")
            .header("if-none-match", "*")
            .header("if-match", "\"opaque\""),
        400,
        "malformed-request",
    )
    .await;
    problem(
        put("x").header(
            "bdp-provenance",
            r#"{"principals":[{"id":"urn:test:user","basis":"channel-authenticated"}]}"#,
        ),
        400,
        "invalid-parameter",
    )
    .await;
    problem(
        put("x")
            .header("bdp-metadata", "{}")
            .header("bdp-metadata", "{}"),
        400,
        "invalid-parameter",
    )
    .await;
    problem(
        put("x").header("bdp-metadata", "not json"),
        400,
        "malformed-request",
    )
    .await;
    problem(
        put("x").header(
            "bdp-provenance",
            r#"{"committedAt":"1970-01-01T00:00:00Z"}"#,
        ),
        400,
        "invalid-parameter",
    )
    .await;
    problem(
        put("x").header("bdp_cause", "forwarded"),
        400,
        "invalid-parameter",
    )
    .await;
    problem(put("x?revive=true"), 400, "invalid-parameter").await;
    problem(
        s.request("GET", "sys/capabilities")
            .header("accept", "application/json;q=0, */*"),
        406,
        "not-acceptable",
    )
    .await;
    problem(
        s.request("PUT", "x").body("{}"),
        415,
        "unsupported-media-type",
    )
    .await;
    problem(
        s.request("PATCH", "x").json(&json!([])),
        415,
        "unsupported-media-type",
    )
    .await;
    problem(
        s.request("PATCH", "x")
            .header("content-type", "application/json-patch+json")
            .body("{}"),
        400,
        "malformed-request",
    )
    .await;
    problem(
        s.request("PUT", "x")
            .header("content-type", "application/json")
            .body("["),
        400,
        "malformed-request",
    )
    .await;
    problem(
        s.request("POST", "-/create")
            .json(&json!({"type":"note","body":{},"createdAt":"old"})),
        400,
        "invalid-parameter",
    )
    .await;
    problem(
        s.request("POST", "-/create")
            .json(&json!({"type":"note","body":{},"extra":true})),
        400,
        "invalid-parameter",
    )
    .await;
    let regular = &s.restricted.address;
    problem(
        s.http("POST", regular, "-/create", "owner")
            .json(&proposed("refuse")),
        400,
        "invalid-parameter",
    )
    .await;
    problem(
        s.http("PUT", regular, "refuse", "owner")
            .header("if-none-match", "*")
            .json(&input),
        400,
        "invalid-parameter",
    )
    .await;
    problem(
        s.http("PUT", regular, "refuse", "owner")
            .header("if-match", "\"v\"")
            .json(&input),
        400,
        "invalid-parameter",
    )
    .await;
    problem(
        s.http("PUT", regular, "refuse?precondition=%5B%5D", "owner")
            .json(&input),
        400,
        "invalid-parameter",
    )
    .await;
    assert_eq!(s.counts().await, before);
    s.close().await;
}

#[tokio::test]
async fn exact_claims_and_canonical_authorities() {
    let s = Fixture::start().await;
    let claim = || s.request("POST", "-/create").json(&proposed("a%2Fb"));
    let (a, b) = tokio::join!(claim().send(), claim().send());
    let mut outcomes = [a.unwrap(), b.unwrap()];
    outcomes.sort_by_key(|r| r.status());
    let [winner, loser] = outcomes;
    assert_eq!(winner.status(), 201);
    assert_eq!(
        winner.headers()["location"],
        format!("{}a/b", s.main.address)
    );
    assert_eq!(loser.status(), 409);
    assert_eq!(
        loser.json::<Value>().await.unwrap()["code"],
        "identity-taken"
    );
    assert_eq!(s.get("a%2Fb").await, s.get("a/b").await);
    let intrinsic = success(s.request("GET", "sys/capabilities"), 200).await;
    let alternate = intrinsic["authority"]["id"]
        .as_str()
        .unwrap()
        .replace("https://github.com/", "https://GITHUB.COM:443/renamed/../");
    problem(
        s.request("PUT", "shadow").json(
            &json!({"type":"operation","authority":{"scope":"uri","id":alternate},"body":{}}),
        ),
        400,
        "invalid-parameter",
    )
    .await;
    problem(
        s.request("POST", "-/create")
            .json(&proposed("%73ys%2foperations%2fsecret")),
        400,
        "invalid-parameter",
    )
    .await;
    assert_eq!(s.counts().await, [1, 1, 1, 0, 1]);
    let state =
        json!({"type":"operation","authority":{"id":"descriptor"},"body":{"ordinary":true}});
    success(s.request("PUT", "shadow").json(&state), 200).await;
    assert_eq!(s.get("shadow").await["authority"]["scope"], s.main.address);
    let run = |ops: Value| {
        s.request("PATCH", "shadow")
            .header("content-type", "application/json-patch+json")
            .json(&ops)
    };
    success(
        run(json!([
            {"op":"copy","from":"/body/ordinary","path":"/body/a~1b"},
            {"op":"move","from":"/body/ordinary","path":"/body/c~0d"},
            {"op":"replace","path":"/body/a~1b","value":false}
        ])),
        200,
    )
    .await;
    assert_eq!(
        s.get("shadow").await["body"],
        json!({"a/b":false,"c~d":true})
    );
    for path in [
        "",
        "/id/rev",
        "/createdAt",
        "/provenance",
        "/storageClass",
        "/retired",
    ] {
        problem(
            run(json!([{"op":"add","path":path,"value":true}])),
            400,
            "invalid-parameter",
        )
        .await;
    }
    problem(
        run(json!([{"op":"move","from":"/id","path":"/body/id"}])),
        400,
        "invalid-parameter",
    )
    .await;
    assert_eq!(s.counts().await, [3, 3, 3, 0, 2]);
    s.close().await;
}

#[tokio::test]
async fn pinned_types_predicates_and_retired_guards() {
    let s = Fixture::start().await;
    let name = "task";
    let mut input = json!({"type":"task/item","authority":{"id":"schema","rev":"v1"},"body":{"a":[1,2],"title":"sample","b":null}});
    let put = |value: &Value| s.request("PUT", name).json(value);
    let pin = success(put(&input).header("if-none-match","*").header("bdp-provenance",r#"{"principals":[{"id":"urn:example:claimed","displayName":"owner","roles":["admin"]}],"message":"original"}"#),200).await;
    let stored = s.get(name).await;
    let actors = &stored["provenance"]["principals"];
    assert_eq!(actors[0]["basis"], "writer-supplied");
    assert_eq!(actors[1]["basis"], "channel-authenticated");
    assert_ne!(actors[0]["id"], actors[1]["id"]);
    problem(
        put(&input).header("if-none-match", "*"),
        409,
        "identity-taken",
    )
    .await;
    problem(
        s.request("GET", "task?revision=other"),
        404,
        "resource-not-found",
    )
    .await;
    for path in ["task?select=body", "absent?select=body"] {
        problem(s.request("GET", path), 400, "invalid-parameter").await;
    }
    problem(
        s.request("DELETE", "task?dryRun=maybe"),
        400,
        "malformed-request",
    )
    .await;
    problem(
        s.request("DELETE", "task?dryRun=true&dryRun=false"),
        400,
        "invalid-parameter",
    )
    .await;
    problem(
        s.request("DELETE", "task")
            .header("content-type", "application/json")
            .body("{}"),
        400,
        "malformed-request",
    )
    .await;
    problem(s.request("GET", "task?revision="), 400, "invalid-parameter").await;
    problem(
        s.request("GET", "task").header("accept", "text/plain"),
        406,
        "not-acceptable",
    )
    .await;
    problem(
        put(&input).header(
            "bdp-provenance",
            r#"{"principals":[{"id":"urn:claimed","basis":"channel-authenticated"}]}"#,
        ),
        400,
        "invalid-parameter",
    )
    .await;
    problem(
        put(&input).header("bdp-metadata", "x".repeat(17000)),
        413,
        "request-too-large",
    )
    .await;
    let fingerprint = format!("\"{}\"", pin["rev"].as_str().unwrap());
    let mut other = input.clone();
    other["type"] = json!("foreign");
    problem(put(&other), 400, "validation-failed").await;
    other["type"] = input["type"].clone();
    other["authority"]["rev"] = json!("v2");
    problem(put(&other), 400, "validation-failed").await;
    let guarded = |filter: Value| put(&input).query(&[("precondition", filter.to_string())]);
    problem(
        guarded(json!([{"kind":"is-type","type":{"type":"task"}}])),
        412,
        "precondition-failed",
    )
    .await;
    let conditions = json!([
        {"kind":"is-type","type":{"type":"task","authority":stored["authority"]}},
        {"kind":"not","condition":{"kind":"compare","field":["body","absent"],"op":"ne","value":0}},
        {"kind":"has","field":["body","b"]},
        {"kind":"contains","field":["body","a"],"value":1.0},
        {"kind":"excludes","field":["body","a"],"value":3},
        {"kind":"matches","field":["body","title"],"using":"glob","pattern":"sam*e"}
    ]);
    assert_eq!(success(guarded(conditions), 200).await, pin);
    problem(
        guarded(json!([{"kind":"compare","op":"eq","field":["body","a"],"value":[2,1]}])),
        412,
        "precondition-failed",
    )
    .await;
    problem(
        guarded(json!([{"kind":"missing","field":["body","b"]},{"kind":"unknown"}])),
        400,
        "invalid-parameter",
    )
    .await;
    assert_eq!(s.counts().await, [1, 1, 1, 0, 1]);
    input["body"] = json!({"replacement":true});
    success(put(&input).header("if-match", &fingerprint), 200).await;
    assert_eq!(s.get(name).await["body"], input["body"]);
    problem(
        s.request("DELETE", name).header("if-match", fingerprint),
        412,
        "revision-mismatch",
    )
    .await;
    let tomb = success(s.request("DELETE", name), 200).await;
    problem(
        s.request("PATCH", name)
            .header("content-type", "application/json-patch+json")
            .json(&json!([])),
        410,
        "resource-erased",
    )
    .await;
    problem(
        s.request("POST", "-/create").json(&proposed(name)),
        409,
        "identity-taken",
    )
    .await;
    problem(
        put(&input).header("if-none-match", "*"),
        409,
        "identity-taken",
    )
    .await;
    assert_eq!(success(s.request("DELETE", name), 200).await, tomb);
    problem(
        s.request("PATCH", "absent")
            .header("content-type", "application/json-patch+json")
            .json(&json!([])),
        404,
        "resource-not-found",
    )
    .await;
    assert_eq!(s.counts().await, [3, 3, 3, 0, 1]);
    s.close().await;
}
