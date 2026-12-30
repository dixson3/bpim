//! Standalone public HTTP scenario. Only URLs, credentials and HTTP requests cross
//! the setup boundary. Never follow a response link outside the enrolled base.
use reqwest::{Client, RequestBuilder, Response, redirect::Policy};
use serde_json::{Value as Json, json};
use std::time::Duration;

const JSONL: &str = "application/jsonl";
const BLOCKS: &str = "dependency/ready-affecting/hard-blocking/blocks";

pub struct Consumer {
    http: Client,
    address: String,
    credential: String,
}
impl Consumer {
    pub fn new(address: &str, credential: &str) -> Self {
        assert!(address.ends_with('/'));
        let http = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(12))
            .build()
            .unwrap();
        Self {
            http,
            address: address.to_owned(),
            credential: credential.to_owned(),
        }
    }
    fn send(&self, verb: &str, path: &str) -> RequestBuilder {
        let url = format!("{}{path}", self.address);
        assert!(!path.contains("..") && !path.starts_with('/'));
        self.http
            .request(verb.parse().unwrap(), url)
            .bearer_auth(&self.credential)
    }
    fn read(&self, path: &str) -> RequestBuilder {
        self.send("GET", path)
    }
    fn write(&self, id: &str, row: &Json) -> RequestBuilder {
        self.send("PUT", id).json(row)
    }
    fn create(&self, key: &str, row: &Json) -> RequestBuilder {
        self.send("POST", "-/create")
            .header("idempotency-key", key)
            .json(row)
    }
    fn invoke(&self, member: &str, args: Json, key: &str) -> RequestBuilder {
        self.send("POST", &format!("sys/packages/{member}/-/call"))
            .json(&json!({"arguments":args,"idempotencyKey":key}))
    }
    async fn show(&self, id: &str) -> Json {
        document(self.read(id), 200).await
    }
    async fn lines(&self, path: &str) -> Vec<Json> {
        let response = exchange(self.read(path).header("accept", JSONL), 200).await;
        assert_eq!(response.headers()["content-type"], JSONL);
        let text = response.text().await.unwrap();
        assert!(text.is_empty() || text.ends_with('\n'));
        text.lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect()
    }
    fn import(&self, path: &str, data: &str) -> RequestBuilder {
        self.send("POST", path)
            .header("content-type", JSONL)
            .body(data.to_owned())
    }
    async fn events(&self) -> Vec<Json> {
        self.lines("-/changes").await
    }
}
async fn exchange(builder: RequestBuilder, code: u16) -> Response {
    let path = builder
        .try_clone()
        .unwrap()
        .build()
        .unwrap()
        .url()
        .path()
        .to_owned();
    let response = builder.send().await.unwrap();
    if response.status().as_u16() != code {
        panic!(
            "{path}: expected {code}, got {} {}",
            response.status(),
            response.text().await.unwrap()
        )
    }
    response
}
async fn document(builder: RequestBuilder, code: u16) -> Json {
    exchange(builder, code).await.json().await.unwrap()
}
async fn problem(request: RequestBuilder, status: u16, code: &str) {
    let response = exchange(request, status).await;
    assert_eq!(
        response.headers()["content-type"],
        "application/problem+json"
    );
    let value: Json = response.json().await.unwrap();
    assert_eq!(value["code"], code, "{value}");
    assert!(value.get("outcome").is_none() && value.get("callId").is_none());
}
fn issue(title: &str) -> Json {
    json!({"type":"issue","body":{"title":title,"status":"open","priority":2}})
}
fn batch() -> Json {
    json!({"issues":[{"id":"first"},{"id":"second"}]})
}
fn frame(items: &[Json]) -> String {
    let mut out = format!(
        "{}\n",
        json!({"kind":"export-begin","scope":"https://example.invalid/source/","cursor":"origin"})
    );
    for item in items {
        out.push_str(&format!("{item}\n"))
    }
    out.push_str(&format!(
        "{}\n",
        json!({"kind":"export-end","count":items.len()})
    ));
    out
}
async fn discovery(c: &Consumer) {
    let sign = c.show("").await;
    assert_eq!(sign["scope"], c.address);
    let link = sign["links"]["serviceMeta"]
        .as_str()
        .unwrap()
        .strip_prefix(&c.address)
        .unwrap();
    let caps = c.show(link).await;
    let core = &caps["body"]["core"];
    for name in [
        "show",
        "enumerate",
        "revisions",
        "call",
        "changes",
        "export",
        "import",
        "create",
        "patch",
        "delete",
    ] {
        assert!(core[name].is_object(), "{name}: {core}")
    }
    assert!(core.get("batch").is_none());
    let reflection = document(c.invoke("stdlib/reflect", json!({}), "catalog"), 200).await;
    let list = reflection["outcome"]["value"].as_array().unwrap();
    for op in [
        "issue/ready",
        "issue/claim",
        "issue/unclaim",
        "issue/close",
        "issue/reopen",
        "stdlib/query",
        "native/assign",
    ] {
        let member = c.show(&format!("sys/packages/{op}")).await;
        assert_eq!(member["type"], "operation");
        let path = format!("sys/packages/{op}");
        let tag = format!("\"{}\"", member["id"]["rev"].as_str().unwrap());
        exchange(c.read(&path).header("if-none-match", tag), 304).await;
        exchange(c.read(&path).header("if-none-match", "\"another\""), 200).await;
        problem(
            c.read(&path).query(&[("revision", &member["id"]["rev"])]),
            400,
            "invalid-parameter",
        )
        .await;
        problem(
            c.read(&format!("{path}/-/revisions")),
            400,
            "invalid-parameter",
        )
        .await;
        assert!(list.contains(&member["body"]), "{op}");
    }
    assert!(list.iter().all(|m| !m.to_string().contains("casefile")));
    problem(
        c.read("sys/packages/issue/promote"),
        404,
        "resource-not-found",
    )
    .await;
}
async fn rejection(c: &Consumer, reader: &Consumer, outside: &Consumer) {
    let baseline = c.events().await;
    let no_write = json!({"issue":{"id":"first"}});
    for who in [reader, outside] {
        problem(
            who.invoke("issue/claim", no_write.clone(), "unauthorized"),
            403,
            "forbidden",
        )
        .await;
    }
    let call = || c.invoke("issue/claim", no_write.clone(), "refused");
    problem(
        call().header("accept", "application/json;q=0, text/event-stream"),
        406,
        "not-acceptable",
    )
    .await;
    problem(
        c.send("POST", "sys/packages/issue/claim/-/call")
            .header("content-type", JSONL)
            .body("{}"),
        415,
        "unsupported-media-type",
    )
    .await;
    for args in [
        json!({}),
        json!({"issue":null}),
        json!({"issue":[{"id":"first"}]}),
        json!({"issue":{"id":"first"},"worker":"owner"}),
    ] {
        problem(
            c.invoke("issue/claim", args, "bad-args"),
            400,
            "invalid-parameter",
        )
        .await;
    }
    for raw in [
        r#"{"arguments":{"issue":{"id":"first"},"iss\u0075e":{"id":"second"}},"idempotencyKey":"dupe"}"#,
        r#"{"arguments":{"issue":{"id":"first","id":"second"}},"idempotencyKey":"dupe"}"#,
        r#"{"arguments":[],"idempotencyKey":"dupe"}"#,
        r#"[{"arguments":{},"idempotencyKey":"a"}]"#,
    ] {
        problem(
            c.send("POST", "sys/packages/issue/claim/-/call")
                .header("content-type", "application/json")
                .body(raw),
            400,
            "malformed-request",
        )
        .await;
    }
    let invalid = json!({"arguments":no_write,"idempotencyKey":"bad-provenance","provenance":{"principals":[{"id":"https://example.invalid/admin","basis":"channel-authenticated"}]}});
    problem(
        c.send("POST", "sys/packages/issue/claim/-/call")
            .json(&invalid),
        400,
        "invalid-parameter",
    )
    .await;
    for p in ["-/batch", "-/multi", "first/-/batch", "-/call"] {
        assert!(
            c.send("POST", p)
                .json(&json!([]))
                .send()
                .await
                .unwrap()
                .status()
                .is_client_error()
        )
    }
    for path in ["-/create", "sys/packages/native/assign/-/call"] {
        assert!(
            c.send("POST", path)
                .json(&json!([issue("never")]))
                .send()
                .await
                .unwrap()
                .status()
                .is_client_error()
        )
    }
    for body in [
        json!({"implementation":"casefile/claim"}),
        json!({"implementation":"echo","program":"return 1"}),
        json!({"implementation":"echo","signature":{"parameters":[]}}),
        json!({"implementation":"https://example.invalid/op"}),
    ] {
        assert!(
            c.write("danger", &json!({"type":"operation","body":body}))
                .send()
                .await
                .unwrap()
                .status()
                .is_client_error()
        );
    }
    let failed = c.invoke(
        "native/assign",
        json!({"issues":[{"id":"first"},{"id":"absent"}]}),
        "preflight",
    );
    problem(failed, 404, "resource-not-found").await;
    assert_eq!(baseline, c.events().await);
}
async fn stored_contract(c: &Consumer, editor: &Consumer) {
    let operation = json!({"type":"operation","body":{"implementation":"echo"}});
    document(c.write("mirror", &operation), 200).await;
    let stored = |args: Json| {
        c.send("POST", "mirror/-/call")
            .json(&json!({"arguments":args,"idempotencyKey":"typed"}))
    };
    let before = c.events().await;
    let signed = json!({"n":-2.5,"tags":["one","two"]});
    let response = document(stored(signed.clone()), 200).await;
    assert_eq!(response["outcome"]["value"], signed);
    for tags in [json!(null), json!([])] {
        let args = json!({"n":1,"tags":tags});
        assert_eq!(
            document(stored(args.clone()), 200).await["outcome"]["value"],
            args
        );
    }
    for args in [
        json!({"n":null}),
        json!({"n":1,"tags":[false]}),
        json!({"n":1,"extra":0}),
    ] {
        problem(stored(args), 400, "invalid-parameter").await;
    }
    problem(
        stored(signed).header("accept", "*/*;q=1,application/json;q=0"),
        406,
        "not-acceptable",
    )
    .await;
    let req = c
        .send("POST", "mirror/-/call")
        .header("content-type", "application/json")
        .body(r#"{"arguments":{"n":1,"\u006e":2},"idempotencyKey":"x"}"#);
    problem(req, 400, "malformed-request").await;
    assert_eq!(c.events().await, before);
    document(c.write("context", &issue("audit")), 200).await;
    let args = json!({"issue":{"id":"context"}});
    let envelope = json!({"arguments":args,"causedBy":"parent-cause","calledBy":"parent-call","provenance":{"principals":[{"id":"https://example.invalid/self","roles":["owner"]}],"message":"checked"},"idempotencyKey":"caller"});
    let claim = || {
        editor
            .send("POST", "sys/packages/issue/claim/-/call")
            .json(&envelope)
    };
    let cursor = c.events().await.len();
    let response = exchange(claim(), 200).await;
    assert_eq!(response.headers()["bdp-cause"], "parent-cause");
    let call = response.headers()["bdp-call-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let result = response.json::<Json>().await.unwrap();
    assert_eq!(result["callId"], call);
    let row = c.show("context").await;
    assert_eq!(row["body"]["assignee"], "editor");
    let principals = row["provenance"]["principals"].as_array().unwrap();
    assert_eq!(principals[0]["basis"], "writer-supplied");
    assert_eq!(principals.last().unwrap()["basis"], "channel-authenticated");
    let events = c.events().await;
    for frame in [&events[cursor], &events[cursor + 2]] {
        assert_eq!(frame["calledBy"], "parent-call");
        assert_eq!(frame["causedBy"], "parent-cause");
        assert_eq!(frame["callId"], call);
        assert_eq!(frame["cause"], "parent-cause");
    }
    assert_eq!(document(claim(), 200).await, result);
    // An independently supplied header cannot override the envelope's parent.
    exchange(claim().header("bdp-cause", "conflict"), 400).await;
    assert_eq!(events, c.events().await);
    let snapshot = c.show("context").await;
    let release = || {
        editor.invoke(
            "issue/unclaim",
            json!({"issue":snapshot["id"],"ifAssignee":"editor"}),
            "release-pin",
        )
    };
    let (a, b) = tokio::join!(document(release(), 200), document(release(), 200));
    assert_eq!(a, b);
    assert_eq!(c.events().await.len(), events.len() + 3);
    let stale = c.invoke("issue/close", json!({"issue":snapshot["id"]}), "stale");
    exchange(stale, 412).await;

    // A persisted binding uses the same declaration and authority checks as the
    // installed operation. The implementation string cannot introduce a new signature.
    let description = c.show("sys/packages/issue/claim").await;
    let definition = json!({"type":"operation","body":{"implementation":"issue-claim","signature":description["body"]["signature"]}});
    document(c.write("claim-local", &definition), 200).await;
    let mut forged = definition.clone();
    forged["body"]["signature"]["parameters"][0]["name"] = json!("workflow");
    exchange(c.write("claim-local", &forged), 400).await;
    let op = c.show("claim-local").await;
    assert_eq!(op["body"], definition["body"]);
    document(c.write("typed", &issue("registered")), 200).await;
    let args = json!({"arguments":{"issue":{"id":"typed"}},"idempotencyKey":"registered"});
    let target = || editor.send("POST", "claim-local/-/call").json(&args);
    let base = c.events().await.len();
    // The reference cannot be reinterpreted as a URL or a privileged operation.
    let nested = json!({"arguments":{"issue":{"id":"typed","nested":[{"id":"protected"}]}},"idempotencyKey":"unknown-ref"});
    exchange(editor.send("POST", "claim-local/-/call").json(&nested), 400).await;
    let denied = c
        .send("POST", "claim-local/-/call")
        .header("accept", "application/jsonl")
        .json(&args);
    exchange(denied, 406).await;
    assert_eq!(c.events().await.len(), base);
    let ticket = document(target(), 200).await;
    assert_eq!(ticket["outcome"]["value"], c.show("typed").await);
    let events = c.events().await;
    assert_eq!(events[base]["operation"]["id"], "claim-local");
    assert_eq!(events[base]["operation"]["rev"], op["id"]["rev"]);
    assert_eq!(document(target(), 200).await, ticket);
    assert_eq!(events, c.events().await);
    document(c.send("DELETE", "claim-local"), 200).await;
    exchange(
        editor
            .send("POST", "claim-local/-/call")
            .json(&json!({"arguments":{"issue":{"id":"typed"}},"idempotencyKey":"gone"})),
        410,
    )
    .await;
}
async fn streaming(c: &Consumer) {
    let before = c.events().await;
    let args = json!({"where":{"kind":"cond","condition":{"kind":"compare","field":["type"],"op":"eq","value":"issue"}}});
    let json = c
        .invoke("stdlib/query", args.clone(), "json")
        .header("accept", "application/jsonl;q=0.2, application/json");
    let all = document(json, 200).await;
    let response = exchange(
        c.invoke("stdlib/query", args, "lines")
            .header("accept", "application/json;q=0.3, application/jsonl"),
        200,
    )
    .await;
    assert_eq!(response.headers()["content-type"], JSONL);
    let count = response.content_length().unwrap();
    let data = response.bytes().await.unwrap();
    assert_eq!(count, data.len() as u64);
    assert!(!data.ends_with(b"\n"));
    let mut lines = std::str::from_utf8(&data)
        .unwrap()
        .lines()
        .map(|v| serde_json::from_str::<Json>(v).unwrap())
        .collect::<Vec<_>>();
    let terminal = lines.pop().unwrap();
    assert_eq!(terminal["outcome"], json!({"kind":"success","value":null}));
    assert!(terminal["callId"].is_string() && terminal.get("transaction").is_none());
    assert_eq!(json!(lines), all["outcome"]["value"]);
    assert!(lines.len() >= 2);
    assert_eq!(before, c.events().await);
}
/// All targets are ordinary, and the client uses a pin received on the wire.
async fn issue_transitions(c: &Consumer, editor: &Consumer) {
    for id in ["parent", "child", "blocked", "deferred"] {
        document(c.write(id, &issue(id)), 200).await;
    }
    let mut deferred = issue("later");
    deferred["body"]["deferUntil"] = json!("2099-01-01T00:00:00Z");
    document(c.write("deferred", &deferred), 200).await;
    for (id, kind, source) in [
        (
            "parent-child",
            "dependency/ready-affecting/parent-child",
            "parent",
        ),
        ("hard", BLOCKS, "blocked"),
    ] {
        document(
            c.write(
                id,
                &json!({"type":kind,"body":{"source":{"id":source},"target":{"id":"child"}}}),
            ),
            200,
        )
        .await;
    }
    let visible = |code: &str| editor.invoke("issue/ready", json!({}), code);
    let readiness = |reply: &Json, id: &str| {
        reply["outcome"]["value"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"]["id"] == id)
    };
    let initial = document(visible("blocked"), 200).await;
    assert!(
        !readiness(&initial, "deferred")
            && !readiness(&initial, "blocked")
            && readiness(&initial, "child")
    );
    let close = |id: &str, key: &str| {
        c.invoke(
            "issue/close",
            json!({"issue":{"id":id},"closeReason":"finished"}),
            key,
        )
    };
    let before = c.show("parent").await;
    let refusal = document(close("parent", "blocked-parent"), 409).await;
    assert_eq!(refusal["outcome"]["error"]["openChildren"], 1);
    assert_eq!(before, c.show("parent").await);
    let child = document(close("child", "close-child"), 200).await;
    assert_eq!(child["outcome"]["value"]["body"]["closeReason"], "finished");
    assert!(readiness(
        &document(visible("unblocked"), 200).await,
        "blocked"
    ));
    let parent = document(close("parent", "close-parent"), 200).await;
    assert!(parent["outcome"]["value"]["body"]["closedAt"].is_string());
    let change = document(
        c.invoke(
            "issue/reopen",
            json!({"issue":parent["outcome"]["value"]["id"],"reason":"regression"}),
            "reopen-parent",
        ),
        200,
    )
    .await;
    assert_eq!(change["outcome"]["value"]["body"]["status"], "open");
    let before = c.events().await;
    let choose = |args: Json, key: &str| c.invoke("native/assign", json!({"issues":args}), key);
    let all = json!([{"id":"blocked"},{"id":"child"}]);
    let failure = document(choose(all, "late-refusal"), 409).await;
    assert_eq!(failure["outcome"]["error"]["kind"], "closed");
    assert_eq!(c.events().await.len(), before.len() + 2);
    assert!(c.show("blocked").await["body"]["assignee"].is_null());
    exchange(
        choose(json!([{"id":"blocked"},{"id":"blocked"}]), "duplicate"),
        400,
    )
    .await;
    let keys = json!({"issue":{"id":"blocked"}});
    let ask = || editor.invoke("issue/claim", keys.clone(), "same-key-race");
    let offset = c.events().await.len();
    let (a, b) = tokio::join!(document(ask(), 200), document(ask(), 200));
    assert_eq!(a, b);
    assert_eq!(a["outcome"]["value"]["body"]["assignee"], "editor");
    assert_eq!(c.events().await.len(), offset + 3);
    let fail = document(c.invoke("issue/unclaim", keys.clone(), "self-only"), 409).await;
    assert_eq!(fail["outcome"]["kind"], "failure");
    document(editor.invoke("issue/unclaim", keys, "release"), 200).await;
}
async fn calls(c: &Consumer, editor: &Consumer) {
    let call = || c.invoke("native/assign", batch(), "assign-both");
    let start = c.events().await.len();
    drop(exchange(call(), 200).await);
    let result = document(call(), 200).await;
    assert_eq!(result["outcome"]["value"].as_array().unwrap().len(), 2);
    let feed = c.events().await;
    let group = &feed[start..];
    assert_eq!(
        group.iter().map(|e| &e["kind"]).collect::<Vec<_>>(),
        ["call-enter", "updated", "updated", "call-leave"]
    );
    assert!(
        group
            .iter()
            .all(|e| e["transaction"] == result["transaction"] && e["cause"] == result["cause"])
    );
    assert_eq!(group[0]["callId"], result["callId"]);
    assert_eq!(group[3]["outcome"], result["outcome"]);
    let changed = c.invoke(
        "native/assign",
        json!({"issues":[{"id":"first"}]}),
        "assign-both",
    );
    assert_eq!(changed.send().await.unwrap().status(), 409);
    assert_eq!(feed, c.events().await);
    let args = json!({"issue":{"id":"first"}});
    let failure = document(editor.invoke("issue/claim", args.clone(), "taken"), 409).await;
    assert_eq!(failure["outcome"]["kind"], "failure");
    assert_eq!(
        failure,
        document(editor.invoke("issue/claim", args.clone(), "taken"), 409).await
    );
    assert_eq!(c.events().await.len(), feed.len() + 2);
    let release = document(c.invoke("issue/unclaim", args.clone(), "drop"), 200).await;
    assert!(release["outcome"]["value"]["body"]["assignee"].is_null());
    let race = |u: &Consumer, key: &str| u.invoke("issue/claim", args.clone(), key);
    let (left, right) = tokio::join!(race(c, "claim-a").send(), race(editor, "claim-b").send());
    let mut status = [
        left.unwrap().status().as_u16(),
        right.unwrap().status().as_u16(),
    ];
    status.sort();
    assert_eq!(status, [200, 409]);
    for op in ["close", "reopen"] {
        let mut command = args.clone();
        if op == "close" {
            command["force"] = json!(true);
        }
        let reply = document(c.invoke(&format!("issue/{op}"), command, op), 200).await;
        assert_eq!(reply["outcome"]["value"], c.show("first").await);
    }
    let malformed = json!({"type":"operation","body":{"implementation":"always-faults"}});
    document(c.write("faulting", &malformed), 200).await;
    let response = document(
        c.send("POST", "faulting/-/call")
            .json(&json!({"arguments":{},"idempotencyKey":"broken"})),
        503,
    )
    .await;
    assert_eq!(response["outcome"]["kind"], "fault");
    let problem = &response["outcome"]["problem"];
    assert_eq!(problem["code"], "temporarily-unavailable");
    assert_eq!(problem["status"], 503);
    assert_eq!(problem["retry"], "after-delay");
}
async fn transfer(c: &Consumer, target: &Consumer) -> String {
    let current = c.lines("-/export").await;
    assert_eq!(current[0]["kind"], "export-begin");
    assert_eq!(current.last().unwrap()["count"], current.len() - 2);
    let rows = c.lines("-/export?revisions=true").await;
    assert!(rows.len() > current.len());
    let data = rows.iter().map(|r| format!("{r}\n")).collect::<String>();
    let path = "-/import?strategy=history-restore&importId=restore";
    drop(exchange(target.import(path, &data), 200).await);
    let retry = document(target.import(path, &data), 200).await;
    assert!(
        retry["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v["kind"] == "deduped"),
        "{retry}"
    );
    assert_eq!(
        target.show("first").await["id"],
        c.show("first").await["id"]
    );
    let mut altered = rows;
    altered[1]["body"]["title"] = json!("tamper");
    let changed = altered.iter().map(|r| format!("{r}\n")).collect::<String>();
    let mismatch = document(target.import(path, &changed), 200).await;
    assert_eq!(mismatch["results"][0]["kind"], "deduped");
    assert_eq!(
        target.show("first").await["id"],
        c.show("first").await["id"]
    );
    assert!(
        target
            .import("-/import?importId=restore", &changed)
            .send()
            .await
            .unwrap()
            .status()
            .is_client_error()
    );
    let body = transfer_frame();
    let accepted = document(target.import("-/import?importId=copy", &body), 200).await;
    assert_eq!(accepted["tallies"]["imported"], 2, "{accepted}");
    data
}
fn transfer_frame() -> String {
    frame(&[
        json!({"id":{"id":"extra-a"},"type":"issue","body":{"title":"from-a"}}),
        json!({"id":{"id":"extra-b"},"type":"issue","body":{"title":"from-b"}}),
    ])
}
pub struct State {
    pin: Json,
    data: String,
    events: Vec<Json>,
}
pub async fn lifecycle(
    c: &Consumer,
    editor: &Consumer,
    reader: &Consumer,
    outside: &Consumer,
    target: &Consumer,
) -> State {
    discovery(c).await;
    let seed = || c.create("create-one", &issue("lost"));
    drop(exchange(seed(), 201).await);
    let pin = document(seed(), 201).await;
    assert_eq!(
        c.show(pin["id"].as_str().unwrap()).await["body"]["title"],
        "lost"
    );
    assert_eq!(
        document(c.create("create-one", &issue("mismatch")), 201).await,
        pin
    );
    document(c.write("first", &issue("one")), 200).await;
    document(editor.write("second", &issue("two")), 200).await;
    let mut link = json!({"type":BLOCKS,"body":{"source":{"id":"first"},"target":{"id":"second"}}});
    document(editor.write("edge", &link), 200).await;
    let ready = document(reader.invoke("issue/ready", json!({}), "frontier"), 200).await;
    let rows = ready["outcome"]["value"].as_array().unwrap();
    assert!(
        rows.iter().any(|r| r["id"]["id"] == "second")
            && !rows.iter().any(|r| r["id"]["id"] == "first")
    );
    let first = c.show("first").await;
    let rev = first["id"]["rev"].as_str().unwrap();
    document(
        editor
            .write("first", &issue("edited"))
            .header("if-match", format!("\"{rev}\"")),
        200,
    )
    .await;
    exchange(
        c.write("first", &issue("stale"))
            .header("if-match", format!("\"{rev}\"")),
        412,
    )
    .await;
    assert_eq!(c.show(&format!("first?revision={rev}")).await, first);
    assert_eq!(
        c.show("first/-/revisions").await["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let page = c.show("-/enumerate?limit=1").await;
    let cursor = page["cursor"].as_str().unwrap();
    document(c.write("later", &issue("after cut")), 200).await;
    let next = document(c.read("-/enumerate").query(&[("after", cursor)]), 200).await;
    assert!(
        next["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["id"]["id"] != "later")
    );
    exchange(editor.read("-/enumerate").query(&[("after", cursor)]), 400).await;
    exchange(
        c.read("-/enumerate")
            .query(&[("after", format!("{cursor}x"))]),
        400,
    )
    .await;
    rejection(c, reader, outside).await;
    stored_contract(c, editor).await;
    issue_transitions(c, editor).await;
    streaming(c).await;
    calls(c, editor).await;
    link["body"]["target"] = json!({"id":"later"});
    document(c.write("edge", &link), 200).await;
    exchange(c.send("DELETE", "later"), 409).await;
    document(c.send("DELETE", "later?cascade=true"), 200).await;
    exchange(c.read("edge"), 410).await;
    let data = transfer(c, target).await;
    State {
        pin,
        data,
        events: c.events().await,
    }
}
pub async fn recover(c: &Consumer, target: &Consumer, state: State) {
    assert_eq!(
        document(c.create("create-one", &issue("lost")), 201).await,
        state.pin
    );
    let retried = document(c.invoke("native/assign", batch(), "assign-both"), 200).await;
    assert_eq!(retried["outcome"]["value"][0]["body"]["assignee"], "owner");
    assert_eq!(state.events, c.events().await);
    let ack = document(
        target.import(
            "-/import?strategy=history-restore&importId=restore",
            &state.data,
        ),
        200,
    )
    .await;
    assert!(
        ack["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["kind"] == "deduped")
    );
}
