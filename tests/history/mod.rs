use super::*;
use reqwest::header::HeaderMap;

const LINES: &str = "application/jsonl";
const INSTALLED: &[&str] = &[
    "sys/packages/stdlib/reflect",
    "sys/packages/stdlib/query",
    "sys/packages/issue/ready",
    "sys/packages/issue/claim",
    "sys/packages/issue/unclaim",
    "sys/packages/issue/close",
    "sys/packages/issue/reopen",
    "sys/packages/native/assign",
];
fn encode(items: &[Value]) -> String {
    items.iter().map(|v| format!("{v}\n")).collect()
}
fn frame(records: &[Value]) -> String {
    let mut lines = vec![
        json!({"kind":"export-begin","scope":"https://archive.example.invalid/scopes/a/","cursor":"opaque"}),
    ];
    lines.extend_from_slice(records);
    lines.push(json!({"kind":"export-end","count":records.len()}));
    encode(&lines)
}
fn line(id: &str) -> Value {
    json!({"id":{"id":id},"type":"Issue","body":{"title":id,"status":"open"}})
}
async fn stream(req: RequestBuilder) -> (HeaderMap, Vec<Value>) {
    let out = sent(req.header("accept", LINES), 200).await;
    assert_eq!(out.headers()["content-type"], LINES);
    let headers = out.headers().clone();
    let raw = out.bytes().await.unwrap();
    assert_eq!(headers["content-length"], raw.len().to_string());
    assert!(raw.is_empty() || raw.ends_with(b"\n"));
    (
        headers,
        std::str::from_utf8(&raw)
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect(),
    )
}
fn upload(f: &Fixture, scope: &str, query: &str, rows: &[Value]) -> RequestBuilder {
    f.http("POST", scope, &format!("-/import{query}"), "owner")
        .header("content-type", LINES)
        .body(encode(rows))
}
fn keys(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"]["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn stable_selection_expiry_and_scope_binding() {
    let mut f = Fixture::start().await;
    let filter = json!([{"kind":"compare","field":["body","amount"],"op":"gt","value":1},{"kind":"not","condition":{"kind":"has","field":["body","blocked"]}}]);
    let sort =
        json!([{"field":["body","amount"],"direction":"desc"},{"field":["id"],"direction":"asc"}]);
    for (key, value) in [("c", 10), ("a", 2), ("b", 10), ("d", 3)] {
        f.put(key, json!({"amount":value})).await;
    }
    let seed = |f: &Fixture| {
        f.request("GET", "-/enumerate?limit=1")
            .query(&[("where", filter.to_string()), ("sort", sort.to_string())])
    };
    let first = sent(seed(&f), 200).await;
    assert_eq!(first.headers()["cache-control"], "no-store");
    let start = first.json::<Value>().await.unwrap();
    assert_eq!(keys(&start), ["b"]);
    let token = start["cursor"].as_str().unwrap();
    f.put("c", json!({"amount":999})).await;
    f.put("e", json!({"amount":8})).await;
    let old = f.get("d").await;
    success(f.request("DELETE", "d"), 200).await;
    let path = format!("-/enumerate?after={token}&limit=2");
    let page = success(f.request("GET", &path), 200).await;
    assert_eq!(keys(&page), ["c", "d"]);
    assert_eq!(page["items"][0]["body"]["amount"], 10);
    assert_eq!(page["items"][1], old);
    f.restart().await;
    assert_eq!(success(f.request("GET", &path), 200).await, page);
    let last = success(
        f.request("GET", "-/enumerate")
            .query(&[("after", &page["cursor"])]),
        200,
    )
    .await;
    assert_eq!(keys(&last), ["a"]);
    assert!(last.get("cursor").is_none());
    for (scope, actor) in [(&f.main.address, "editor"), (&f.other.address, "owner")] {
        problem(f.http("GET", scope, &path, actor), 400, "invalid-parameter").await;
    }
    for suffix in ["&sort=[]", "&where=[]", "&select=%7B%7D", "Z"] {
        problem(
            f.request("GET", &format!("{path}{suffix}")),
            400,
            "invalid-parameter",
        )
        .await;
    }
    for path in ["-/export", "c/-/revisions"] {
        problem(
            f.request("GET", path).query(&[("after", token)]),
            400,
            "invalid-parameter",
        )
        .await;
    }
    for path in [
        "-/enumerate?limit=0",
        "-/enumerate?after=garbage",
        "-/enumerate?sort=[1]",
        "-/enumerate?where=[]&sort=%7B%7D",
        "-/enumerate?select=%7B%7D",
        "c/-/revisions?limit=-3",
        "-/export?revisions=true&where=[]",
        "-/export?select=id",
    ] {
        problem(f.request("GET", path), 400, "invalid-parameter").await;
    }
    let pages = success(f.request("GET", "c/-/revisions?limit=1"), 200).await;
    let pin = pages["cursor"].as_str().unwrap();
    f.put("c", json!({"amount":12})).await;
    let old = success(f.request("GET", &format!("c/-/revisions?after={pin}")), 200).await;
    assert_eq!(old["items"][0]["body"]["amount"], 999);
    assert!(old.get("cursor").is_none());
    let values = success(f.request("GET", "-/enumerate?limit=10000"), 200).await;
    let mut expected = vec!["a", "b", "c", "e", "sys/capabilities"];
    expected.extend(INSTALLED);
    assert_eq!(keys(&values), expected);
    f.close().await;
}

// Separate exports have separate resume positions. The scope, cut, records,
// revision order, provenance and totals must still match exactly.
fn same_snapshot(expected: &[Value], observed: &[Value]) -> bool {
    let (Some((a, old)), Some((b, new))) = (expected.split_first(), observed.split_first()) else {
        return false;
    };
    if a["kind"] != "export-begin" || !a["cursor"].is_string() || !b["cursor"].is_string() {
        return false;
    }
    let mut header = b.clone();
    header["cursor"] = a["cursor"].clone();
    header == *a && old == new
}

#[test]
fn export_comparison_requires_exact_content_and_total() {
    let expected = vec![
        json!({"kind":"export-begin","scope":"https://example.invalid/","cursor":"one","changeOrdinal":1}),
        line("task"),
        json!({"kind":"export-end","count":1}),
    ];
    let mut repeated = expected.clone();
    repeated[0]["cursor"] = json!("two");
    assert!(same_snapshot(&expected, &repeated));
    repeated[1]["body"]["title"] = json!("new edition");
    assert!(!same_snapshot(&expected, &repeated));
    repeated[1] = expected[1].clone();
    assert!(same_snapshot(&expected, &repeated));
    repeated[2]["count"] = json!(2);
    assert!(!same_snapshot(&expected, &repeated));
    repeated[2] = expected[2].clone();
    repeated[0]["changeOrdinal"] = json!(2);
    assert!(!same_snapshot(&expected, &repeated));
    repeated[0] = expected[0].clone();
    repeated.insert(1, line("additional"));
    assert!(!same_snapshot(&expected, &repeated));
}

#[tokio::test]
async fn reader_and_writer_follow_the_grant_of_each_scope() {
    let f = Fixture::start().await;
    let issue = "work";
    let shared = &f.main.address;
    let separate = &f.other.address;
    let base = json!({"title":"Planning","status":"open"});
    let first = f.put(issue, base.clone()).await;
    let local = f.get(issue).await;
    let separate_body = json!({"title":"Maintenance","status":"open"});
    success(
        f.http("PUT", separate, issue, "owner")
            .json(&json!({"type":"Issue","body":separate_body})),
        200,
    )
    .await;
    let neighbor = success(f.http("GET", separate, issue, "owner"), 200).await;
    assert_eq!(neighbor["body"], separate_body);
    let archive = "-/export?revisions=true";
    let (_, independent) = stream(f.http("GET", separate, archive, "owner")).await;
    let (_, baseline) = stream(f.http("GET", shared, archive, "owner")).await;
    for actor in ["observer", "editor"] {
        let authorized = success(f.http("GET", shared, issue, actor), 200).await;
        assert!(authorized == local);
        problem(
            f.http("GET", separate, issue, actor),
            404,
            "resource-not-found",
        )
        .await;
    }
    let update = json!({"type":"Issue","body":{"title":"In review","status":"open"}});
    problem(
        f.http("PUT", shared, issue, "observer").json(&update),
        403,
        "forbidden",
    )
    .await;
    let (_, unchanged) = stream(f.http("GET", shared, archive, "owner")).await;
    assert!(same_snapshot(&baseline, &unchanged));
    let change = success(f.http("PUT", shared, issue, "editor").json(&update), 200).await;
    assert_ne!(change["rev"], first);
    let visible = success(f.http("GET", shared, issue, "observer"), 200).await;
    assert_eq!(visible["id"]["rev"], change["rev"]);
    assert_eq!(visible["body"], update["body"]);
    let prior = success(
        f.http(
            "GET",
            shared,
            &format!("{issue}?revision={first}"),
            "observer",
        ),
        200,
    )
    .await;
    assert!(prior == local);
    let (_, still_independent) = stream(f.http("GET", separate, archive, "owner")).await;
    assert!(same_snapshot(&independent, &still_independent));
    assert!(success(f.http("GET", separate, issue, "owner"), 200).await == neighbor);
    f.close().await;
}

#[tokio::test]
async fn history_survives_editor_rotation_and_neighbor_updates() {
    let mut f = Fixture::start().await;
    let local = "task";
    let here = f.main.address.clone();
    let there = f.other.address.clone();
    let original = f
        .put(local, json!({"title":"First edition","status":"open"}))
        .await;
    let updated = f
        .put(local, json!({"title":"Current edition","status":"open"}))
        .await;
    let first = json!({"type":"Issue","body":{"title":"Adjacent edition","status":"open"}});
    success(f.http("PUT", &there, local, "owner").json(&first), 200).await;
    let current = f.get(local).await;
    assert_eq!(current["id"]["rev"], updated);
    let revision = format!("{local}?revision={original}");
    let historical = success(f.http("GET", &here, &revision, "observer"), 200).await;
    assert_eq!(historical["body"]["title"], "First edition");
    let (_, history) = stream(f.http("GET", &here, "-/export?revisions=true", "owner")).await;
    let (_, events) = stream(f.http("GET", &here, "-/changes", "owner")).await;
    let before = f.counts().await;
    // Discovery is static. Rights are evaluated when the provider serves the edit.
    let capabilities = success(f.http("GET", &here, "sys/capabilities", "editor"), 200).await;
    assert!(capabilities["body"]["core"]["put"].is_object());
    // A normal editor saves an update before an operator rotates credentials.
    let issue = json!({"type":"Issue","body":{"title":"Scheduled edit","status":"open"}});
    let queued = f.http("PUT", &here, local, "editor").json(&issue);
    f.credentials
        .insert("editor".into(), Uuid::new_v4().to_string());
    f.restart().await;
    let fresh = success(f.http("GET", &here, "sys/capabilities", ""), 200).await;
    assert!(fresh == capabilities);
    let adjacent = json!({"type":"Issue","body":{"title":"Adjacent update","status":"open"}});
    let (expired, readonly, commit) = tokio::join!(
        problem(queued, 401, "unauthenticated"),
        problem(
            f.http("PUT", &here, local, "observer").json(&issue),
            403,
            "forbidden"
        ),
        success(f.http("PUT", &there, local, "owner").json(&adjacent), 200)
    );
    assert_eq!(expired["retry"], "never");
    assert_eq!(readonly["retry"], "never");
    let adjacent_head = success(f.http("GET", &there, local, "owner"), 200).await;
    assert_eq!(adjacent_head["id"]["rev"], commit["rev"]);
    assert_eq!(adjacent_head["body"], adjacent["body"]);
    assert!(f.get(local).await == current);
    let (_, restored) = stream(f.http("GET", &here, "-/export?revisions=true", "owner")).await;
    assert!(same_snapshot(&history, &restored));
    assert!(events == stream(f.http("GET", &here, "-/changes", "owner")).await.1);
    assert_eq!(f.counts().await, before);
    let committed = success(f.http("PUT", &here, local, "editor").json(&issue), 200).await;
    assert_ne!(committed["rev"], updated);
    assert_eq!(f.get(local).await["body"], issue["body"]);
    assert_eq!(
        success(f.http("GET", &here, &revision, "observer"), 200).await,
        historical
    );
    assert_eq!(
        success(f.http("GET", &there, local, "owner"), 200).await,
        adjacent_head
    );
    f.close().await;
}

#[tokio::test]
async fn bounded_cut_feed_and_history_transfer() {
    let mut f = Fixture::start().await;
    let key = "task";
    let first = f.put(key, json!({"title":"a"})).await;
    f.put(key, json!({"title":"b"})).await;
    f.put("other", json!({"title":"z"})).await;
    let (header, mut lines) = stream(f.request("GET", "-/export?revisions=true&limit=1")).await;
    let token = header["bdp-cursor"].to_str().unwrap();
    assert_eq!(lines[0]["changeOrdinal"], 3);
    assert_eq!(lines.len(), 2);
    let token_path = format!("-/export?after={token}");
    let erased = success(f.request("DELETE", key), 200).await;
    f.restart().await;
    let (h, rest) = stream(f.request("GET", &token_path)).await;
    assert!(!h.contains_key("bdp-cursor"));
    assert_eq!(rest.last().unwrap()["count"], 3);
    assert!(!rest.iter().any(|row| row["retired"] == true));
    lines.extend(rest);
    let (h, events) = stream(f.request("GET", "-/changes?after=3")).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["kind"], "deleted");
    assert_eq!(events[0]["subject"]["rev"], erased["rev"]);
    assert_eq!(events[0]["ordinal"], 4);
    assert_eq!(h["vary"], "Accept");
    assert_eq!(h["cache-control"], "no-store");
    assert!(
        stream(f.request("GET", "-/changes?after=4"))
            .await
            .1
            .is_empty()
    );
    problem(
        f.request("GET", "-/changes")
            .header("accept", "text/event-stream"),
        406,
        "not-acceptable",
    )
    .await;
    let address = f.other.address.clone();
    let (h, mut all) = stream(f.request("GET", "-/export?revisions=true")).await;
    assert!(!h.contains_key("bdp-cursor"));
    let ack = success(upload(&f, &address, "?strategy=history-restore", &all), 200).await;
    assert_eq!(ack["complete"], true);
    assert_eq!(ack["tallies"]["imported"], 4, "{ack}");
    assert_eq!(ack["acceptedThrough"], 6);
    f.restart().await;
    let seq = success(f.http("GET", &address, "task/-/revisions", "owner"), 200).await;
    for row in &mut all[1..5] {
        row["provenance"]["inception"] = json!("import");
    }
    assert_eq!(seq["items"], json!([all[1], all[2], all[4]]));
    let restored = success(
        f.http("GET", &address, &format!("task?revision={first}"), "owner"),
        200,
    )
    .await;
    assert_eq!(restored, all[1]);
    problem(
        f.http("GET", &address, key, "owner"),
        410,
        "resource-erased",
    )
    .await;
    let (_, changes) = stream(f.http("GET", &address, "-/changes", "owner")).await;
    assert_eq!(changes.len(), 4);
    assert_eq!(changes[1]["content"]["representation"], all[2]);
    assert_eq!(changes[3]["provenance"], all[4]["provenance"]);
    let (_, copied) = stream(f.http("GET", &address, "-/export?revisions=true", "owner")).await;
    assert_eq!(&copied[1..5], &all[1..5]);
    f.close().await;
}
#[tokio::test]
async fn import_preflight_acl_strategies_and_ordinal_resume() {
    let mut f = Fixture::start().await;
    let dst = f.main.address.clone();
    let rows = [line("hello"), line("present")];
    let raw = frame(&rows);
    let batch: Vec<Value> = raw
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    let post = |f: &Fixture| f.request("POST", "-/import").header("content-type", LINES);
    for path in [&f.private, &dst] {
        problem(
            f.http("POST", path, "-/import", "observer")
                .header("content-type", LINES)
                .body(raw.clone()),
            if path == &dst { 403 } else { 405 },
            if path == &dst {
                "forbidden"
            } else {
                "capability-not-supported"
            },
        )
        .await;
    }
    problem(
        f.http("POST", &dst, "-/import", "")
            .header("content-type", LINES)
            .body(raw.clone()),
        401,
        "unauthenticated",
    )
    .await;
    for id in [
        "sys/hidden",
        "%73ys/aliases/x",
        "a/../sys",
        "sys%2Ftrick",
        "bdp/state",
    ] {
        sent(post(&f).body(frame(&[line("first"), line(id)])), 400).await;
    }
    let mut wrong = batch.clone();
    wrong[2]["id"]["scope"] = json!(f.private);
    sent(upload(&f, &dst, "", &wrong), 400).await;
    let mut protected = batch.clone();
    protected[2]["type"] = json!("capabilities");
    sent(upload(&f, &dst, "", &protected), 400).await;
    let mut projected = batch.clone();
    projected[0]["projected"] = json!(true);
    sent(upload(&f, &dst, "", &projected), 400).await;
    let mut wrong = batch.clone();
    wrong[3]["count"] = json!(4);
    for body in [
        encode(&batch[..3]),
        encode(&wrong),
        format!("{raw}{raw}"),
        format!("{raw}{{"),
        "{\"kind\":\"export-end\",\"count\":0}\n".to_owned(),
        String::new(),
    ] {
        sent(post(&f).body(body), 400).await;
    }
    for suffix in [
        "?idRoot=sys",
        "?idRoot=..",
        "?strategy=bad",
        "?url=https://example.invalid",
        "?fromOrdinal=3",
        "?importId=missing&fromOrdinal=2",
        "?importId=dry&dryRun=true",
    ] {
        sent(upload(&f, &dst, suffix, &batch), 400).await;
    }
    for header in [None, Some("text/plain"), Some("application/json")] {
        let req = f.request("POST", "-/import").body(raw.clone());
        let req = if let Some(h) = header {
            req.header("content-type", h)
        } else {
            req
        };
        problem(req, 415, "unsupported-media-type").await;
    }
    let dry = success(upload(&f, &dst, "?dryRun=true", &batch), 200).await;
    assert_eq!(dry["complete"], true);
    assert_eq!(dry["tallies"]["imported"], 2);
    assert_eq!(f.counts().await, [0; 5]);
    let mut filtered = batch.clone();
    filtered[0]["filtered"] = json!(true);
    let first = success(
        upload(&f, &dst, "?importId=copy&idRoot=dest", &filtered[..2]),
        200,
    )
    .await;
    assert_eq!(first["acceptedThrough"], 2);
    assert!(first.get("complete").is_none());
    assert_eq!(f.get("dest/hello").await["body"], rows[0]["body"]);
    sent(
        upload(&f, &dst, "?importId=copy&fromOrdinal=3", &filtered[2..]),
        400,
    )
    .await;
    sent(
        upload(
            &f,
            &dst,
            "?importId=copy&fromOrdinal=3&idRoot=sys",
            &filtered[2..],
        ),
        400,
    )
    .await;
    sent(
        upload(
            &f,
            &dst,
            "?importId=copy&fromOrdinal=3&idRoot=dest",
            &[line("sys/no")],
        ),
        400,
    )
    .await;
    f.restart().await;
    let mut retry = filtered.clone();
    retry[1] = line("ignored");
    let ack = success(upload(&f, &dst, "?importId=copy&idRoot=dest", &retry), 200).await;
    assert_eq!(ack["complete"], true);
    assert_eq!(ack["tallies"]["imported"], 2);
    assert_eq!(ack["results"][1]["kind"], "deduped");
    problem(f.request("GET", "dest/ignored"), 404, "resource-not-found").await;
    let counts = f.counts().await;
    let again = success(upload(&f, &dst, "?importId=copy&idRoot=dest", &retry), 200).await;
    assert_eq!(again["tallies"], ack["tallies"]);
    assert_eq!(again["results"][3]["kind"], "deduped");
    assert_eq!(f.counts().await, counts);
    success(f.request("DELETE", "dest/hello"), 200).await;
    let more = frame(&[line("hello"), line("new"), line("present")]);
    let mixed = success(
        f.request("POST", "-/import?idRoot=dest")
            .header("content-type", LINES)
            .body(more),
        200,
    )
    .await;
    assert_eq!(
        mixed["tallies"]["conflicts"].as_array().unwrap().len(),
        2,
        "{mixed}"
    );
    assert_eq!(mixed["results"][1]["kind"], "conflicted");
    assert_eq!(mixed["results"][2]["kind"], "accepted");
    assert_eq!(mixed["results"][3]["ordinal"], 4);
    let dedup = success(upload(&f, &dst, "?idRoot=dest&dedup=true", &filtered), 200).await;
    assert_eq!(dedup["tallies"]["skipped"], 2);
    assert_eq!(f.get("dest/new").await["body"]["title"], "new");
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bounded_pages_and_reconnect_to_retained_tail() {
    let mut f = Fixture::configured(ScopePolicy {
        snapshots: Some(2),
        retention: Some(2),
        ..Default::default()
    })
    .await;
    for name in ["a", "b", "c"] {
        f.put(name, json!({"label":name})).await;
    }
    let initial = success(f.request("GET", "-/enumerate?limit=1"), 200).await;
    let token = initial["cursor"].as_str().unwrap();
    let follow = format!("-/enumerate?after={token}");
    let (_, part) = stream(f.request("GET", "-/export?limit=1")).await;
    let cut = part[0]["changeOrdinal"].as_u64().unwrap();
    assert_eq!(
        keys(&success(f.request("GET", &follow), 200).await),
        [vec!["b", "c", "sys/capabilities"], INSTALLED.to_vec()].concat()
    );
    let (head, _) = tokio::join!(
        f.put("next", json!({"seq":1})),
        success(f.request("GET", "-/enumerate?limit=1"), 200)
    );
    let advanced = f.put("next", json!({"seq":2})).await;
    assert_ne!(head, advanced);
    problem(f.request("GET", &follow), 410, "cursor-expired").await;
    problem(
        f.request("GET", &format!("{follow}&sort=[]")),
        400,
        "invalid-parameter",
    )
    .await;
    let mut tmp = token.to_owned();
    tmp.push('x');
    problem(
        f.request("GET", &format!("-/enumerate?after={tmp}")),
        400,
        "invalid-parameter",
    )
    .await;
    let mut all = vec![];
    for ordinal in cut..cut + 2 {
        let (_, single) =
            stream(f.request("GET", &format!("-/changes?after={ordinal}&limit=1"))).await;
        assert_eq!(single.len(), 1);
        assert_eq!(single[0]["ordinal"], ordinal + 1);
        all.extend(single);
    }
    f.restart().await;
    assert_eq!(stream(f.request("GET", "-/changes")).await.1, all);
    assert_eq!(all[0]["subject"]["rev"], head);
    assert_eq!(all[1]["subject"]["rev"], advanced);
    success(f.request("DELETE", "next"), 200).await;
    problem(
        f.request("GET", &format!("-/changes?after={cut}")),
        410,
        "cursor-expired",
    )
    .await;
    for raw in [
        "limit=0",
        "limit=NaN",
        "after=+2",
        "after=abc",
        "after=-1",
        "after=12&after=2",
        "after=9999",
    ] {
        problem(
            f.request("GET", &format!("-/changes?{raw}")),
            400,
            "invalid-parameter",
        )
        .await;
    }
    let (_, retained) = stream(f.request("GET", "-/changes")).await;
    assert_eq!(retained.len(), 2);
    assert_eq!(retained[0], all[1]);
    assert_eq!(retained[1]["kind"], "deleted");
    let (_, new_cut) = stream(f.request("GET", "-/export")).await;
    assert_eq!(new_cut[0]["changeOrdinal"], 6);
    assert_eq!(new_cut.last().unwrap()["count"], 3);
    let (_, full) = stream(f.request("GET", "-/export?revisions=true")).await;
    assert_eq!(full.last().unwrap()["count"], 6);
    assert_eq!(full[6]["retired"], true);
    f.close().await;
}

#[tokio::test]
async fn exact_filters_current_remap_and_endpoint_lineage() {
    let f = Fixture::start().await;
    let huge = "987654321987654321987654321987654321987654321987654321234";
    for (name, value) in [
        ("k", "2"),
        ("j", "10"),
        ("n", huge),
        ("l", "false"),
        ("m", "null"),
        ("o", "\"10\""),
        ("p", "[1,2]"),
    ] {
        let raw = format!(
            r#"{{"type":"task","body":{{"score":{value},"title":"δelta","tags":["big",1.500]}}}}"#
        );
        success(
            f.request("PUT", name)
                .header("content-type", "application/json")
                .body(raw),
            200,
        )
        .await;
    }
    let walk = |filter: Value| {
        f.request("GET", "-/enumerate").query(&[
            ("where", filter.to_string()),
            ("sort", json!([{"field":["body","score"]}]).to_string()),
        ])
    };
    let mut cond = json!([{"kind":"compare","field":["type"],"op":"eq","value":"task"},{"kind":"contains","field":["body","tags"],"value":1.5},{"kind":"matches","field":["body","title"],"using":"regex","pattern":"^δ"}]);
    assert_eq!(
        keys(&success(walk(cond.clone()), 200).await),
        ["p", "m", "l", "k", "j", "n", "o"]
    );
    cond.as_array_mut()
        .unwrap()
        .push(json!({"kind":"compare","field":["body","score"],"op":"gt","value":2}));
    assert_eq!(keys(&success(walk(cond.clone()), 200).await), ["j", "n"]);
    let (_, subset) = stream(
        f.request("GET", "-/export")
            .query(&[("where", cond.to_string())]),
    )
    .await;
    assert_eq!(subset[0]["filtered"], true);
    assert_eq!(subset[3]["count"], 2);
    let address = &f.other.address;
    let payload = upload(&f, address, "?idRoot=archive", &subset);
    let report = success(payload, 200).await;
    assert_eq!(report["tallies"]["imported"], 2);
    let exposed = success(f.http("GET", address, "archive/n", "owner"), 200).await;
    assert_eq!(exposed["body"]["score"].to_string(), huge);
    assert_eq!(exposed["provenance"]["inception"], "import");
    assert_ne!(exposed["id"]["rev"], subset[2]["id"]["rev"]);
    let before = f.counts().await;
    for bad in [
        json!([{"kind":"has","field":["unknown"]}]),
        json!([{"kind":"compare","field":[],"op":"le","value":1}]),
        json!([{"kind":"nope"}]),
        json!([{"kind":"compare","field":["body"],"op":"in","value":2}]),
    ] {
        problem(walk(bad), 400, "invalid-parameter").await;
    }
    assert_eq!(f.counts().await, before);
    let definition = "dependency/ready-affecting/hard-blocking/blocks";
    let relation = json!({"type":definition,"body":{"source":{"id":"j","scope":f.main.address},"target":{"id":"k"}}});
    success(f.request("PUT", "link").json(&relation), 200).await;
    success(
        f.request("DELETE", "j?cascade=true")
            .header("bdp-cause", "batch-cause"),
        200,
    )
    .await;
    let changes = stream(f.request("GET", "-/changes?after=8")).await.1;
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0]["transaction"], changes[1]["transaction"]);
    assert_eq!(changes[0]["cause"], "batch-cause");
    assert_eq!(changes[0]["ordinal"], 9);
    assert_eq!(changes[1]["ordinal"], 10);
    let (_, backup) = stream(f.request("GET", "-/export?revisions=true")).await;
    let ack = success(
        upload(
            &f,
            address,
            "?strategy=history-restore&idRoot=backup",
            &backup,
        ),
        200,
    )
    .await;
    assert_eq!(ack["tallies"]["imported"], 10, "{ack}");
    let changes = stream(f.http("GET", address, "-/changes?after=10", "owner"))
        .await
        .1;
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0]["transaction"], changes[1]["transaction"]);
    assert_eq!(changes[1]["cause"], "batch-cause");
    let link = success(
        f.http("GET", address, "backup/link/-/revisions", "owner"),
        200,
    )
    .await;
    assert_eq!(
        link["items"][0]["body"]["source"],
        json!({"scope":address,"id":"backup/j"})
    );
    assert_eq!(link["items"][0]["body"]["target"]["id"], "backup/k");
    assert_eq!(link["items"][1]["retired"], true);
    let neg = success(
        f.http("GET", &f.restricted.address, "sys/capabilities", ""),
        200,
    )
    .await;
    assert_eq!(neg["body"]["core"]["import"]["historyRestore"], false);
    sent(
        upload(
            &f,
            &f.restricted.address,
            "?strategy=history-restore",
            &backup,
        ),
        400,
    )
    .await;
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_retry_crash_and_concurrent_prefixes() {
    let mut f = Fixture::start().await;
    let mut records = vec![
        json!({"kind":"export-begin","scope":"https://fixture.example.invalid/","cursor":"seed"}),
    ];
    for n in 0..131 {
        records.push(line(&format!("chunk-{n:03}")));
    }
    records.push(json!({"kind":"export-end","count":131}));
    let dst = f.main.address.clone();
    let q = "?importId=bulk-set";
    let req = || upload(&f, &dst, q, &records);
    let (a, b) = tokio::join!(success(req(), 200), success(req(), 200));
    let (first, last) = if a["complete"] == true {
        (b, a)
    } else {
        (a, b)
    };
    assert_eq!(first["acceptedThrough"], 128);
    assert_eq!(first["credit"], 128);
    assert!(first.get("complete").is_none());
    assert_eq!(first["results"][128], "deferred");
    assert_eq!(last["acceptedThrough"], 133);
    assert!(last["complete"] == true);
    assert_eq!(last["tallies"]["imported"], 131);
    assert_eq!(last["results"][127]["kind"], "deduped");
    assert_eq!(f.counts().await, [131, 131, 131, 2, 131]);
    let old = f.get("chunk-130").await;
    let lines = encode(&records[128..]);
    let receipt = success(
        f.request("POST", "-/import?importId=bulk-set&fromOrdinal=129")
            .header("content-type", LINES)
            .body(lines),
        200,
    )
    .await;
    assert_eq!(receipt["acceptedThrough"], 133);
    assert!(
        receipt["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["kind"] == "deduped")
    );
    assert_eq!(f.get("chunk-130").await, old);
    // Confirm durability through a separate login before dropping the response.
    let payload = frame(&[line("after-crash")]);
    let prefix = dst.strip_prefix(&f.origin).unwrap();
    let mut socket = TcpStream::connect(f.addr).await.unwrap();
    let request = format!(
        "POST {prefix}-/import?importId=unread HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/jsonl\r\nContent-Length: {}\r\n\r\n{payload}",
        f.addr,
        f.credentials["owner"],
        payload.len()
    );
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut db = f.db().await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ready: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT FROM bpim_wire.heads WHERE scope=$1 AND id='after-crash')",
            )
            .bind(f.main.scope)
            .fetch_one(&mut db)
            .await
            .unwrap();
            if ready {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(socket);
    f.restart().await;
    let replay = success(
        f.request("POST", "-/import?importId=unread")
            .header("content-type", LINES)
            .body(payload),
        200,
    )
    .await;
    assert_eq!(replay["complete"], true);
    assert_eq!(replay["results"][1]["kind"], "deduped");
    assert_eq!(f.counts().await, [132, 132, 132, 3, 132]);
    // A committed prefix may be re-offered, but deferred identities are
    // preflighted and cannot gain privileges through a later chunk.
    let mut nacked = records.clone();
    nacked[130]["id"]["id"] = json!("sys/capabilities");
    sent(upload(&f, &dst, "?importId=refused", &nacked), 400).await;
    assert_eq!(f.counts().await, [132, 132, 132, 3, 132]);
    let (head, mut backup) = stream(f.request("GET", "-/export?limit=2")).await;
    let mut token = head["bdp-cursor"].to_str().unwrap().to_string();
    success(f.request("DELETE", "chunk-130"), 200).await;
    f.put("later", json!({"value":1})).await;
    loop {
        let (headers, rest) =
            stream(f.request("GET", &format!("-/export?limit=21&after={token}"))).await;
        assert!(!rest.iter().any(|r| r["kind"] == "export-begin"));
        backup.extend(rest);
        let Some(next) = headers.get("bdp-cursor") else {
            break;
        };
        token = next.to_str().unwrap().to_owned();
    }
    assert_eq!(backup[0]["changeOrdinal"], 132);
    assert_eq!(backup.last().unwrap()["count"], 132);
    assert!(backup.contains(&old));
    assert!(!backup.iter().any(|r| r["id"]["id"] == "later"));
    let fresh = f.other.address.clone();
    let ack = success(upload(&f, &fresh, "?importId=window", &backup), 200).await;
    let accepted = ack["acceptedThrough"].as_u64().unwrap() as usize;
    let done = success(
        upload(
            &f,
            &fresh,
            &format!("?importId=window&fromOrdinal={}", accepted + 1),
            &backup[accepted..],
        ),
        200,
    )
    .await;
    assert_eq!(done["tallies"]["imported"], 132);
    assert_eq!(done["complete"], true);
    let replay = stream(f.request("GET", "-/changes?after=132")).await.1;
    assert_eq!(replay.len(), 2);
    assert_eq!(replay[0]["subject"]["id"], "chunk-130");
    assert_eq!(replay[1]["subject"]["id"], "later");
    f.close().await;
}

#[tokio::test]
async fn external_lineage_conflicts_and_unsupported_paths() {
    let f = Fixture::start().await;
    f.put("live", json!({"x":1})).await;
    let old = f.get("live").await;
    let mut prior = old.clone();
    prior["id"]["rev"] = json!("stale");
    prior["body"] = json!({"x":2});
    let mut accepted = prior.clone();
    accepted["id"]["id"] = json!("fresh");
    let mut framed: Vec<Value> = frame(&[prior.clone(), accepted.clone()])
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let address = f.main.address.clone();
    let mixed = success(upload(&f, &address, "", &framed), 200).await;
    assert_eq!(mixed["acceptedThrough"], 4);
    assert_eq!(mixed["tallies"]["conflicts"][0]["ordinal"], 2);
    assert_eq!(mixed["tallies"]["imported"], 1);
    assert_eq!(f.get("live").await, old);
    let fresh = f.get("fresh").await;
    assert_ne!(fresh["id"]["rev"], "stale");
    assert_eq!(fresh["body"], json!({"x":2}));
    let report = success(upload(&f, &address, "?allowStale=true", &framed), 200).await;
    assert_eq!(report["tallies"]["imported"], 2);
    assert_eq!(f.get("live").await["body"], fresh["body"]);
    let live = success(f.request("GET", "live/-/revisions"), 200).await;
    assert_eq!(live["items"].as_array().unwrap().len(), 2);
    let mut bad = framed.clone();
    bad[2]["provenance"]["principals"][0]["basis"] = json!("channel-authenticated");
    bad[2]["provenance"]["principals"][0]["id"] = json!("urn:claimed:administrator");
    let next = success(
        upload(&f, &f.other.address, "?strategy=history-restore", &bad),
        200,
    )
    .await;
    assert_eq!(next["tallies"]["imported"], 2);
    let supplied = success(f.http("GET", &f.other.address, "fresh", "owner"), 200).await;
    let principal = &supplied["provenance"]["principals"][0];
    assert_eq!(principal["basis"], "writer-supplied");
    assert!(principal.get("authority").is_none());
    let before = f.counts().await;
    for name in [
        "sys/capabilities",
        "-/import",
        "bpim",
        "casefile",
        "alias",
        "operation",
    ] {
        let mut poisoned = accepted.clone();
        poisoned["type"] = json!(name);
        sent(
            f.request("POST", "-/import")
                .header("content-type", LINES)
                .body(frame(&[line("not-committed"), poisoned])),
            400,
        )
        .await;
    }
    framed[0]["filtered"] = json!(true);
    sent(
        upload(&f, &address, "?strategy=history-restore", &framed),
        400,
    )
    .await;
    framed[0]["scope"] = json!("file:///etc/passwd");
    sent(upload(&f, &address, "", &framed), 400).await;
    for url in [&f.main.address, &f.private] {
        sent(
            f.http("POST", url, "-/import", "outside")
                .header("content-type", LINES)
                .body(encode(&bad)),
            if url == &f.private { 405 } else { 403 },
        )
        .await;
    }
    for path in [
        "live/-/revisions?limit=bad",
        "live/-/revisions?include=id",
        "live/-/revisions?expand=authority",
        "live/-/revisions?sort=[]",
        "sys/capabilities/-/revisions",
        "-/enumerate?select=%7B%7D",
        "-/enumerate?expand=item",
        "-/export?revisions=true&where=[]",
        "-/export?select=%7B%7D",
        "-/changes?transport=sse",
        "-/export?revisions=yes",
        "-/export?limit=-4",
        "-/enumerate?limit=5&sort=false",
        "-/export?where=bad",
        "-/export?request=%7B%7D",
        "-/export?filter=all",
        "-/export?transport=jsonl",
        "live/-/revisions?limit=bad",
        "live/-/revisions?include=id",
        "live/-/revisions?expand=authority",
        "live/-/revisions?sort=[]",
        "sys/capabilities/-/revisions",
        "-/enumerate?select=%7B%7D",
        "-/enumerate?expand=item",
        "-/export?revisions=true&where=[]",
        "-/export?select=%7B%7D",
        "-/changes?transport=sse",
    ] {
        let res = f.request("GET", path).send().await.unwrap();
        assert_eq!(res.status(), 400, "{path}");
    }
    assert_eq!(before, f.counts().await);
    f.close().await;
}

#[tokio::test]
async fn mixed_retirement_is_a_result_and_bad_totals_are_atomic() {
    let f = Fixture::start().await;
    f.put("unrelated", json!({"note":"keep"})).await;
    let path = "spent";
    f.put(path, json!({"state":"active"})).await;
    let src = f.get(path).await;
    let old = f.get("unrelated").await;
    success(f.request("DELETE", path), 200).await;
    let unchanged = f.counts().await;
    let mut rows: Vec<Value> = frame(&[src, line("live")])
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let main = &f.main.address;
    rows[3]["count"] = json!(3);
    sent(upload(&f, main, "", &rows), 400).await;
    assert_eq!(unchanged, f.counts().await);
    rows[3]["count"] = json!(2);
    let response = sent(upload(&f, main, "", &rows), 200).await;
    let marker = response.headers()["bdp-transaction"]
        .to_str()
        .unwrap()
        .to_owned();
    let ack = response.json::<Value>().await.unwrap();
    let (_, feed) = stream(f.request("GET", "-/changes?after=3")).await;
    assert_eq!(feed.len(), 1);
    assert_eq!(feed[0]["transaction"], marker);
    assert_eq!(ack["acceptedThrough"], 4);
    assert_eq!(ack["results"][1]["kind"], "conflicted");
    assert_eq!(ack["results"][1]["id"]["id"], path);
    assert!(ack["results"][1]["reason"].as_str().unwrap().contains(path));
    assert_eq!(ack["results"][2]["kind"], "accepted");
    assert_eq!(ack["tallies"]["imported"], 1);
    assert_eq!(ack["tallies"]["conflicts"][0]["ordinal"], 2);
    assert_eq!(f.get("unrelated").await, old);
    assert_eq!(f.get("live").await["body"], rows[2]["body"]);
    problem(f.request("GET", path), 410, "resource-erased").await;
    assert_eq!(f.counts().await, [4, 4, 4, 0, 3]);
    let filtered = stream(f.request("GET", "-/export?where=[]")).await.1;
    assert_eq!(filtered[0]["filtered"], true);
    let removed = success(f.request("DELETE", "live"), 200).await;
    let capture = stream(f.request("GET", "-/export?revisions=true")).await.1;
    let tomb = capture
        .iter()
        .find(|r| r["id"]["rev"] == removed["rev"])
        .unwrap();
    let current = frame(std::slice::from_ref(tomb));
    let ack = success(
        f.http("POST", &f.other.address, "-/import", "owner")
            .header("content-type", LINES)
            .body(current),
        200,
    )
    .await;
    assert_eq!(ack["tallies"]["imported"], 1);
    let retired = success(
        f.http("GET", &f.other.address, "live/-/revisions", "owner"),
        200,
    )
    .await;
    assert_eq!(retired["items"][0]["retired"], true);
    assert_ne!(retired["items"][0]["id"]["rev"], removed["rev"]);
    problem(
        f.http("GET", &f.other.address, "live", "owner"),
        410,
        "resource-erased",
    )
    .await;
    f.close().await;
}

#[tokio::test]
async fn concurrent_export_and_import_restore_authority_and_prefix_integrity() {
    let f = Fixture::start().await;
    let dest = &f.other.address;
    let pin = f.put("primary", json!({"state":"first"})).await;
    let one = f.get("primary").await;
    let mut wanted = one.clone();
    wanted["body"]["state"] = json!("second");
    let (snapshot, edit) = tokio::join!(
        stream(f.request("GET", "-/export?revisions=true")),
        success(f.request("PUT", "primary").json(&wanted), 200)
    );
    let (headers, lines) = snapshot;
    assert!(!headers.contains_key("bdp-cursor"));
    let cut = lines[0]["changeOrdinal"].as_u64().unwrap();
    let later = stream(f.request("GET", &format!("-/changes?after={cut}")))
        .await
        .1;
    let newest = &lines[lines.len() - 2];
    assert_eq!(newest["id"]["id"], "primary");
    if cut == 1 {
        assert_eq!(newest["id"]["rev"], pin);
        assert_eq!(later[0]["subject"]["rev"], edit["rev"]);
        assert_eq!(later.len(), 1);
    } else {
        assert_eq!(cut, 2);
        assert_eq!(newest["id"]["rev"], edit["rev"]);
        assert!(later.is_empty());
    }
    let (_, records) = stream(f.request("GET", "-/export?revisions=true")).await;
    let before = f.counts().await;
    let prefix = success(
        upload(
            &f,
            dest,
            "?strategy=history-restore&importId=chain",
            &records[..2],
        ),
        200,
    )
    .await;
    assert_eq!(prefix["acceptedThrough"], 2);
    let retry = "?strategy=history-restore&importId=chain&fromOrdinal=3";
    let mut hostile = records[2..].to_vec();
    hostile[0]["id"]["scope"] = json!(f.private);
    sent(upload(&f, dest, retry, &hostile), 400).await;
    let mut reserved = records[2..].to_vec();
    reserved[0]["id"]["id"] = json!("sys/capabilities");
    sent(upload(&f, dest, retry, &reserved), 400).await;
    problem(
        f.http("POST", dest, &format!("-/import{retry}"), "editor")
            .header("content-type", LINES)
            .body(encode(&records[2..])),
        403,
        "forbidden",
    )
    .await;
    sent(upload(&f, &f.main.address, retry, &records[2..]), 400).await;
    let mut wrong = records[2..].to_vec();
    wrong[1]["count"] = json!(3);
    sent(upload(&f, dest, retry, &wrong), 400).await;
    let live = success(f.http("GET", dest, "primary", "owner"), 200).await;
    assert_eq!(live["id"]["rev"], pin);
    let landed = success(upload(&f, dest, retry, &records[2..]), 200).await;
    assert_eq!(landed["complete"], true);
    assert_eq!(landed["tallies"]["imported"], 2);
    let replay = success(upload(&f, dest, retry, &records[2..]), 200).await;
    assert_eq!(replay["acceptedThrough"], 4);
    assert_eq!(replay["results"][0]["kind"], "deduped");
    let restored = success(f.http("GET", dest, "primary", "owner"), 200).await;
    assert_eq!(restored["id"]["rev"], edit["rev"]);
    assert_eq!(restored["provenance"]["previousRevision"], pin);
    let mut corrupt = records.clone();
    corrupt[2]["provenance"]["previousRevision"] = json!("made-up");
    let conflict = success(
        upload(
            &f,
            dest,
            "?strategy=history-restore&idRoot=orphan",
            &corrupt,
        ),
        200,
    )
    .await;
    assert_eq!(conflict["tallies"]["conflicts"][0]["ordinal"], 3);
    let present = success(f.http("GET", dest, "orphan/primary", "owner"), 200).await;
    assert_eq!(present["id"]["rev"], pin);
    let mut db = f.db().await;
    let facts:(i64,i64,i64)=sqlx::query_as("SELECT count(*),count(distinct ordinal),count(previous) FROM bpim_wire.versions WHERE scope=$1 AND id='primary'").bind(f.other.scope).fetch_one(&mut db).await.unwrap();
    assert_eq!(facts, (2, 2, 1));
    assert_eq!(before, f.counts().await);
    f.close().await;
}
