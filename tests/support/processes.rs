use super::*;
use bpim::definitions::{Definition, FORMATS, portable};
const LEAF: &str = include_str!("../fixtures/definitions/momotron-original.edn");
const ADAPTED: &str = include_str!("../fixtures/definitions/momotron-adapted.edn");
fn mount(source: &str, format: &str) -> Definition {
    Definition {
        name: "leaf".into(),
        source_id: "jobs/leaf.edn".into(),
        format: format.into(),
        source: source.into(),
    }
}
async fn publish(
    api: &CasefileClient<'_>,
    c: &Case,
    key: &str,
    prior: &Value,
    d: &Definition,
) -> Value {
    api.guarded(
        "publish-definition",
        key,
        &cmd(c, json!({"definition/leaf":prior["rev"]}), json!(d)),
    )
    .await
    .unwrap()
    .value
}
#[tokio::test]
async fn mounted_result_and_retry() {
    let mut s = Setup::start().await;
    let base = stage(&s, false).await;
    let c = &s.case;
    let owner = s.http.casefile().await.unwrap();
    let profile = owner.definition_profile(c).await.unwrap();
    assert!(portable::supports(&profile["mounted"], &c.address));
    for i in 0..portable::FEATURES.len() {
        let mut missing = profile.clone();
        missing["mounted"]["features"]
            .as_array_mut()
            .unwrap()
            .remove(i);
        assert!(!portable::supports(&missing["mounted"], &c.address));
        assert!(definitions::supports(
            &missing["native"],
            &c.address,
            FORMATS[2],
            Some("process")
        ));
    }
    let mut absent = profile.clone();
    absent["native"]["formats"] = json!([]);
    assert!(!definitions::supports(
        &absent["native"],
        &c.address,
        FORMATS[2],
        Some("process")
    ));
    assert!(portable::supports(&absent["mounted"], &c.address));
    assert_eq!(profile["mounted"]["features"], json!(portable::FEATURES));
    let leaf = mount(LEAF, portable::FORMAT);
    let checked = owner.validate_definition(c, &leaf).await.unwrap();
    assert_eq!(
        checked["digest"],
        "66cc8ee68f7e1c430172241ced7c3639f1f65aa5e42fded204f6f017919ae358"
    );
    assert_eq!(
        checked["graph"]["provenance"]["nodes"]["do"]["executor"]["role"],
        "agents/worker.md"
    );
    assert!(
        owner
            .validate_definition(c, &mount(LEAF, FORMATS[2]))
            .await
            .is_err()
    );
    let first = publish(&owner, c, "mount", &Value::Null, &leaf).await;
    let adapted = mount(ADAPTED, FORMATS[2]);
    let second = publish(&owner, c, "native", &first, &adapted).await;
    assert_ne!(first, second);
    let exact = owner
        .resolve_pin(
            c,
            &serde_json::from_value(json!({"scope":c.address,"id":first["id"],"rev":first["rev"]}))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exact.body, checked);
    let native = owner
        .resolve_pin(
            c,
            &serde_json::from_value(
                json!({"scope":c.address,"id":second["id"],"rev":second["rev"]}),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        native.body["digest"],
        "daf416189aa2e2d4da75808c0383f11f2f019d9b6007c04a04254ceab3515050"
    );
    let mounted_plan = Definition {
        name: "leaves".into(),
        source_id: "plans/control.edn".into(),
        format: portable::PLAN.into(),
        source: include_str!("../fixtures/definitions/control-plan.edn").into(),
    };
    let parsed = owner.validate_definition(c, &mounted_plan).await.unwrap();
    assert_eq!(parsed["format"], portable::PLAN);
    assert_eq!(parsed["graph"]["issues"]["ticket"]["hook"], "work");
    assert_eq!(
        parsed["digest"],
        "a8eb889c60f6bb7e663b2146437733a175143234789278fabbf067c6d3c37f9f"
    );
    let plan=owner.guarded("put-revision","plan",&cmd(c,json!({"plan":null}),json!({"id":"plan","kind":"plan","body":{"formula_pins":[first],"mounted_plan":mounted_plan,"owner":"controller","subject":"ticket","hook":"work"}}))).await.unwrap().value;
    let invoke = |definition: &Value| {
        cmd(
            c,
            json!({(ACTIVE):base["active"]["rev"]}),
            json!({"definition":definition,"plan":plan,"target":"process","bindings":{}}),
        )
    };
    assert!(
        owner
            .guarded("invoke-definition", "early", &invoke(&first))
            .await
            .is_err()
    );
    let installed = owner
        .guarded(
            "propose-plan",
            "active",
            &cmd(
                c,
                json!({(ACTIVE):base["active"]["rev"],(POLICY):base["policy"]["rev"]}),
                json!({"base":base["active"],"plan":plan}),
            ),
        )
        .await
        .unwrap()
        .value;
    let launch = |definition: &Value| {
        cmd(
            c,
            json!({(ACTIVE):installed["active"]["rev"]}),
            json!({"definition":definition,"plan":plan,"target":"process","bindings":{}}),
        )
    };
    assert!(
        owner
            .guarded("invoke-definition", "wrong", &launch(&second))
            .await
            .is_err()
    );
    let mut spoofed = launch(&first);
    spoofed.input["definition"]["scope"] = json!("https://unrelated.invalid/");
    assert!(
        owner
            .guarded("invoke-definition", "foreign", &spoofed)
            .await
            .is_err()
    );
    let one = owner
        .guarded("invoke-definition", "one", &launch(&first))
        .await
        .unwrap()
        .value;
    let two = owner
        .guarded("invoke-definition", "two", &launch(&first))
        .await
        .unwrap()
        .value;
    assert_eq!(one["template"], two["template"]);
    assert_ne!(one["run"], two["run"]);
    let row = &one["steps"]["do"]["occurrence"];
    let dispatch = owner
        .show(c, row["id"].as_str().unwrap(), None)
        .await
        .unwrap()
        .body["dispatch"]
        .clone();
    assert_eq!(dispatch["plan_digest"], parsed["digest"]);
    assert_eq!(dispatch["mount"], leaf.source_id);
    assert_eq!(dispatch["subject"], "ticket");
    assert_eq!(dispatch["generation"], c.generation);
    assert_eq!(dispatch["hook"], "work");
    let (a, grant) = acquire(&s, row).await;
    let http = Client::new(&s.base, "other-key".into()).unwrap();
    let delegate = http.casefile().await.unwrap();
    let mut done = finish(&a, &grant, &installed, "passed", Value::Null);
    done.expected[one["run"]["id"].as_str().unwrap()] = one["run"]["rev"].clone();
    let malformed = json!({"producer":dispatch,"attempt":grant["attempt"],"digest":checked["digest"],"outputs":{"summary":false}});
    done.input["submission"]["evidence"]["result"] = malformed;
    let before = observe(&mut s.admin, c).await;
    assert!(
        delegate
            .guarded("complete", "wrong-type", &done)
            .await
            .is_err()
    );
    assert_eq!(before, observe(&mut s.admin, c).await);
    done.input["submission"]["evidence"]["result"]["outputs"] =
        json!({"summary":"verified","artifacts":["report.md"]});
    for (field, forged) in [
        ("producer", two["invocation"].clone()),
        ("attempt", one["run"].clone()),
        ("digest", native.body["digest"].clone()),
    ] {
        let mut changed = done.clone();
        changed.input["submission"]["evidence"]["result"][field] = forged;
        assert!(
            delegate
                .guarded("complete", &format!("wrong-{field}"), &changed)
                .await
                .is_err()
        );
        assert_eq!(before, observe(&mut s.admin, c).await);
    }
    let ack = delegate.guarded("complete", "accept", &done).await.unwrap();
    assert_eq!(
        delegate.guarded("complete", "again", &done).await.unwrap(),
        ack
    );
    let pin = serde_json::from_value(ack.value["submission"].clone()).unwrap();
    let stored = owner.process_result(c, &pin).await.unwrap();
    assert_eq!(stored.body["projected"], json!({"summary":"verified"}));
    assert_eq!(stored.body["dispatch"], dispatch);
    assert_eq!(stored.body["acquisition"], grant["attempt"]);
    let public = owner
        .show(c, one["run"]["id"].as_str().unwrap(), None)
        .await
        .unwrap();
    assert_eq!(public.body["state"], "completed");
    let output = &public.body["outputs"]["summary"];
    assert_eq!(output["producer"], dispatch);
    assert_eq!(output["attempt"], grant["attempt"]);
    assert_eq!(output["submission"], ack.value["submission"]);
    assert_eq!(output["value"], "verified");
    let mut changed = done.clone();
    changed.input["submission"]["evidence"]["result"]["outputs"]["summary"] = json!("edited");
    assert!(
        delegate
            .guarded("complete", "rewritten", &changed)
            .await
            .is_err()
    );
    let mut task = two["steps"]["do"]["occurrence"].clone();
    let mut run = two["run"].clone();
    let mut previous = None;
    for ordinal in 1..=2 {
        let assignment = Assignment::allow(&owner, c, &task, "worker", "outsider").await;
        let lease = s
            .agent
            .casefile()
            .await
            .unwrap()
            .guarded(
                "claim",
                &format!("retry-{}", assignment.run),
                &assignment.cmd(previous.as_ref(), json!({"duration_seconds":240})),
            )
            .await
            .unwrap()
            .value;
        let mut failure = finish(&assignment, &lease, &installed, "failed", Value::Null);
        failure.expected[run["id"].as_str().unwrap()] = run["rev"].clone();
        let failed = delegate
            .guarded("complete", &format!("failure-{ordinal}"), &failure)
            .await
            .unwrap();
        previous = Some(failed.value["head"].clone());
        task = failed.value["occurrence"].clone();
        run = failed.value["process_run"].clone();
        let state = owner
            .show(c, run["id"].as_str().unwrap(), None)
            .await
            .unwrap();
        assert_eq!(
            state.body["steps"]["do"]["attempts"]
                .as_array()
                .unwrap()
                .len(),
            ordinal
        );
        assert_eq!(
            state.body["state"],
            if ordinal == 1 { "open" } else { "exhausted" }
        );
        assert_eq!(
            state.body["steps"]["do"]["state"],
            if ordinal == 1 { "open" } else { "failed" }
        );
    }
    assert!(
        s.agent
            .casefile()
            .await
            .unwrap()
            .ready(c)
            .await
            .unwrap()
            .ready
            .is_empty()
    );
    let cut = owner.process_checkpoint(c).await.unwrap();
    assert!(cut["cursor"].as_i64().unwrap() > 0);
    assert!(
        cut["heads"]
            .as_array()
            .unwrap()
            .contains(&ack.value["submission"])
    );
    assert!(cut["heads"].as_array().unwrap().contains(&one["template"]));
    assert_eq!(dispatch["executor"]["role"], "agents/worker.md");
    assert_eq!(output["digest"], ack.value["digest"]);
    let audit_before = observe(&mut s.admin, c).await;
    s.restart_with(Setup::config(&s.app, &s.base)).await;
    assert_eq!(
        s.http
            .casefile()
            .await
            .unwrap()
            .process_result(&s.case, &pin)
            .await
            .unwrap()
            .body,
        stored.body
    );
    let rebound = s.http.casefile().await.unwrap();
    assert_eq!(cut, rebound.process_checkpoint(&s.case).await.unwrap());
    let after = Client::new(&s.base, "other-key".to_string()).unwrap();
    assert_eq!(
        after
            .casefile()
            .await
            .unwrap()
            .guarded("complete", "accept", &done)
            .await
            .unwrap(),
        ack
    );
    assert_eq!(
        rebound
            .history(&s.case, pin.id.as_str())
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        rebound
            .show(
                &s.case,
                first["id"].as_str().unwrap(),
                serde_json::from_value(first["rev"].clone()).unwrap()
            )
            .await
            .unwrap()
            .body,
        checked
    );
    assert_eq!(audit_before, observe(&mut s.admin, &s.case).await);
    let proof=sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('receipts',
            (SELECT count(*) FROM bpim.receipts WHERE case_id=$1 AND operation='complete' AND args->>'attempt_id'=$2 AND principal='outsider'),
            'journal',
            (SELECT count(*) FROM bpim.journal WHERE case_id=$1 AND frame->>'operation'='complete' AND frame->>'principal'='outsider'),
            'packet',
            (SELECT body FROM bpim.revisions WHERE scope=(SELECT scope FROM bpim.cases WHERE id=$1 AND address=$3) AND id=$4 AND rev=$5))")
        .bind(s.case.id.0.to_string())
        .bind(grant["attempt"]["id"].as_str().unwrap())
        .bind(s.case.address.as_str())
        .bind(&pin.id)
        .bind(pin.rev.unwrap().to_string()).fetch_one(&mut s.admin).await.unwrap();
    assert_eq!(proof["receipts"], 1);
    assert_eq!(proof["journal"], 3);
    assert_eq!(proof["packet"], stored.body);
    s.stop().await;
}

#[tokio::test]
async fn native_edges_and_bindings_on_both_targets() {
    let s = Setup::start().await;
    let policy = stage(&s, false).await;
    let api = s.http.casefile().await.unwrap();
    let c = &s.case;
    let mut request = mount(
        include_str!("../fixtures/definitions/checks.toml"),
        FORMATS[0],
    );
    request.source_id = "native/checks.toml".into();
    let validated = api.validate_definition(c, &request).await.unwrap();
    assert_eq!(
        validated["digest"],
        "a8124424b7404c0930fa667eedad8ec83669bf194e063217ce7a1888b3a8629b"
    );
    let formula = publish(&api, c, "graph", &Value::Null, &request).await;
    let plan = api
        .guarded(
            "put-revision",
            "plan",
            &cmd(
                c,
                json!({"plan":null}),
                json!({"id":"plan","kind":"plan","body":{"formula_pins":[formula]}}),
            ),
        )
        .await
        .unwrap()
        .value;
    let installed = api
        .guarded(
            "propose-plan",
            "install",
            &cmd(
                c,
                json!({(ACTIVE):policy["active"]["rev"],(POLICY):policy["policy"]["rev"]}),
                json!({"base":policy["active"],"plan":plan}),
            ),
        )
        .await
        .unwrap()
        .value;
    for target in definitions::TARGETS {
        let mut request = cmd(
            c,
            json!({(ACTIVE):installed["active"]["rev"]}),
            json!({"definition":formula,"plan":plan,"target":target,"bindings":{}}),
        );
        assert!(
            api.guarded("invoke-definition", target, &request)
                .await
                .is_err()
        );
        request.input["bindings"]["repo"] = json!("shared");
        let issued = api
            .guarded("invoke-definition", target, &request)
            .await
            .unwrap()
            .value;
        assert_eq!(issued["run"].is_null(), target != "process");
        let details = api
            .show(c, issued["invocation"]["id"].as_str().unwrap(), None)
            .await
            .unwrap();
        assert_eq!(details.body["bindings"]["resolved"]["repo"], "shared");
        assert_eq!(details.body["caller"], "owner");
        let sink = &issued["steps"]["report"]["occurrence"];
        let report = api
            .show(c, sink["id"].as_str().unwrap(), None)
            .await
            .unwrap();
        let refs = report.body["dependencies"].as_array().unwrap();
        assert_eq!(refs.len(), 2);
        let mut upstream = Vec::new();
        for reference in refs {
            let edge = api
                .show(c, reference["id"].as_str().unwrap(), None)
                .await
                .unwrap();
            assert_eq!(edge.body["invocation"], issued["invocation"]["id"]);
            upstream.push(edge.body["prerequisite"].clone());
        }
        for task in ["lint", "test"] {
            assert!(upstream.contains(&issued["steps"][task]["occurrence"]["id"]));
        }
    }
    s.stop().await;
}

#[test]
fn graph_declarations_are_interpreted_as_data() {
    let control = LEAF
        .replace("summary", "verdict")
        .replace("agents/worker.md", "other/inspector.txt")
        .replace("do ", "collect ")
        .replace("do)", "collect)")
        .replace(":do}", ":collect}");
    let parsed = portable::validate(&mount(&control, portable::FORMAT)).unwrap();
    assert_eq!(
        parsed["graph"]["provenance"]["nodes"]["collect"]["accepts"]["verdict"]["required"],
        true
    );
    for invalid in [
        LEAF.replace("agents/worker.md", "../../worker"),
        LEAF.replace(":from :do", ":from :missing"),
        LEAF.replace(":type :string :from", ":type :array :from"),
        LEAF.replace(":required true", ":required 3"),
        LEAF.replace(
            ":role \"agents/worker.md\"",
            ":role \"agents/worker.md\" :run true",
        ),
        LEAF.replace("(end ", "(task bogus) (end "),
        format!("{LEAF} (unexpected)"),
        "x".repeat(definitions::MAX_BYTES + 1),
    ] {
        assert!(portable::validate(&mount(&invalid, portable::FORMAT)).is_err());
    }
}
