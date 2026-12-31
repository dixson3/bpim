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
const PLAN_A: &str = include_str!("../fixtures/definitions/casefile/plan-a.edn");
const PLAN_B: &str = include_str!("../fixtures/definitions/casefile/plan-b.edn");
const REVIEW: &str = include_str!("../fixtures/definitions/casefile/review.edn");

#[test]
fn casefile_plans_and_selectors() {
    let parse = |source| portable::validate(&mount(source, portable::CASEFILE_PLAN)).unwrap();
    let a = parse(PLAN_A);
    let b = parse(PLAN_B);
    assert_ne!(a["digest"], b["digest"]);
    assert_eq!(a["graph"]["dependency"], b["graph"]["dependency"]);
    assert_eq!(a["graph"]["issues"].as_object().unwrap().len(), 2);
    let dangling = PLAN_A.replace("publish ticket)", "publish absent)");
    assert!(portable::validate(&mount(&dangling, portable::CASEFILE_PLAN)).is_err());
    let checked = portable::validate(&mount(REVIEW, portable::CASEFILE)).unwrap();
    assert_eq!(checked["source"], REVIEW);
    let processes = &checked["graph"]["processes"];
    assert_eq!(processes.as_object().unwrap().len(), 2);
    let audit = &processes["inspect"]["provenance"]["nodes"]["audit"];
    assert_eq!(audit["policy"], json!({"required":true,"max_cycles":0}));
    assert_eq!(audit["executor"]["role"], "roles/audit.md");
    let approval = &processes["signoff"]["provenance"]["nodes"];
    assert_eq!(approval["decide"]["executor"]["kind"], "observer");
    assert_eq!(approval["done"]["outputs"].as_object().unwrap().len(), 4);
    assert!(portable::validate(&mount(REVIEW, portable::FORMAT)).is_err());
    let duplicate = REVIEW.replace("process signoff", "process inspect");
    assert!(portable::validate(&mount(&duplicate, portable::CASEFILE)).is_err());
}

#[test]
fn casefile_independent_declarations() {
    let analogue = r#"(pim {:format :pim/document :version 1 :role :definition :id "sample"}
    (namespace checks {:app process}
      (process verify {:title "Verify"}
        (start entry)
        (task measure {:title "Measure" :executor {:kind :agent :role "roles/audit.md"}})
        (end exit {:outputs {:count {:type :integer :from :measure}}})
        (sequence-flow left entry measure) (sequence-flow right measure exit))))"#;
    let parsed = portable::validate(&mount(analogue, portable::CASEFILE)).unwrap();
    assert_eq!(
        parsed["graph"]["provenance"]["nodes"]["exit"]["outputs"]["count"]["from"],
        "measure"
    );
    for invalid in [
        analogue.replace(":measure}", ":entry}"),
        analogue.replace("roles/audit.md", "../audit.md"),
        analogue.replace(":integer", ":unknown"),
    ] {
        assert!(portable::validate(&mount(&invalid, portable::CASEFILE)).is_err());
    }
    for accepts in [true, false] {
        for projects in [true, false] {
            let mut source = LEAF.to_owned();
            if !accepts {
                source = source.replace(
                    ":accepts {:summary {:type :string :required true} :artifacts {:type :array}}",
                    "",
                );
            }
            if !projects {
                source = source.replace("{:outputs {:summary {:type :string :from :do}}}", "");
            }
            assert_eq!(
                portable::validate(&mount(&source, portable::FORMAT)).is_ok(),
                accepts && projects
            );
            assert!(portable::validate(&mount(&source, portable::CASEFILE)).is_ok());
        }
    }
}

#[tokio::test]
async fn casefile_mount_inventory() {
    let s = Setup::start().await;
    stage(&s, false).await;
    let c = &s.case;
    let owner = s.http.casefile().await.unwrap();

    let sources = [
        ("leaf", LEAF, portable::CASEFILE),
        ("a", PLAN_A, portable::CASEFILE_PLAN),
        ("b", PLAN_B, portable::CASEFILE_PLAN),
        ("checks", REVIEW, portable::CASEFILE),
    ];
    let mut expected = std::collections::BTreeMap::new();
    for (alias, source, format) in sources {
        let mut d = mount(source, format);
        d.name = alias.to_owned();
        d.source_id = format!("cases/{alias}.edn");
        let body = owner.validate_definition(c, &d).await.unwrap();
        let id = format!("definition/{alias}");
        let pin = owner
            .guarded(
                "publish-definition",
                alias,
                &cmd(c, json!({(id.clone()):null}), json!(d)),
            )
            .await
            .unwrap()
            .value;
        assert_eq!(pin["id"], id);
        expected.insert(id, (pin, body));
    }
    let inventory = owner.casefile_mounts(c).await.unwrap();
    assert_eq!(inventory.len(), 4);
    for row in inventory {
        let (pin, body) = expected.remove(&row.id.id).unwrap();
        if row.id.id == "definition/checks" {
            let reference =
                serde_json::from_value(json!({"scope":c.address,"id":pin["id"],"rev":pin["rev"]}))
                    .unwrap();
            for selector in ["inspect", "signoff"] {
                let selected = owner
                    .describe_casefile_process(c, &reference, selector)
                    .await
                    .unwrap();
                assert_eq!(selected["graph"], body["graph"]["processes"][selector]);
                assert_eq!(selected["digest"], body["digest"]);
            }
            for missing in ["", "missing"] {
                assert!(
                    owner
                        .describe_casefile_process(c, &reference, missing)
                        .await
                        .is_err()
                );
            }
            let mut wrong = reference.clone();
            wrong.rev = Some(uuid::Uuid::new_v4());
            assert!(
                owner
                    .describe_casefile_process(c, &wrong, "inspect")
                    .await
                    .is_err()
            );
            let mut revision = mount(&format!("{REVIEW}\n"), portable::CASEFILE);
            revision.name = "checks".into();
            revision.source_id = body["source_id"].as_str().unwrap().into();
            let new_pin = owner
                .guarded(
                    "publish-definition",
                    "new-review",
                    &cmd(c, json!({(row.id.id.clone()):pin["rev"]}), json!(revision)),
                )
                .await
                .unwrap()
                .value;
            assert_ne!(new_pin["rev"], pin["rev"]);
            let pinned = owner
                .describe_casefile_process(c, &reference, "inspect")
                .await
                .unwrap();
            assert_eq!(pinned["digest"], body["digest"]);
            assert_eq!(pinned["graph"], body["graph"]["processes"]["inspect"]);
            assert_eq!(owner.casefile_mounts(c).await.unwrap().len(), 4);
        }
        assert_eq!(pin["rev"], json!(row.id.rev));
        assert_eq!(body, row.body);
    }
    assert!(expected.is_empty());
}

#[tokio::test]
async fn casefile_work_declarations() {
    for accepts in [true, false] {
        for projects in [true, false] {
            let mut s = Setup::start().await;
            let base = stage(&s, false).await;
            let c = &s.case;
            let owner = s.http.casefile().await.unwrap();
            let profile = owner.definition_profile(c).await.unwrap();

            assert!(portable::supports_casefile(
                &profile["casefile"],
                &c.address
            ));
            let mut incomplete = profile["casefile"].clone();
            incomplete["features"].as_array_mut().unwrap().pop();
            assert!(!portable::supports_casefile(&incomplete, &c.address));
            assert!(!portable::supports_casefile(
                &profile["mounted"],
                &c.address
            ));
            let mut source = LEAF.to_owned();
            if !accepts {
                source = source.replace(
                    ":accepts {:summary {:type :string :required true} :artifacts {:type :array}}",
                    "",
                );
            }
            if !projects {
                source = source.replace("{:outputs {:summary {:type :string :from :do}}}", "");
            }
            assert_eq!(source == LEAF, accepts && projects);
            let leaf = mount(&source, portable::CASEFILE);
            let checked = owner.validate_definition(c, &leaf).await.unwrap();
            let graph = &checked["graph"]["provenance"];
            assert_eq!(
                graph["nodes"]["do"]["accepts"]["summary"]["required"] == true,
                accepts,
                "accepts declaration"
            );
            assert_eq!(
                graph["nodes"]["done"]["outputs"]["summary"]["from"] == "do",
                projects,
                "summary projection declaration"
            );
            if !accepts || !projects {
                assert!(
                    owner
                        .validate_definition(c, &mount(&source, portable::FORMAT))
                        .await
                        .is_err()
                );
            }
            let first = publish(&owner, c, "mount", &Value::Null, &leaf).await;
            let publish_casefile = |alias: &str, source: &str, format: &str| {
                let mut d = mount(source, format);
                d.name = alias.into();
                d.source_id = format!("cases/{alias}.edn");
                cmd(c, json!({(format!("definition/{alias}")):null}), json!(d))
            };
            let a = publish_casefile("a", PLAN_A, portable::CASEFILE_PLAN);
            let b = publish_casefile("b", PLAN_B, portable::CASEFILE_PLAN);
            let review = publish_casefile("checks", REVIEW, portable::CASEFILE);
            let a_pin = owner
                .guarded("publish-definition", "mount-a", &a)
                .await
                .unwrap()
                .value;
            let b_pin = owner
                .guarded("publish-definition", "mount-b", &b)
                .await
                .unwrap()
                .value;
            let hooks = owner
                .guarded("publish-definition", "mount-checks", &review)
                .await
                .unwrap()
                .value;
            let mut plan_source = mount(PLAN_A, portable::CASEFILE_PLAN);
            plan_source.name = "a".into();
            plan_source.source_id = "cases/a.edn".into();
            let parsed = owner.validate_definition(c, &plan_source).await.unwrap();
            assert_eq!(parsed["graph"]["dependency"]["owner"], "ticket");
            assert!(
                owner
                    .validate_definition(c, &mount(&plan_source.source, portable::PLAN))
                    .await
                    .is_err()
            );
            let role = checked["graph"]["provenance"]["nodes"]["do"]["executor"]["role"]
                .as_str()
                .unwrap();
            let mut roles = json!({});
            for (id, role) in [
                ("role-input", role),
                ("agent-input", "roles/audit.md"),
                ("human-input", "roles/observer.md"),
            ] {
                let reference=owner.guarded("put-revision",id,&cmd(c,json!({(id):null}),json!({"id":id,"kind":"input","body":{"path":role,"source":"Observe the synthetic case."}}))).await.unwrap().value;
                roles[role] = json!({"pin":reference,"digest":"3cdde34418260cdb66360adf380f48d3d14385d485f7c9f9fc48f07d3ad44751"});
            }
            let wrong_role = format!("/body/role_pins/{}/digest", role.replace('/', "~1"));
            let proposal = json!({"id":"plan","kind":"plan","body":{"formula_pins":[first,hooks],"plan_pin":a_pin,"hook_bindings":{"review":{"definition":hooks,"selector":"inspect"},"approval":{"definition":hooks,"selector":"signoff"}},"role_pins":roles,"mounted_plan":plan_source,"dependent":"publish","work_binding":{"definition":first,"selector":"task","hook":"work"},"owner":"controller","subject":"ticket","hook":"work"}});
            for (key, field, wrong) in [
                ("role-drift", wrong_role.as_str(), json!("altered")),
                ("pin-drift", "/body/plan_pin", b_pin),
                ("edge-drift", "/body/dependent", json!("unrelated")),
                (
                    "selector-drift",
                    "/body/work_binding/selector",
                    json!("unrelated"),
                ),
                (
                    "missing-hook",
                    "/body/hook_bindings/approval/selector",
                    json!("absent"),
                ),
                (
                    "duplicate-hook",
                    "/body/hook_bindings/approval/selector",
                    json!("inspect"),
                ),
            ] {
                let mut changed = proposal.clone();
                *changed.pointer_mut(field).unwrap() = wrong;
                let before = observe(&mut s.admin, c).await;
                assert!(
                    owner
                        .guarded("put-revision", key, &cmd(c, json!({"plan":null}), changed))
                        .await
                        .is_err(),
                    "{key}"
                );
                assert_eq!(before, observe(&mut s.admin, c).await);
            }
            let plan = owner
                .guarded(
                    "put-revision",
                    "plan",
                    &cmd(c, json!({"plan":null}), proposal),
                )
                .await
                .unwrap()
                .value;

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
            let before = observe(&mut s.admin, c).await;
            assert!(
                owner
                    .guarded("invoke-definition", "unauthorized-hook", &launch(&hooks))
                    .await
                    .is_err()
            );
            assert_eq!(before, observe(&mut s.admin, c).await);
            let create = |id: &str| {
                cmd(
                    c,
                    json!({(id):null,(ACTIVE):installed["active"]["rev"]}),
                    json!({"id":id,"plan":plan,"inputs":[],"guidance":[]}),
                )
            };
            let work = owner
                .guarded("create-occurrence", "make-owner", &create("ticket"))
                .await
                .unwrap()
                .value;
            let dependent = owner
                .guarded("create-occurrence", "make-dependent", &create("publish"))
                .await
                .unwrap()
                .value;
            let before = observe(&mut s.admin, c).await;
            assert!(
                owner
                    .guarded("invoke-definition", "missing-edge", &launch(&first))
                    .await
                    .is_err()
            );
            assert_eq!(before, observe(&mut s.admin, c).await);
            let edge = owner
                .guarded(
                    "add-dependency",
                    "real-edge",
                    &cmd(
                        c,
                        json!({"ticket":work["rev"],"publish":dependent["rev"]}),
                        json!({"dependent":"publish","prerequisite":"ticket"}),
                    ),
                )
                .await
                .unwrap()
                .value;
            let one = owner
                .guarded("invoke-definition", "one", &launch(&first))
                .await
                .unwrap()
                .value;
            let row = &one["steps"]["do"]["occurrence"];
            let dispatch = owner
                .show(c, row["id"].as_str().unwrap(), None)
                .await
                .unwrap()
                .body["dispatch"]
                .clone();
            assert_eq!(dispatch["plan"], plan);
            assert_eq!(dispatch["consumer_subject"], parsed["digest"]);
            assert_eq!(dispatch["dependency"], parsed["graph"]["dependency"]);
            assert_eq!(dispatch["dependency_pin"], edge);
            assert_eq!(dispatch["owner_pin"], work);
            assert_eq!(dispatch["definition"], first);
            assert_eq!(dispatch["selector"], "task");
            assert_eq!(dispatch["role_pin"], roles[role]);
            assert_eq!(dispatch["mount"], leaf.source_id);
            assert_eq!(dispatch["subject"], "ticket");
            assert_eq!(dispatch["generation"], c.generation);
            assert_eq!(dispatch["hook"], "work");
            let (a, grant) = acquire(&s, row).await;
            let http = Client::new(&s.base, "other-key".into()).unwrap();
            let delegate = http.casefile().await.unwrap();
            let mut done = finish(&a, &grant, &installed, "passed", Value::Null);
            done.expected[one["run"]["id"].as_str().unwrap()] = one["run"]["rev"].clone();

            done.input["submission"]["evidence"]["result"] = json!({"producer":dispatch,"attempt":grant["attempt"],"digest":checked["digest"],"outputs":{"summary":"verified","artifacts":["report.md"]}});
            for (key, field, substitute) in [
                ("wrong-edition", "digest", parsed["digest"].clone()),
                ("wrong-producer", "producer", hooks.clone()),
                ("wrong-attempt", "attempt", first.clone()),
            ] {
                let mut changed = done.clone();
                changed.input["submission"]["evidence"]["result"][field] = substitute;
                let before = observe(&mut s.admin, c).await;
                assert!(delegate.guarded("complete", key, &changed).await.is_err());
                assert_eq!(before, observe(&mut s.admin, c).await);
            }
            if accepts || projects {
                let mut wrong = done.clone();
                wrong.input["submission"]["evidence"]["result"]["outputs"]["summary"] =
                    json!(false);
                let before = observe(&mut s.admin, c).await;
                assert!(
                    delegate
                        .guarded("complete", "wrong-type", &wrong)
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
            s.restart_with(Setup::config(&s.app, &s.base)).await;
            let c = &s.case;
            let owner = s.http.casefile().await.unwrap();
            let restored = owner
                .show(c, row["id"].as_str().unwrap(), None)
                .await
                .unwrap();
            assert_eq!(restored.body["dispatch"], dispatch);
            let stored = owner.process_result(c, &pin).await.unwrap();
            assert_eq!(
                stored.body["submission"]["evidence"]["result"]["outputs"],
                done.input["submission"]["evidence"]["result"]["outputs"]
            );

            assert_eq!(
                stored.body["projected"],
                if projects {
                    json!({"summary":"verified"})
                } else {
                    json!({})
                }
            );
            assert_eq!(stored.body["dispatch"], dispatch);
            assert_eq!(stored.body["acquisition"], grant["attempt"]);
            let public = owner
                .show(c, one["run"]["id"].as_str().unwrap(), None)
                .await
                .unwrap();
            assert_eq!(public.body["state"], "completed");

            let output = &public.body["outputs"]["summary"];
            if projects {
                assert_eq!(output["producer"], dispatch);
                assert_eq!(output["attempt"], grant["attempt"]);
                assert_eq!(output["submission"], ack.value["submission"]);
                assert_eq!(output["value"], "verified");
            } else {
                assert!(output.is_null());
            }
        }
    }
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
