use super::*;
use bpim::definitions::{Definition, FORMATS, portable};
#[path = "casefile_mounts.rs"]
pub(crate) mod casefile_mounts;
use casefile_mounts::{ADAPTED, LEAF, PLAN_A, PLAN_B, REVIEW, editions, work_source};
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
            let source = work_source(accepts, projects);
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

    let mut expected = std::collections::BTreeMap::new();
    for d in editions(LEAF) {
        let alias = d.name.as_str();
        let body = owner.validate_definition(c, &d).await.unwrap();
        assert_eq!(body["source"], d.source);
        assert_eq!(
            body["digest"],
            format!(
                "{:x}",
                <sha2::Sha256 as sha2::Digest>::digest(d.source.as_bytes())
            )
        );
        assert_eq!(body["source_id"], d.source_id);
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
                let record = &selected["graph"]["provenance"];
                assert_eq!(record["process"], selector);
                let steps = selected["graph"]["steps"].as_array().unwrap();
                assert_eq!(steps.len(), 1);
                let node = &record["nodes"][steps[0]["id"].as_str().unwrap()];
                let output = &record["nodes"][record["end"].as_str().unwrap()]["outputs"];
                assert_eq!(selected["definition"]["rev"], pin["rev"]);
                assert_eq!(selected["source_id"], body["source_id"]);
                if selector == "inspect" {
                    assert_eq!(
                        node["executor"],
                        json!({"kind":"agent","role":"roles/audit.md"})
                    );
                    assert_eq!(node["policy"], json!({"required":true,"max_cycles":0}));
                } else {
                    assert_eq!(
                        node["executor"],
                        json!({"kind":"observer","role":"roles/observer.md"})
                    );
                    assert_eq!(output.as_object().unwrap().len(), 4);
                    for (key, field) in output.as_object().unwrap() {
                        assert_eq!(field["from"], steps[0]["id"]);
                        assert_eq!(node["accepts"][key]["type"], field["type"]);
                    }
                }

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

/// Install the four editions once in an enrolled case, through authenticated calls.
/// Both proposals use the same work and hook pins, role inputs and sibling identifiers.
pub(crate) async fn casefile_pair(
    owner: &CasefileClient<'_>,
    c: &Case,
    work_source: &str,
) -> [Value; 2] {
    assemble_pair(owner, c, work_source, false).await
}

// A public synthetic approval follows the gate principal directly. This variant
// also exercises a separate, explicit review mandate in the plan grant.
pub(crate) async fn assemble_pair(
    owner: &CasefileClient<'_>,
    c: &Case,
    work_source: &str,
    use_gate: bool,
) -> [Value; 2] {
    let [leaf, a, b, mut review] = editions(work_source);
    if use_gate {
        review.source = review
            .source
            .replace(":role \"roles/observer.md\"", "")
            .replace(":required true :max_cycles 0", ":rework {:max_cycles 0}");
        assert_ne!(review.source, REVIEW);
        assert!(!review.source.contains("roles/observer.md"));
    }
    let mut pins = Vec::new();
    for edition in [&leaf, &a, &b, &review] {
        let id = format!("definition/{}", edition.name);
        let reference = owner
            .guarded(
                "publish-definition",
                &format!("mount-{}", edition.name),
                &cmd(c, json!({(id.clone()):null}), json!(edition)),
            )
            .await
            .unwrap()
            .value;
        assert_eq!(reference["id"], id);
        pins.push(reference);
    }
    let [first, a_pin, b_pin, hooks]: [Value; 4] = pins.try_into().unwrap();
    let checked = owner.validate_definition(c, &leaf).await.unwrap();
    let role = checked["graph"]["provenance"]["nodes"]["do"]["executor"]["role"]
        .as_str()
        .unwrap();
    let mut roles = json!({});
    for (id, role) in [
        ("role-input", role),
        ("agent-input", "roles/audit.md"),
        ("human-input", "roles/observer.md"),
    ] {
        if use_gate && id == "human-input" {
            continue;
        }
        let note = "Observe the synthetic case.";
        let digest = format!(
            "{:x}",
            <sha2::Sha256 as sha2::Digest>::digest(note.as_bytes())
        );
        let reference = owner
            .guarded(
                "put-revision",
                id,
                &cmd(
                    c,
                    json!({(id):null}),
                    json!({"id":id,"kind":"input","body":{"path":role,"source":note}}),
                ),
            )
            .await
            .unwrap()
            .value;
        roles[role] = json!({"pin":reference,"digest":digest});
    }

    [(a,a_pin),(b,b_pin)].map(|(plan_source,a_pin)| {
let mut request=json!({"id":"plan","kind":"plan","body":{"formula_pins":[first,hooks],"closure":{"review":hooks,"approval":hooks,"reviewer":"reviewer"},"plan_pin":a_pin,"hook_bindings":{"review":{"definition":hooks,"selector":"inspect"},"approval":{"definition":hooks,"selector":"signoff"}},"role_pins":roles,"mounted_plan":plan_source,"dependent":"publish","work_binding":{"definition":first,"selector":"task","hook":"work"},"owner":"controller","subject":"ticket","hook":"work"}});
if use_gate {request["body"]["hook_bindings"]["review"]["required"]=json!(true);}
request
    })
}

fn declared_result(graph: &Value) -> std::result::Result<(), &'static str> {
    let declaration = &graph["nodes"]["do"]["accepts"];
    if declaration.is_null() {
        return Err("missing accepts declaration at do");
    }
    assert_eq!(
        *declaration,
        json!({"summary":{"type":"string","required":true},"artifacts":{"type":"array","required":false}})
    );
    Ok(())
}

fn projected_result(
    run: &Value,
    caller: &Value,
    attempt: &Value,
    record: &Value,
) -> std::result::Result<(), &'static str> {
    let Some(field) = run["outputs"].get("summary") else {
        return Err("missing summary projection at done");
    };
    assert_eq!(field["producer"], *caller);
    assert_eq!(field["attempt"], *attempt);
    assert_eq!(field["submission"], *record);
    assert_eq!(field["value"], "verified");
    Ok(())
}

async fn reject_drift(
    db: &mut sqlx::PgConnection,
    owner: &CasefileClient<'_>,
    c: &Case,
    proposal: &Value,
    revision_b: &Value,
    role: &str,
) {
    let first = proposal["body"]["work_binding"]["definition"].clone();
    let hooks = proposal["body"]["hook_bindings"]["review"]["definition"].clone();
    let b_pin = revision_b["body"]["plan_pin"].clone();
    let wrong_role = format!("/body/role_pins/{}/digest", role.replace('/', "~1"));

    for (key, field, wrong) in [
        (
            "absent-selector",
            "/body/work_binding/selector",
            Value::Null,
        ),
        (
            "edition-swap",
            "/body/work_binding/definition",
            hooks.clone(),
        ),
        (
            "swapped-policy",
            "/body/hook_bindings",
            json!({"review":{"definition":hooks,"selector":"signoff"},"approval":{"definition":hooks,"selector":"inspect"}}),
        ),
        (
            "pin-ambiguity",
            "/body/formula_pins",
            json!([first, hooks, first]),
        ),
        ("role-substitution", "/body/role_pins", json!({})),
        (
            "unsupported-hook",
            "/body/work_binding/hook",
            json!("approval"),
        ),
        (
            "external-path",
            "/body/mounted_plan/source_id",
            json!("../outside"),
        ),
        (
            "policy-swap",
            "/body/closure",
            json!({"review":first,"approval":hooks}),
        ),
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
        let before = observe(db, c).await;
        assert!(
            owner
                .guarded("put-revision", key, &cmd(c, json!({"plan":null}), changed))
                .await
                .is_err(),
            "{key}"
        );
        assert_eq!(before, observe(db, c).await);
    }
}

#[tokio::test]
async fn casefile_work_declarations() {
    for (accepts, projects) in [(true, true), (false, true), (true, false), (false, false)] {
        // Never let acceptance of a result stand in for schema discovery.
        work_session(accepts, projects, true).await;
        work_session(accepts, projects, false).await;
    }
}

async fn work_session(accepts: bool, projects: bool, schema_only: bool) {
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
    let source = work_source(accepts, projects);
    assert_eq!(source == LEAF, accepts && projects);
    let [leaf, _, _, _] = editions(&source);
    let checked = owner.validate_definition(c, &leaf).await.unwrap();
    if !accepts || !projects {
        assert!(
            owner
                .validate_definition(c, &mount(&source, portable::FORMAT))
                .await
                .is_err()
        );
    }
    let [_, plan_source, _, _] = editions(&source);
    let [proposal, revision_b] = casefile_pair(&owner, c, &source).await;
    let first = proposal["body"]["work_binding"]["definition"].clone();
    let hooks = proposal["body"]["hook_bindings"]["review"]["definition"].clone();
    let a_pin = proposal["body"]["plan_pin"].clone();
    let roles = proposal["body"]["role_pins"].clone();
    let parsed = owner.validate_definition(c, &plan_source).await.unwrap();
    let role = checked["graph"]["provenance"]["nodes"]["do"]["executor"]["role"]
        .as_str()
        .unwrap();
    let reference: Reference =
        serde_json::from_value(json!({"scope":c.address,"id":first["id"],"rev":first["rev"]}))
            .unwrap();
    let description = owner
        .describe_casefile_process(c, &reference, "task")
        .await
        .unwrap();
    assert_eq!(description["digest"], checked["digest"]);
    assert_eq!(description["graph"], checked["graph"]);
    assert_eq!(description["source_id"], leaf.source_id);
    let graph = &description["graph"]["provenance"];
    assert_eq!(
        graph["nodes"]["done"]["outputs"]["summary"]["from"] == "do",
        projects,
        "projection declaration"
    );
    let mut stale = reference.clone();
    stale.rev = Some(Uuid::new_v4());
    let before = owner.process_checkpoint(c).await.unwrap();
    assert!(
        owner
            .describe_casefile_process(c, &stale, "task")
            .await
            .is_err()
    );
    assert!(
        owner
            .describe_casefile_process(c, &reference, "missing")
            .await
            .is_err()
    );
    assert_eq!(before, owner.process_checkpoint(c).await.unwrap());
    reject_drift(&mut s.admin, &owner, c, &proposal, &revision_b, role).await;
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
    for (key, mut changed) in [
        ("substituted-selector", launch(&first)),
        ("unscoped-guard", launch(&hooks)),
        ("bad-revision", launch(&first)),
    ] {
        match key {
            "substituted-selector" => changed.input["selector"] = json!("inspect"),
            "unscoped-guard" => {
                changed.input["_guard"] = json!({"hook":"review","owner":"ticket","cycle":1})
            }
            _ => changed.input["definition"]["rev"] = json!(Uuid::new_v4()),
        }
        let before = observe(&mut s.admin, c).await;
        assert!(
            owner
                .guarded("invoke-definition", key, &changed)
                .await
                .is_err(),
            "{key}"
        );
        assert_eq!(before, observe(&mut s.admin, c).await);
    }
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
    assert_eq!(dispatch["owner"], "owner");
    assert_eq!(dispatch["caller"], "owner");
    assert_eq!(dispatch["step"], "do");
    assert_eq!(dispatch["plan_pin"], a_pin);
    assert_eq!(dispatch["plan_mount"], plan_source.source_id);
    assert_eq!(dispatch["approved"], installed["active"]);
    assert_eq!(
        dispatch["executor"],
        checked["graph"]["provenance"]["nodes"]["do"]["executor"]
    );
    assert_eq!(dispatch["alias"], leaf.name);
    assert_eq!(dispatch["parameters"], json!({}));
    assert_eq!(dispatch["digest"], checked["digest"]);
    assert_eq!(dispatch["ordinal"], 1);
    assert_eq!(dispatch["dependent_pin"]["id"], dependent["id"]);
    assert_ne!(dispatch["dependent_pin"]["rev"], dependent["rev"]);
    assert_eq!(dispatch["invocation"], one["invocation"]["id"]);
    assert_eq!(dispatch["run"], one["run"]["id"]);
    let (a, grant) = acquire(&s, row).await;
    let probe = declared_result(&description["graph"]["provenance"]);
    assert_eq!(
        probe,
        if accepts {
            Ok(())
        } else {
            Err("missing accepts declaration at do")
        }
    );
    let inputs = &description["graph"]["provenance"]["nodes"]["done"]["outputs"];
    assert_eq!(
        *inputs,
        if projects {
            json!({"summary":{"type":"string","from":"do"}})
        } else {
            json!({})
        }
    );
    if schema_only {
        return;
    }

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
        wrong.input["submission"]["evidence"]["result"]["outputs"]["summary"] = json!(false);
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
    let caller = owner
        .show(c, one["invocation"]["id"].as_str().unwrap(), None)
        .await
        .unwrap();
    for field in [
        "owner",
        "subject",
        "hook",
        "selector",
        "alias",
        "approved",
        "plan_pin",
        "plan",
        "consumer_subject",
        "dependency_pin",
        "parameters",
        "generation",
        "definition",
    ] {
        assert_eq!(caller.body[field], dispatch[field], "{field}");
    }
    let prerequisite = owner
        .show(c, edge["id"].as_str().unwrap(), None)
        .await
        .unwrap();
    assert_eq!(json!(prerequisite.id.rev), edge["rev"]);
    assert_eq!(
        prerequisite.body["prerequisite"],
        dispatch["owner_pin"]["id"]
    );
    assert_eq!(
        prerequisite.body["dependent"],
        dispatch["dependent_pin"]["id"]
    );
    let dependent_row = owner
        .show(c, dispatch["dependent_pin"]["id"].as_str().unwrap(), None)
        .await
        .unwrap();
    assert_eq!(dependent_row.body["dependencies"], json!([edge]));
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

    let projected = projected_result(
        &public.body,
        &dispatch,
        &grant["attempt"],
        &ack.value["submission"],
    );
    assert_eq!(
        projected,
        if projects {
            Ok(())
        } else {
            Err("missing summary projection at done")
        }
    );
    let attempts = public.body["steps"]["do"]["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0]["attempt"], grant["attempt"]);
    assert_eq!(attempts[0]["submission"], ack.value["submission"]);
    assert_eq!(
        public.body["outputs"].as_object().unwrap().len(),
        usize::from(projects)
    );
    // Both revisions bind the same immutable prerequisite, even after a restart.
    if accepts && projects {
        let plan_b = owner
            .guarded(
                "put-revision",
                "revision-b",
                &cmd(c, json!({"plan":plan["rev"]}), revision_b),
            )
            .await
            .unwrap()
            .value;
        let next = owner
            .guarded(
                "propose-plan",
                "activate-b",
                &cmd(
                    c,
                    json!({(ACTIVE):installed["active"]["rev"],(POLICY):base["policy"]["rev"]}),
                    json!({"base":installed["active"],"plan":plan_b}),
                ),
            )
            .await
            .unwrap()
            .value;
        let launch_b = |candidate: &Value| {
            cmd(
                c,
                json!({(ACTIVE):next["active"]["rev"]}),
                json!({"definition":first,"plan":candidate,"target":"process","bindings":{}}),
            )
        };
        let checkpoint = owner.process_checkpoint(c).await.unwrap();
        assert!(
            owner
                .guarded("invoke-definition", "prior-plan", &launch_b(&plan))
                .await
                .is_err()
        );
        assert_eq!(checkpoint, owner.process_checkpoint(c).await.unwrap());
        let second = owner
            .guarded("invoke-definition", "two", &launch_b(&plan_b))
            .await
            .unwrap()
            .value;
        let work_b = &second["steps"]["do"]["occurrence"];
        let live = owner
            .show(c, work_b["id"].as_str().unwrap(), None)
            .await
            .unwrap();
        let caller = &live.body["dispatch"];
        assert_ne!(caller["plan"], plan);
        assert_eq!(caller["plan"], plan_b);
        assert_eq!(caller["approved"], next["active"]);
        assert_eq!(caller["owner_pin"], work);
        assert_eq!(caller["dependent_pin"], dispatch["dependent_pin"]);
        assert_eq!(caller["dependency_pin"], edge);
        assert_eq!(caller["definition"], first);
        assert_eq!(caller["selector"], "task");
        assert_eq!(caller["template"], dispatch["template"]);
        assert_ne!(caller["plan_pin"], dispatch["plan_pin"]);
        assert_ne!(caller["consumer_subject"], dispatch["consumer_subject"]);
        assert_eq!(
            caller["consumer_subject"],
            format!(
                "{:x}",
                <sha2::Sha256 as sha2::Digest>::digest(PLAN_B.as_bytes())
            )
        );
        let old = owner.process_result(c, &pin).await.unwrap();
        assert_eq!(old.body, stored.body);
    }
}

#[tokio::test]
async fn mounted_result_and_retry() {
    let s = retry_history().await;
    s.stop().await;
}

pub(super) async fn retry_history() -> Setup {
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
    s
}

#[tokio::test]
async fn native_edges_and_bindings_on_both_targets() {
    let mut s = Setup::decision_fixture().await;
    let policy = stage(&s, false).await;
    let api = s.http.casefile().await.unwrap();
    let c = &s.case;
    let mut request = mount(
        include_str!("../fixtures/definitions/checks.toml"),
        FORMATS[0],
    );
    request.source_id = "native/checks.toml".into();
    let catalog_cut = observe(&mut s.admin, c).await;
    let validated = api.validate_definition(c, &request).await.unwrap();
    assert_eq!(
        validated["digest"],
        "a8124424b7404c0930fa667eedad8ec83669bf194e063217ce7a1888b3a8629b"
    );
    assert_eq!(catalog_cut, observe(&mut s.admin, c).await);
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
        let initial = observe(&mut s.admin, c).await;
        let refused = api
            .guarded("invoke-definition", target, &request)
            .await
            .unwrap_err();
        assert!(matches!(refused, Error::Invalid), "{refused:?}");
        assert_eq!(initial, observe(&mut s.admin, c).await);
        request.input["bindings"]["repo"] = json!("shared");
        let issued = api
            .guarded("invoke-definition", target, &request)
            .await
            .unwrap()
            .value;
        let durable = observe(&mut s.admin, c).await;
        assert_ne!(initial, durable);
        let replay = api
            .guarded("invoke-definition", target, &request)
            .await
            .unwrap();
        assert_eq!(replay.value, issued);
        assert_eq!(durable, observe(&mut s.admin, c).await);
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
        assert_eq!(durable, observe(&mut s.admin, c).await);
    }
    s.require_dispatch(
        "native-bindings",
        &[
            ("validate-definition", "200", "read"),
            ("publish-definition", "200", "receipt"),
            ("invoke-definition", "200", "receipt"),
            ("show", "200", "read"),
        ],
    );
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
