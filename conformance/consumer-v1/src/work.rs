use super::*;
impl Live {
    async fn accept(
        submit_client: &Client,
        locator: Option<&PathBuf>,
        api: &CasefileClient<'_>,
        c: &Case,
        a: &V,
        run: &Resource,
    ) -> R {
        let grant_path = locator
            .ok_or("not_open")?
            .with_extension(sha(word(&a["attempt"])?.as_bytes()));
        let g: V = serde_json::from_slice(&fs::read(grant_path).map_err(|_| "not_claimed")?)
            .map_err(|_| "bad_locator")?;
        check(
            g["attempt"]["id"] == a["attempt"]
                && g["occurrence"]["id"] == a["occurrence"]
                && g["actor"] == a["actor"]
                && g["run_pin"]["id"] == a["run"]
                && g["address"] == c.address,
            "stale_attempt",
        )?;
        let expected = heads(&[
            &g["attempt"],
            &g["head"],
            &g["run"],
            &g["occurrence"],
            &g["run_pin"],
            &g["active"],
        ])?;
        let kind = word(&a["kind"])?;
        check(matches!(kind, "complete" | "fail"), "invalid_kind")?;
        let packet = if kind == "complete" {
            json!({"kind":kind,"outputs":a["outputs"],"result":a["result"]})
        } else {
            json!({"kind":kind,"reason":a["reason"]})
        };
        check(
            if kind == "complete" {
                a["outputs"].is_object() && a["result"].is_object()
            } else {
                word(&a["reason"]).is_ok()
            },
            "invalid_packet",
        )?;
        let hex = sha(packet.to_string().as_bytes());
        check(a["result_digest"] == hex, "wrong_digest")?;
        let task = resolve(api, c, &g["occurrence"]).await?;
        let d = &task.body["dispatch"];
        let mut evidence =
            json!({"report":packet.to_string(),"opaque":{"scope":"urn:synthetic:casefile"}});
        // An explicit omission exercises the provider's required typed evidence check.
        // Keep the checked report intact so it cannot fail local packet validation.
        if kind == "complete" && a["include_result"] != false {
            evidence["result"] = json!({"producer":d,"attempt":g["attempt"],"digest":d["digest"],"outputs":a["outputs"]});
        }
        let input = json!({"attempt":g["attempt"],"head":g["head"],"run":g["run"],"occurrence":g["occurrence"],"token":null,"base":g["active"],"submission":{"commit":hex[..40],"verdict":if kind=="complete"{"passed"}else{"failed"},"refs":[],"evidence":evidence,"amendment":null}});
        let delegate = submit_client.casefile().await.map_err(refusal)?;
        let call = delegate
            .guarded(
                "complete",
                &sha(word(&a["attempt"])?.as_bytes()),
                &cmd(c, expected, input),
            )
            .await
            .map_err(refusal)?;
        check(call.value["submission"].is_object(), "missing_receipt")?;
        Ok(
            json!({"ack":{"run":d["run"],"attempt":call.value["outcome"].get("attempt").unwrap_or(&g["attempt"]["id"]),"occurrence":call.value["occurrence"]["id"],"kind":kind,"result_digest":hex,"reason":a["reason"],"call":call.call_id,"transaction":call.transaction,"submission":call.value["submission"]},"replayed":json!(run.id.rev)!=g["run_pin"]["rev"]}),
        )
    }
    async fn outcome(api: &CasefileClient<'_>, c: &Case, row: &Resource) -> R {
        let r = &row.body;
        if env::var("CASEFILE_PUBLIC_MEMBERS").as_deref() == Ok("1") {
            let snapshot = api.case_evidence(c).await.map_err(refusal)?;
            Self::installed_decisions(api, c, snapshot.view().document()).await?;
        }
        let mut evidence = vec![];
        let mut attempts = vec![];
        for step in r["steps"].as_object().ok_or("missing_steps")?.values() {
            for a in step["attempts"].as_array().ok_or("missing_attempts")? {
                let record = resolve(api, c, &a["submission"]).await?;
                if env::var("CASEFILE_PUBLIC_MEMBERS").as_deref() == Ok("1") {
                    let reference = bpim::Reference {
                        id: record.id.id.clone(),
                        rev: Some(record.id.rev),
                        scope: Some(c.address.clone()),
                    };
                    let checked = api
                        .process_result(c, &reference)
                        .await
                        .map_err(|_| "process_result_read")?;
                    check(
                        checked.id == record.id && checked.body == record.body,
                        "settled_submission",
                    )?;
                }
                let packet: V =
                    serde_json::from_str(word(&record.body["submission"]["evidence"]["report"])?)
                        .map_err(|_| "bad_packet")?;
                let ack = json!({"run":row.id.id,"attempt":a["attempt"]["id"],"occurrence":step["occurrence"]["id"],"kind":packet["kind"],"result_digest":sha(packet.to_string().as_bytes()),"reason":packet["reason"]});
                attempts.push(ack.clone());
                evidence.push(json!({"attempt":a["attempt"]["id"],"result":packet["result"],"submitted_outputs":packet["outputs"],"outputs":record.body["projected"],"typed_result":record.body["submission"]["evidence"]["result"],"ack":ack,"record":record.id,"attempt_pin":a["attempt"],"producer":record.body["dispatch"],"digest":record.body["digest"],"submission":record.body["submission"]}));
            }
        }
        let done = r["state"] == "completed";
        let failed = r["state"] == "exhausted";
        Ok(
            json!({"run":row.id.id,"outcome":if done{"succeeded"}else if failed{"exhausted"}else if attempts.is_empty(){"running"}else{"retrying"},"success":done,"terminal":done||failed,"recorded":done||failed,"end":r["steps"]["done"]["occurrence"],"steps":r["steps"],"run_definition":r["invocation"],"outputs":r["outputs"],"attempts":attempts,"evidence":evidence,"state":r["state"],"head":row.id}),
        )
    }
}
const ALIASES: [&str; 4] = ["leaf", "a", "b", "checks"];
fn rel(pin: &V) -> R<String> {
    Ok(format!("{}@{}", pinned(pin)?, word(&pin["rev"])?))
}
fn reference(id: &str, c: &Case) -> R<Reference> {
    let (name, r) = id.split_once('@').ok_or("invalid_pin")?;
    Ok(Reference {
        id: name.to_string(),
        rev: Some(r.parse().map_err(|_| "invalid_pin")?),
        scope: Some(c.address.clone()),
    })
}
fn prop(x: &Resource) -> R {
    let alias =
        x.id.id
            .strip_prefix("definition/")
            .ok_or("bad_definition")?;
    let source = word(&x.body["source"])?;
    Ok(json!({
        "definition":rel(&json!(x.id))?,
        "alias":alias,
        "source":source,
        "source_id":x.body["source_id"],
        "format":x.body["format"],
        "source_sha256":sha(source.as_bytes()),
        "digest":x.body["digest"]
    }))
}
async fn mount(api: &CasefileClient<'_>, c: &Case, name: &str, source: String) -> R {
    let doc = Definition {
        name: name.to_string(),
        source_id: format!("cases/{name}.edn"),
        source,
        format: if matches!(name, "a" | "b") {
            portable::CASEFILE_PLAN.into()
        } else {
            portable::CASEFILE.into()
        },
    };
    let report = api.validate_definition(c, &doc).await.map_err(|error| {
        if matches!(&error, bpim::Error::Definition { cause, .. } if cause=="missing-field") {
            "missing_field"
        } else {
            refusal(error)
        }
    })?;
    let id = format!("definition/{name}");
    let reference = write(
        api,
        c,
        "publish-definition",
        &format!("mount-{name}"),
        json!({(id):null}),
        json!(doc),
    )
    .await?;
    let raw = resolve(api, c, &reference).await?;
    check(
        raw.body["source"] == doc.source && raw.body["digest"] == report["digest"],
        "wrong_mount",
    )?;
    prop(&raw)
}
async fn owner_plan(
    api: &CasefileClient<'_>,
    c: &Case,
    plan: &str,
    inputs: &Path,
    options: &V,
) -> R {
    let get = |alias: &str| format!("definition/{alias}");
    let leaf = show(api, c, &get("leaf")).await?;
    let review = show(api, c, &get("checks")).await?;
    let edition = show(api, c, &get(plan)).await?;
    let names = &options["names"];
    let step = names["work_step"].as_str().unwrap_or("do");
    let role = word(&leaf.body["graph"]["provenance"]["nodes"][step]["executor"]["role"])?;
    let mut roles = json!({});
    for (id, path, file) in [
        ("role-input", role, "worker.md"),
        ("agent-input", "roles/audit.md", "audit.md"),
        ("human-input", "roles/observer.md", "observer.md"),
    ] {
        let path = options["roles"][id]["role"].as_str().unwrap_or(path);
        let file = if options["roles"].is_object() {
            if id == "human-input" && options["roles"][id].is_null() {
                continue;
            }
            word(&options["roles"][id]["file"])?
        } else {
            file
        };
        let path_on_disk = inputs
            .join(file)
            .canonicalize()
            .map_err(|_| "missing_role")?;
        check(path_on_disk.starts_with(inputs), "input_scope")?;
        let note = fs::read_to_string(path_on_disk).map_err(|_| "missing_role")?;
        if options["roles"].is_object() {
            check(
                options["roles"][id]["sha256"] == sha(note.as_bytes()),
                "wrong_pin",
            )?;
        }
        let pin = write(
            api,
            c,
            "put-revision",
            id,
            json!({(id):null}),
            json!({"id":id,"kind":"input","body":{"path":path,"source":note}}),
        )
        .await?;
        roles[path] = json!({"pin":pin,"digest":sha(note.as_bytes())});
    }
    let leaf = leaf.id;
    let review = review.id;
    let mut edition_source = json!({});
    for k in ["format", "source_id", "source"] {
        edition_source[k] = edition.body[k].clone();
    }
    edition_source["name"] = json!(plan);
    let subject = names["owner"].as_str().unwrap_or("ticket");
    let dependent = names["dependent"].as_str().unwrap_or("publish");
    let hook = names["work_hook"].as_str().unwrap_or("work");
    let mut definition = json!({"id":"plan","kind":"plan","body":{
        "formula_pins":[leaf,review],"closure":{"review":review,"approval":review,"reviewer":env::var("STORY_VOTER").unwrap_or_else(|_|"reviewer".to_owned())},
        "plan_pin":edition.id,"hook_bindings":{"review":{"definition":review,"selector":names["review_process"].as_str().unwrap_or("inspect")},"approval":{"definition":review,"selector":names["approval_process"].as_str().unwrap_or("signoff")}},
        "role_pins":roles,"mounted_plan":edition_source,"dependent":dependent,"work_binding":{"definition":leaf,"selector":names["work_process"].as_str().unwrap_or("task"),"hook":hook},"owner":"controller","subject":subject,"hook":hook}});
    if names["required_hook"] == "review" {
        definition["body"]["hook_bindings"]["review"]["required"] = json!(true);
    }
    let pinned = write(
        api,
        c,
        "put-revision",
        "install-plan",
        json!({"plan":null}),
        definition,
    )
    .await?;
    let active = json!(show(api, c, ACTIVE).await?.id);
    let policy = json!(show(api, c, POLICY).await?.id);
    let activation = write(
        api,
        c,
        "propose-plan",
        "select",
        heads(&[&active, &policy])?,
        json!({"base":active,"plan":pinned}),
    )
    .await?;
    Ok(
        json!({"plan":pinned,"active":activation["active"],"edition":edition.id,"stored":show(api,c,"plan").await?.body}),
    )
}
fn key() -> String {
    Uuid::new_v4().to_string()
}
impl Live {
    pub async fn work(&self, op: &str, a: &V) -> R {
        let api = self.http.casefile().await.map_err(refusal)?;
        let c = self.case.as_ref().ok_or("not_open")?;
        let root = &self.root;
        let locator = self.locator.as_ref();
        match op {
            "mount" => {
                let path = PathBuf::from(word(&a["path"])?)
                    .canonicalize()
                    .map_err(|_| "missing_input")?;
                check(path.starts_with(root), "input_scope")?;
                let name = word(&a["alias"])?;
                check(ALIASES.contains(&name), "unsupported_alias")?;
                let source = fs::read_to_string(path).map_err(|_| "invalid_source")?;
                check(
                    a["sha256"].is_null() || a["sha256"] == sha(source.as_bytes()),
                    "wrong_pin",
                )?;
                if let Some(profile) = a.get("profile") {
                    let advertised = api.definition_profile(c).await.map_err(refusal)?;
                    check(profile == &advertised["casefile"], "incompatible")?;
                }
                mount(&api, c, name, source).await
            }
            "mounts" => {
                let list = api.casefile_mounts(c).await.map_err(refusal)?;
                Ok(json!({"mounts":list.iter().map(prop).collect::<R<Vec<V>>>()?}))
            }
            "describe" => {
                let reference = reference(word(&a["definition"])?, c)?;
                let selector = word(&a["process"])?;
                let graph = api
                    .describe_casefile_process(c, &reference, selector)
                    .await
                    .map_err(refusal)?;
                let stored = api
                    .show(c, &reference.id, reference.rev)
                    .await
                    .map_err(refusal)?;
                check(
                    graph["digest"] == stored.body["digest"]
                        && &graph["graph"]
                            == stored.body["graph"]
                                .get("processes")
                                .map(|all| &all[selector])
                                .unwrap_or(&stored.body["graph"])
                        && graph["source_id"] == stored.body["source_id"],
                    "wrong_provenance",
                )?;
                let n = word(&a["element"])?;
                let source = &graph["graph"]["provenance"];
                let task = &source["nodes"][n];
                check(task.is_object(), "not_found")?;
                Ok(
                    json!({"definition":a["definition"],"process":a["process"],"element":n,"source_id":graph["source_id"],"role":task["executor"]["role"],"accepts":task["accepts"],"digest":graph["digest"],"provenance":source}),
                )
            }
            "record" => {
                let row = resolve(&api, c, &a["pin"]).await?;
                Ok(json!(row))
            }
            "create_owner" => {
                let install =
                    owner_plan(&api, c, a["edition"].as_str().unwrap_or("a"), root, a).await?;
                let mut created = Vec::new();
                for id in [
                    word(&install["stored"]["subject"])?,
                    word(&install["stored"]["dependent"])?,
                ] {
                    let issued = write(
                        &api,
                        c,
                        "create-occurrence",
                        id,
                        json!({(id):null,(ACTIVE):install["active"]["rev"]}),
                        json!({"id":id,"plan":install["plan"],"inputs":[],"guidance":[]}),
                    )
                    .await?;
                    created.push(issued);
                }
                let edge = write(
                    &api,
                    c,
                    "add-dependency",
                    "order",
                    heads(&[&created[0], &created[1]])?,
                    json!({"dependent":pinned(&created[1])?,"prerequisite":pinned(&created[0])?}),
                )
                .await?;
                Ok(
                    json!({"owner":created[0]["id"],"dependent":created[1]["id"],"plan":rel(&install["edition"])?,"plan_pin":install["plan"],"dependency":edge,"stored":install["stored"],"occurrences":created}),
                )
            }
            "invoke" => {
                let plan = show(&api, c, "plan").await?;
                let body = &plan.body;
                let def = &body["work_binding"]["definition"];
                check(
                    a["owner"] == body["subject"]
                        && a["plan"] == rel(&body["plan_pin"])?
                        && a["definition"] == rel(def)?
                        && a["process"] == body["work_binding"]["selector"]
                        && a["hook"] == body["hook"]
                        && a["generation"] == c.generation
                        && a["params"].is_object(),
                    "wrong_pin",
                )?;
                let active = json!(show(&api, c, ACTIVE).await?.id);
                let created=write(&api,c,"invoke-definition","work",heads(&[&active])?,json!({"definition":def,"plan":plan.id,"target":"process","bindings":a["params"]})).await?;
                Ok(json!({"run":created["run"]["id"],"invocation":created["invocation"]}))
            }
            "caller" | "outcome" | "ready" | "claim" | "submit" => {
                let run_id = word(&a["run"])?;
                let r = show(&api, c, run_id).await.map_err(|_| "read_run")?;
                let run = &r.body;
                let steps = run["steps"].as_object().ok_or("missing_steps")?;
                if op == "outcome" {
                    return Self::outcome(&api, c, &r).await;
                }
                let step = steps
                    .get(a["element"].as_str().unwrap_or("do"))
                    .ok_or("unknown_step")?;
                let task = &step["occurrence"];
                let row = resolve(&api, c, task).await.map_err(|_| "read_step")?;
                let dispatch = &row.body["dispatch"];
                check(dispatch["run"] == run_id, "wrong_run")?;
                let who = word(&dispatch["subject"])?;
                if op == "caller" {
                    let invocation = show(&api, c, word(&dispatch["invocation"])?).await?;
                    let body = invocation.body;
                    return Ok(
                        json!({"run":run_id,"owner":body["subject"],"plan":rel(&body["plan_pin"])?,"definition":rel(&body["definition"])?,"process":body["selector"],"hook":body["hook"],"generation":dispatch["generation"],"params":body["parameters"],"observed":body}),
                    );
                }
                let worker = self.worker.casefile().await.map_err(refusal)?;
                if op == "ready" {
                    let jobs = worker.ready(c).await.map_err(|_| "worker_ready")?;
                    let mut rows = vec![];
                    for t in jobs.ready {
                        if t.id == pinned(task)? && json!(t.rev) == task["rev"] {
                            rows.push(json!({"run":run_id,"occurrence":t.id,"element":dispatch["step"],"dispatch":dispatch,"head":task}))
                        }
                    }
                    return Ok(json!({"occurrences":rows}));
                }
                if op == "submit" {
                    return Self::accept(&self.submitter, locator, &api, c, a, &r).await;
                }
                check(
                    a["occurrence"] == task["id"]
                        && a["actor"] == env::var("STORY_ACTOR").map_err(|_| "configuration")?,
                    "invalid_actor",
                )?;
                let assignment = key();
                let mut expected = heads(&[task])?;
                expected[format!("workflow/run/{assignment}")] = V::Null;
                let auth=write(&api,c,"authorize-run",&assignment,expected,json!({"run":assignment,"occurrence":task,"worker":a["actor"],"submitter":"outsider"})).await?;
                let slot = format!("workflow/ownership/{}", pinned(task)?);
                let mut expected = heads(&[&auth, task])?;
                if step["attempts"].as_array().is_some_and(|a| !a.is_empty()) {
                    expected[&slot] = json!(show(&api, c, &slot).await?.id.rev);
                } else {
                    expected[&slot] = V::Null;
                }
                let lease = write(
                    &worker,
                    c,
                    "claim",
                    &key(),
                    expected,
                    json!({"run":assignment,"occurrence":task,"duration_seconds":300}),
                )
                .await?;
                if env::var("CASEFILE_PUBLIC_MEMBERS").as_deref() == Ok("1") {
                    let attempt = serde_json::from_value(lease["attempt"].clone())
                        .map_err(|_| "attempt_reference")?;
                    let observed = serde_json::from_value(lease["head"].clone())
                        .map_err(|_| "head_reference")?;
                    let reader = self.submitter.casefile().await.map_err(refusal)?;
                    let context = reader
                        .submission_context(c, &attempt, &observed)
                        .await
                        .map_err(|_| "active_context")?;
                    check(
                        context["attempt"] == lease["attempt"] && context["head"] == lease["head"],
                        "submission_binding",
                    )?;
                }
                let receipt = json!({"attempt":lease["attempt"],"head":lease["head"],"run":auth,"occurrence":task,"address":c.address,"run_pin":r.id,"active":dispatch["approved"],"actor":a["actor"]});
                private(
                    &locator
                        .ok_or("not_open")?
                        .with_extension(sha(word(&lease["attempt"]["id"])?.as_bytes())),
                    &receipt,
                )?;
                Ok(
                    json!({"attempt":lease["attempt"]["id"],"occurrence":task["id"],"run":run_id,"owner":who,"dispatch":dispatch}),
                )
            }
            _ => Err("unsupported"),
        }
    }
}
