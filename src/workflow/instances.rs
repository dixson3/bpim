use super::*;

impl Work<'_> {
    pub(super) fn publish(&mut self, a: &Value, managed: bool) -> Result<Value> {
        let request: Definition = serde_json::from_value(a.clone())
            .map_err(|_| definitions::bad("arguments", "invalid-arguments"))?;
        let body = if managed {
            definitions::portable::validate(&request)?
        } else {
            definitions::validate(&request)?
        };
        if request.format == definitions::portable::PLAN {
            return Err(Error::Invalid);
        }
        let id = format!("definition/{}", request.name);
        if let Some(r) = self.history.values().find(|r| {
            r.id.id == id
                && r.kind == "bpim/workflow-definition"
                && ["profile", "source_id", "format", "source", "digest"]
                    .iter()
                    .all(|k| r.body[*k] == body[*k])
        }) {
            return Ok(pin(r));
        }
        Ok(self.write(&id, "workflow-definition", body))
    }
    pub(super) fn invoke(&mut self, args: &Value, managed: bool) -> Result<Value> {
        let definition = &args["definition"];
        let plan = &args["plan"];
        let target = &args["target"];
        let edition = self.pinned(definition, "workflow-definition")?.body.clone();
        let approved = self.pinned(plan, "plan")?;
        let role_pins = approved.body["role_pins"].clone();
        self.check_plan(plan)?;
        if managed || self.active().is_some() {
            require(
                approved.body["formula_pins"]
                    .as_array()
                    .is_some_and(|pins| pins.contains(definition)),
                "formula-not-authorized",
            )?
        }
        let mounted = matches!(
            edition["profile"].as_str(),
            Some(definitions::portable::PROFILE | definitions::portable::CASEFILE_PROFILE)
        );
        if edition["profile"] != definitions::PROFILE && !mounted {
            return Err(Error::Parameter("unsupported-profile"));
        }
        let source_graph = &edition["graph"];
        let selection = if let Some(processes) = source_graph.get("processes") {
            let hook = string(&args["_guard"]["hook"])?;
            let binding = &approved.body["hook_bindings"][hook];
            let selector = string(&binding["selector"])?.to_owned();
            require(
                edition["format"] == definitions::portable::CASEFILE
                    && binding["definition"] == *definition
                    && processes.get(&selector).is_some(),
                "formula-not-authorized",
            )?;
            Some(selector)
        } else {
            None
        };
        require(
            edition["format"] != definitions::portable::CASEFILE_PLAN,
            "formula-not-authorized",
        )?;
        let graph = selection.as_deref().map_or(source_graph, |selector| {
            &source_graph["processes"][selector]
        });
        if mounted {
            require(managed && target == "process", "formula-not-authorized")?;
        }
        let bindings =
            serde_json::from_value(args["bindings"].clone()).map_err(|_| Error::Invalid)?;
        let bound = definitions::bind(graph, string(&edition["format"])?, &bindings)?;
        let invocation_id = format!("invocation-{}", Uuid::new_v4());
        let mut template = Value::Null;
        let mut run_id = None;
        if target == "process" {
            let name = format!(
                "template/{}",
                hash(&format!(
                    "{}:{}:{}{}",
                    string(&definition["id"])?,
                    string(&definition["rev"])?,
                    definitions::COMPILER,
                    selection
                        .as_ref()
                        .map(|value| format!("/{value}"))
                        .unwrap_or_default()
                ))
            );
            template = if let Some(previous) = self.heads.get(&name) {
                pin(previous)
            } else {
                self.write(
                    &name,
                    "process-definition",
                    json!({"compiler":definitions::COMPILER,"definition":definition,"graph":graph}),
                )
            };
            run_id = Some(format!("run-{}", Uuid::new_v4()));
        }
        let mut ids = BTreeMap::new();
        let mut dependencies = BTreeMap::new();
        for step in array(&bound["steps"])? {
            let name = string(&step["id"])?;
            ids.insert(name, format!("work-{}", Uuid::new_v4()));
            dependencies.insert(name, vec![]);
        }
        for edge in array(&graph["edges"])? {
            let to = string(&edge["to"])?;
            let from = string(&edge["from"])?;
            let reference=self.write(&fresh("dependency"),"dependency",json!({"dependent":ids[to],"prerequisite":ids[from],"source":edge,"invocation":invocation_id}));
            dependencies
                .get_mut(to)
                .ok_or(Error::Installation)?
                .push(reference);
        }
        let mut dispatch = json!({"invocation":invocation_id,"definition":definition,"target":target,"run":run_id,"template":template});
        if managed {
            let approved = self.pinned(plan, "plan")?;
            dispatch["owner"] = json!(self.session.principal);
            dispatch["origin"] = json!(self.case.address);
            dispatch["owner_ref"] = approved.body["owner"].clone();
            dispatch["subject"] = approved.body["subject"].clone();
            dispatch["hook"] = approved.body["hook"].clone();
            dispatch["plan"] = plan.clone();
            if edition["format"] == definitions::portable::CASEFILE {
                let mount = &approved.body["mounted_plan"];
                require(
                    mount["format"] == definitions::portable::CASEFILE_PLAN,
                    "formula-not-authorized",
                )?;
                self.check_roles(graph, &role_pins)?;
            }
            if let Some(selector) = selection {
                dispatch["selector"] = json!(selector);
            }
            if let Some(gate) = args.get("_guard") {
                dispatch["guard"] = gate.clone();
                dispatch["subject"] = gate["owner"].clone();
                dispatch["hook"] = gate["hook"].clone();
            } else if let Some(mount) = approved.body.get("mounted_plan") {
                let request: Definition =
                    serde_json::from_value(mount.clone()).map_err(|_| Error::Invalid)?;
                // Bind the human-approved mount to one immutable edition. Two
                // approved revisions under one logical path would be ambiguous.
                let mut candidates = 0;
                for reference in array(&approved.body["formula_pins"])? {
                    let formula = self.pinned(reference, "workflow-definition")?;
                    if formula.body["source_id"] == edition["source_id"] {
                        candidates += 1;
                    }
                }
                require(candidates == 1, "formula-not-authorized")?;
                let parsed = definitions::portable::validate(&request)?;
                if request.format == definitions::portable::CASEFILE_PLAN {
                    let binding = &approved.body["work_binding"];
                    let dependency = &parsed["graph"]["dependency"];
                    let provenance = &graph["provenance"];
                    require(
                        edition["format"] == definitions::portable::CASEFILE
                            && binding["definition"] == *definition
                            && binding["selector"] == provenance["process"]
                            && binding["hook"] == dispatch["hook"]
                            && dispatch["subject"] == dependency["owner"]
                            && approved.body["dependent"] == dependency["dependent"],
                        "formula-not-authorized",
                    )?;
                    dispatch["selector"] = binding["selector"].clone();
                    let parent = string(&dependency["owner"])?;
                    let child = string(&dependency["dependent"])?;
                    let owner = self.occurrence(parent)?;
                    let dependent = self.occurrence(child)?;
                    require(
                        owner.body["plan"] == *plan && dependent.body["plan"] == *plan,
                        "formula-not-authorized",
                    )?;
                    let mut matches = self.heads.values().filter(|edge| {
                        edge.kind == "bpim/dependency"
                            && edge.body["dependent"] == child
                            && edge.body["prerequisite"] == parent
                    });
                    let edge = matches
                        .next()
                        .ok_or(Error::Guard("formula-not-authorized"))?;
                    require(
                        matches.next().is_none()
                            && array(&dependent.body["dependencies"])?.contains(&pin(edge)),
                        "formula-not-authorized",
                    )?;
                    dispatch["dependency_pin"] = pin(edge);
                    dispatch["owner_pin"] = pin(owner);
                    dispatch["dependent_pin"] = pin(dependent);
                    dispatch["dependency"] = dependency.clone();
                    dispatch["consumer_subject"] = parsed["digest"].clone();
                } else {
                    require(
                        request.format == definitions::portable::PLAN,
                        "formula-not-authorized",
                    )?;
                    let item = &parsed["graph"]["issues"][string(&dispatch["subject"])?];
                    require(
                        item["process"] == edition["source_id"]
                            && edition["format"] == definitions::portable::FORMAT
                            && item["hook"] == dispatch["hook"]
                            && !item.is_null(),
                        "formula-not-authorized",
                    )?;
                }
                dispatch["plan_digest"] = parsed["digest"].clone();
                dispatch["plan_mount"] = parsed["source_id"].clone();
            }
            dispatch["caller"] = json!(self.session.principal);
            dispatch["generation"] = json!(self.case.generation);
            dispatch["case"] = json!(self.case.id);
            dispatch["digest"] = edition["digest"].clone();
            dispatch["mount"] = edition["source_id"].clone();
            dispatch["parameters"] = bound["resolved"].clone();
            dispatch["approved"] = self
                .active()
                .map(pin)
                .ok_or(Error::Guard("plan-not-active"))?;
        }

        if mounted {
            dispatch["ordinal"] = json!(1);
        }
        let mut steps = json!({});
        for step in array(&bound["steps"])? {
            let name = string(&step["id"])?;
            let mut linkage = dispatch.clone();
            linkage["step"] = json!(name);
            if mounted {
                linkage["executor"] = graph["provenance"]["nodes"][name]["executor"].clone();
                if edition["format"] == definitions::portable::CASEFILE {
                    let role = string(&linkage["executor"]["role"])?;
                    linkage["role_pin"] = role_pins[role].clone();
                }
            }
            let provenance = graph["provenance"]["nodes"]
                .get(name)
                .cloned()
                .unwrap_or_else(|| json!({"locator":step["locator"]}));
            let input = self.write(
                &fresh("bound"),
                "input",
                json!({"dispatch":linkage,"step":step,"provenance":provenance}),
            );
            let state = if args["_guard"]["hook"] == "approval" {
                "observing"
            } else {
                "open"
            };
            let work=self.write(&ids[name],"occurrence",json!({"state":state,"plan":plan,"inputs":[input],"guidance":[],"dependencies":dependencies[name],"dispatch":linkage,"bound_input":input}));
            steps[name] = json!({"occurrence":work,"input":input,"state":state});
            if mounted {
                steps[name]["attempts"] = json!([]);
            }
        }
        let run=run_id.map(|id|{
            let mut body=json!({"template":template,"invocation":invocation_id,"plan":plan,"steps":steps,"bindings":bound["resolved"]});
            if mounted {
                body["state"]=json!("open");
                body["outputs"]=json!({});
                body["context"]=dispatch.clone();
            }
            self.write(&id,"process-run",body)
        });
        dispatch["run"] = json!(run);
        dispatch["plan"] = plan.clone();
        dispatch["steps"] = steps.clone();
        for field in ["source_id", "format", "digest"] {
            dispatch["source"][field] = edition[field].clone()
        }
        for field in ["supplied", "resolved", "defaulted"] {
            dispatch["bindings"][field] = bound[field].clone()
        }
        dispatch["provenance"] = graph["provenance"].clone();
        dispatch["description"] = bound["description"].clone();
        let invocation = self.write(&invocation_id, "invocation", dispatch);
        Ok(
            json!({"invocation":invocation,"target":target,"template":template,"run":run,"steps":steps}),
        )
    }
}
