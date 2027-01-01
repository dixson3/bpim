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
    /// Bind an approved source revision to the witnessed, immutable prerequisite.
    /// A later approval can reuse the original occurrences, but cannot rename
    /// either endpoint or replace their edge with an equal-looking document.
    fn casefile_context(
        &self,
        approved: &Value,
        plan: &Value,
        gate: Option<&Value>,
    ) -> Result<Value> {
        let source = self.pinned(&approved["plan_pin"], "workflow-definition")?;
        let dependency = &source.body["graph"]["dependency"];
        let mut dispatch = json!({"plan_pin":approved["plan_pin"],"plan_mount":source.body["source_id"],"plan_digest":source.body["digest"],"consumer_subject":source.body["digest"],"dependency":dependency});
        let parent = string(&dependency["owner"])?;
        let child = string(&dependency["dependent"])?;
        let owner = self.occurrence(parent)?;
        let dependent = self.occurrence(child)?;
        require(
            owner.body["plan"] == dependent.body["plan"],
            "formula-not-authorized",
        )?;
        if owner.body["plan"] != *plan {
            let prior = self.pinned(&owner.body["plan"], "plan")?;
            require(
                prior.body["mounted_plan"]["format"] == definitions::portable::CASEFILE_PLAN
                    && prior.body["subject"] == parent
                    && prior.body["dependent"] == child
                    && prior.body["hook"] == approved["hook"],
                "formula-not-authorized",
            )?;
        }
        if let Some(guard) = gate {
            require(
                guard["owner"] == parent
                    && guard["cycle"].as_u64().is_some_and(|n| n > 0)
                    && guard["subject"].is_string(),
                "formula-not-authorized",
            )?;
            dispatch["cycle"] = guard["cycle"].clone();
        } else {
            require(
                owner.body["state"] == "open"
                    && dependent.body["state"] == "open"
                    && !self.blocked(owner),
                "formula-not-authorized",
            )?;
        }
        let edges = array(&dependent.body["dependencies"])?;
        require(
            edges.len() == 1 && array(&owner.body["dependencies"])?.is_empty(),
            "formula-not-authorized",
        )?;
        let edge = self.pinned(&edges[0], "dependency")?;
        require(
            edge.body["dependent"] == child
                && edge.body["prerequisite"] == parent
                && pin(edge) == edges[0],
            "formula-not-authorized",
        )?;
        dispatch["dependency_pin"] = pin(edge);
        dispatch["owner_pin"] = pin(owner);
        dispatch["dependent_pin"] = pin(dependent);

        Ok(dispatch)
    }
    fn casefile_selector<'a>(
        policy: &'a Value,
        definition: &Value,
        source: &Value,
        gate: Option<&Value>,
    ) -> Result<&'a str> {
        let binding = if let Some(guard) = gate {
            let hook = string(&guard["hook"])?;
            require(
                matches!(hook, "review" | "approval") && source["processes"].is_object(),
                "formula-not-authorized",
            )?;
            &policy["hook_bindings"][hook]
        } else {
            require(
                source.get("processes").is_none()
                    && policy["work_binding"]["hook"] == policy["hook"],
                "formula-not-authorized",
            )?;
            &policy["work_binding"]
        };
        require(
            binding["definition"] == *definition,
            "formula-not-authorized",
        )?;
        string(&binding["selector"])
    }
    pub(super) fn invoke(&mut self, args: &Value, managed: bool) -> Result<Value> {
        self.invoke_with_parent(args, managed, None)
    }

    pub(super) fn invoke_with_parent(
        &mut self,
        args: &Value,
        managed: bool,
        origin_link: Option<&Value>,
    ) -> Result<Value> {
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
        require(
            edition["format"] != definitions::portable::CASEFILE_PLAN,
            "formula-not-authorized",
        )?;
        let casefile = edition["format"] == definitions::portable::CASEFILE;
        let selection = if casefile {
            Some(
                Self::casefile_selector(
                    &approved.body,
                    definition,
                    source_graph,
                    args.get("_guard"),
                )?
                .to_owned(),
            )
        } else {
            None
        };
        let graph = match selection.as_deref() {
            Some(selector) => definitions::portable::select_process(&edition, selector)?,
            None => source_graph,
        };
        if mounted {
            require(managed && target == "process", "formula-not-authorized")?;
        }
        let mut bindings: BTreeMap<String, String> =
            serde_json::from_value(args["bindings"].clone()).map_err(|_| Error::Invalid)?;
        let mut context = Value::Null;
        if casefile {
            let policy = &approved.body;
            require(
                policy["mounted_plan"]["format"] == definitions::portable::CASEFILE_PLAN,
                "formula-not-authorized",
            )?;
            self.check_roles(graph, &role_pins, args["_guard"]["hook"] == "approval")?;
            context = self.casefile_context(policy, plan, args.get("_guard"))?;
            if graph["parameters"].get("subject").is_some() {
                let subject = string(&context["consumer_subject"])?;
                require(
                    bindings.get("subject").is_none_or(|given| given == subject),
                    "formula-not-authorized",
                )?;
                bindings.insert("subject".to_owned(), subject.to_owned());
            }
        }
        let mut bound = definitions::bind(graph, string(&edition["format"])?, &bindings)?;
        // The hook's signed subject is provider context, never an extra source
        // declaration. Validate caller arguments against the stored edition first.
        if casefile && matches!(args["_guard"]["hook"].as_str(), Some("review" | "approval")) {
            bound["resolved"]["subject"] = json!(string(&context["consumer_subject"])?);
        }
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
            let mut compiled =
                json!({"compiler":definitions::COMPILER,"definition":definition,"graph":graph});
            if let Some(selector) = &selection {
                compiled["selector"] = json!(selector);
            }
            template = if let Some(previous) = self.heads.get(&name) {
                if casefile {
                    require(previous.body == compiled, "formula-not-authorized")?;
                }
                pin(previous)
            } else {
                self.write(&name, "process-definition", compiled)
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
        if let Some(origin) = origin_link {
            dispatch["parent_link"] = origin.clone();
        }
        if managed {
            let approved = self.pinned(plan, "plan")?;
            dispatch["owner"] = json!(self.session.principal);
            dispatch["origin"] = json!(self.case.address);
            dispatch["owner_ref"] = approved.body["owner"].clone();
            dispatch["subject"] = approved.body["subject"].clone();
            dispatch["hook"] = approved.body["hook"].clone();
            dispatch["plan"] = plan.clone();
            if let Some(fields) = context.as_object() {
                dispatch
                    .as_object_mut()
                    .ok_or(Error::Invalid)?
                    .extend(fields.clone());
                dispatch["selector"] = graph["provenance"]["process"].clone();
                dispatch["alias"] = json!(
                    string(&definition["id"])?
                        .strip_prefix("definition/")
                        .ok_or(Error::Invalid)?
                );
            }
            if let Some(link) = origin_link {
                dispatch["subject"] = link["owner"]["id"].clone();
                dispatch["hook"] = link["hook"].clone();
                dispatch["cycle"] = link["cycle"].clone();
                dispatch["consumer_subject"] = link["subject"].clone();
            } else if let Some(gate) = args.get("_guard") {
                dispatch["guard"] = gate.clone();
                dispatch["subject"] = gate["owner"].clone();
                dispatch["hook"] = gate["hook"].clone();
            } else if let Some(mount) = approved
                .body
                .get("mounted_plan")
                .filter(|_| context.is_null())
            {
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
                if casefile && linkage["executor"].get("role").is_some() {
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
