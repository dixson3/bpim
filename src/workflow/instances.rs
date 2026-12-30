use super::*;

impl Work<'_> {
    pub(super) fn publish(&mut self, a: &Value) -> Result<Value> {
        let request: Definition = serde_json::from_value(a.clone())
            .map_err(|_| definitions::bad("arguments", "invalid-arguments"))?;
        let body = definitions::validate(&request)?;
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
    pub(super) fn invoke(&mut self, args: &Value) -> Result<Value> {
        let definition = &args["definition"];
        let plan = &args["plan"];
        let target = &args["target"];
        let edition = self.pinned(definition, "workflow-definition")?.body.clone();
        let approved = self.pinned(plan, "plan")?;
        self.check_plan(plan)?;
        if self.active().is_some() {
            require(
                approved.body["formula_pins"]
                    .as_array()
                    .is_some_and(|pins| pins.contains(definition)),
                "formula-not-authorized",
            )?
        }
        if edition["profile"] != definitions::PROFILE {
            return Err(Error::Parameter("unsupported-profile"));
        }
        let graph = &edition["graph"];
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
                    "{}:{}:{}",
                    string(&definition["id"])?,
                    string(&definition["rev"])?,
                    definitions::COMPILER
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
        let mut steps = json!({});
        for step in array(&bound["steps"])? {
            let name = string(&step["id"])?;
            let mut linkage = dispatch.clone();
            linkage["step"] = json!(name);
            let provenance = graph["provenance"]["nodes"]
                .get(name)
                .cloned()
                .unwrap_or_else(|| json!({"locator":step["locator"]}));
            let input = self.write(
                &fresh("bound"),
                "input",
                json!({"dispatch":linkage,"step":step,"provenance":provenance}),
            );
            let work=self.write(&ids[name],"occurrence",json!({"state":"open","plan":plan,"inputs":[input],"guidance":[],"dependencies":dependencies[name],"dispatch":linkage,"bound_input":input}));
            steps[name] = json!({"occurrence":work,"input":input,"state":"open"});
        }
        let run=run_id.map(|id|self.write(&id,"process-run",json!({"template":template,"invocation":invocation_id,"plan":plan,"steps":steps,"bindings":bound["resolved"]})));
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
