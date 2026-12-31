use super::*;

impl Work<'_> {
    pub(super) fn put(&mut self, a: &Value) -> Result<Value> {
        let id = string(&a["id"])?;
        let kind = string(&a["kind"])?;
        if self
            .heads
            .get(id)
            .is_some_and(|r| r.kind != format!("bpim/{kind}"))
        {
            return Err(Error::Guard("resource-conflict"));
        }
        if kind == "plan"
            && let Some(pins) = a["body"].get("formula_pins")
        {
            for r in array(pins)? {
                self.pinned(r, "workflow-definition")?;
            }
        }
        Ok(self.write(id, kind, a["body"].clone()))
    }
    pub(super) fn create(&mut self, a: &Value) -> Result<Value> {
        let id = string(&a["id"])?;
        require(!self.heads.contains_key(id), "resource-conflict")?;
        self.pinned(&a["plan"], "plan")?;
        self.check_plan(&a["plan"])?;
        for (k, kind) in [("inputs", "input"), ("guidance", "guidance")] {
            for r in array(&a[k])? {
                self.pinned(r, kind)?;
            }
        }
        Ok(self.write(id,"occurrence",json!({"state":"open","plan":a["plan"],"inputs":a["inputs"],"guidance":a["guidance"],"dependencies":[]})))
    }
    pub(super) fn depend(&mut self, a: &Value) -> Result<Value> {
        let child = string(&a["dependent"])?;
        let parent = string(&a["prerequisite"])?;
        let row = self.occurrence(child)?;
        let other = self.occurrence(parent)?;
        require(
            row.body.get("dispatch").is_none() && other.body.get("dispatch").is_none(),
            "generated-topology-locked",
        )?;
        require(row.body["state"] == "open", "occurrence-closed")?;
        let mut body = row.body.clone();
        let mut graph: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for edge in self.heads.values().filter(|r| r.kind == "bpim/dependency") {
            let from = string(&edge.body["dependent"])?;
            let to = string(&edge.body["prerequisite"])?;
            require(from != child || to != parent, "duplicate-dependency")?;
            graph.entry(from).or_default().push(to);
        }
        let mut visited = BTreeSet::new();
        let mut pending = vec![parent];
        while let Some(id) = pending.pop() {
            require(id != child, "dependency-cycle")?;
            if visited.insert(id)
                && let Some(needs) = graph.get(id)
            {
                pending.extend(needs)
            }
        }
        let edge = self.write(&fresh("dependency"), "dependency", a.clone());
        body["dependencies"]
            .as_array_mut()
            .ok_or(Error::Installation)?
            .push(edge.clone());
        self.write(child, "occurrence", body);
        Ok(edge)
    }
    pub(super) fn configure(&mut self, a: &Value) -> Result<Value> {
        let base = &a["legacy_base"];
        let active = if let Some(current) = self.active() {
            require(base.is_null(), "invalid-legacy-base")?;
            pin(current)
        } else {
            if !base.is_null() {
                self.pinned(base, "plan")?;
                require(
                    self.heads
                        .values()
                        .any(|r| r.kind == "bpim/occurrence" && r.body["plan"] == *base),
                    "invalid-legacy-base",
                )?;
            }
            self.write(
                ACTIVE,
                "active-plan",
                json!({"plan":base,"proposal":null,"decision":null}),
            )
        };
        require(
            !self.heads.values().any(|r| {
                r.kind == "bpim/proposal"
                    && r.body["state"] == "pending"
                    && r.body["base"] == active
                    && r.body["generation"] == self.case.generation
            }),
            "pending-proposal",
        )?;
        let policy = self.write(
            POLICY,
            "policy",
            json!({"gates":a["gates"],"plan_gate":a["plan_gate"]}),
        );
        Ok(json!({"policy":policy,"active":active}))
    }
    fn base(&self, base: &Value) -> Result<&Resource> {
        self.active()
            .filter(|r| pin(r) == *base)
            .ok_or(Error::Guard("stale-base"))
    }
    pub(super) fn propose(
        &mut self,
        base: &Value,
        plan: &Value,
        amendment: &Value,
        evidence: &Value,
        attempt: &Value,
    ) -> Result<Value> {
        let active = self.base(base)?;
        self.pinned(plan, "plan")?;
        require(active.body["plan"] != *plan, "plan-already-active")?;
        require(
            !self.heads.values().any(|r| {
                r.kind == "bpim/proposal"
                    && r.body["base"] == *base
                    && r.body["plan"] == *plan
                    && r.body["generation"] == self.case.generation
            }),
            "duplicate-proposal",
        )?;
        let policy = self.head(POLICY, "policy")?;
        let name = string(&policy.body["plan_gate"])?;
        let mut gate = policy.body["gates"][name].clone();
        gate["name"] = json!(name);
        let policy_ref = pin(policy);
        let id = fresh("proposal");
        let mut obligations = vec![];
        if !amendment.is_null() {
            let fix = string(&amendment["fix"])?;
            let retest = string(&amendment["retest"])?;
            require(
                fix != retest && !self.heads.contains_key(fix) && !self.heads.contains_key(retest),
                "resource-conflict",
            )?;
            let mut body = json!({"state":"pending","plan":plan,"inputs":[],"guidance":[],"proposal_id":id,"evidence":evidence,"dependencies":[],"role":"fix"});
            obligations.push(self.write(fix, "occurrence", body.clone()));
            let edge = self.write(
                &fresh("dependency"),
                "dependency",
                json!({"dependent":retest,"prerequisite":fix}),
            );
            body["role"] = json!("retest");
            body["fix"] = json!(fix);
            body["dependencies"] = json!([edge]);
            obligations.push(self.write(retest, "occurrence", body));
        }
        let actor = &self.session.principal;
        let acquisition = attempt["id"].as_str().and_then(|id| self.heads.get(id));
        let worker = acquisition
            .map(|r| r.body["worker"].clone())
            .unwrap_or_default();
        let submitter = acquisition
            .and_then(|r| r.body.get("submitter").cloned())
            .unwrap_or_else(|| worker.clone());
        let eligible = array(&gate["approvers"])?
            .iter()
            .filter(|who| {
                **who != *actor
                    && **who != worker
                    && **who != submitter
                    && who.as_str().is_some_and(|p| {
                        self.eligible_humans
                            .as_ref()
                            .is_some_and(|set| set.contains(p))
                    })
            })
            .cloned()
            .collect::<Vec<_>>();
        require(
            gate["required"] == false || !eligible.is_empty(),
            "no-eligible-approver",
        )?;
        let subject = json!({"case":self.case.id,"generation":self.case.generation,"base":base,"plan":plan,"policy":policy_ref,"gate":gate,"attempt":attempt,"evidence":evidence,"proposer":actor,"worker":worker,"submitter":submitter,"obligations":obligations,"eligible":eligible});
        let mut snapshot = subject.clone();
        snapshot["state"] = json!("pending");
        snapshot["subject"] = json!(hash(&subject.to_string()));
        let proposal = self.write(&id, "proposal", snapshot);
        if gate["required"] == false {
            return self.decide(&id, "approve");
        }
        Ok(json!({"proposal":proposal,"decision":null,"active":base}))
    }
    pub(super) fn decide_plan(&mut self, a: &Value) -> Result<Value> {
        self.base(&a["base"])?;
        let id = string(&a["proposal"]["id"])?;
        let row = self.head(id, "proposal")?;
        require(
            pin(row) == a["proposal"] && row.body["base"] == a["base"],
            "stale-proposal",
        )?;
        self.decide(id, string(&a["decision"])?)
    }
    fn decide(&mut self, id: &str, decision: &str) -> Result<Value> {
        let row = self.head(id, "proposal")?;
        let proposal = pin(row);
        let mut body = row.body.clone();
        self.base(&body["base"])?;
        require(body["state"] == "pending", "proposal-closed")?;
        let automatic = body["gate"]["required"] == false;
        let principal = if automatic {
            Value::Null
        } else {
            json!(self.session.principal)
        };
        let verdict=self.write(&fresh("decision"),"decision",json!({
            "proposal":proposal,"base":body["base"],"plan":body["plan"],"gate":body["gate"],"generation":self.case.generation,
            "principal":principal,"decision":decision,"mode":if automatic{"automatic"}else{"human"},"subject":body["subject"],
            "eligible":body["eligible"],"policy":body["policy"],"proposer":body["proposer"],"submitter":body["submitter"],"worker":body["worker"],"attempt":body["attempt"],"evidence":body["evidence"],"at":self.now
        }));
        let accepted = decision == "approve";
        let active = if accepted {
            self.write(
                ACTIVE,
                "active-plan",
                json!({"plan":body["plan"],"proposal":proposal,"decision":verdict}),
            )
        } else {
            body["base"].clone()
        };
        for reference in array(&body["obligations"])? {
            let name = string(&reference["id"])?;
            let obligation = self.occurrence(name)?;
            require(
                *reference == pin(obligation) && obligation.body["state"] == "pending",
                "obligation-conflict",
            )?;
            let mut next = obligation.body.clone();
            next["state"] = json!(if accepted { "open" } else { "rejected" });
            next["decision"] = verdict.clone();
            next["proposal"] = proposal.clone();
            self.write(name, "occurrence", next);
        }
        body["decision"] = verdict.clone();
        body["state"] = json!(if accepted { "approved" } else { "rejected" });
        let closed = self.write(id, "proposal", body);
        Ok(json!({"proposal":closed,"decision":verdict,"active":active}))
    }
}
