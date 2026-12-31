use super::*;
impl Session {
    pub(crate) async fn case_export(&self, target: &Case, key_only: bool) -> Result<Value> {
        use crate::case_evidence;
        let mut tx = self.locked(&target.id).await?;
        let work = self.load_work(&mut tx, &target.id, false).await?;
        work.bind_case(target, "history")?;
        if key_only {
            tx.commit().await?;
            return Ok(
                json!({"issuer":self.provider.evidence_authority(),"format":case_evidence::FORMAT,"case":work.case}),
            );
        }
        // No raw frame, arguments, receipt, private acquisition proofs, sessions or lease rows.
        let events:Value=sqlx::query_scalar("SELECT coalesce(jsonb_agg(jsonb_build_object('sequence',seq,'operation',frame->'operation','principal',frame->'principal','digest',digest) ORDER BY seq),'[]'::jsonb) FROM bpim.journal WHERE case_id=$1").bind(target.id.0.to_string()).fetch_one(&mut *tx).await?;
        let cursor = array(&events)?.last().ok_or(Error::Missing)?["sequence"].clone();
        let ledger: Value = sqlx::query_scalar("SELECT bpim.history($1)")
            .bind(target.id.0.to_string())
            .fetch_one(&mut *tx)
            .await?;
        let mut data = json!({});
        let mut trails = json!({});
        let mut heads = json!({});
        let mut artifacts = json!({});
        let mut kinds = BTreeMap::<String, usize>::new();
        for item in array(&ledger["revisions"])? {
            let id = string(&item["id"])?;
            let rev: Uuid = typed(item["rev"].clone())?;
            let row = work
                .history
                .get(&(id.to_owned(), rev))
                .ok_or(Error::Installation)?;
            let key = rev.to_string();
            case_evidence::collect_artifacts(&mut artifacts, row)?;
            *kinds.entry(row.kind.clone()).or_default() += 1;
            data[&key] = json!(row);
            if trails.get(id).is_none() {
                trails[id] = json!([]);
            }
            trails[id]
                .as_array_mut()
                .ok_or(Error::Installation)?
                .push(pin(row));
            heads[id] = pin(row);
        }
        let context = case_evidence::snapshot(&self.provider.0.origin, &work.case)?;
        let counts = json!({"revisions":work.history.len(),"heads":work.heads.len(),"events":array(&events)?.len(),"kinds":kinds,"artifacts":artifacts.as_object().ok_or(Error::Installation)?.len()});
        let image = json!({"case":work.case,"store":work.case.address,"format":case_evidence::FORMAT,"cursor":cursor,"discovery":context,"events":events,"resources":data,"history":trails,"heads":heads,"counts":counts,"artifacts":artifacts});
        tx.commit().await?;
        case_evidence::sign(&self.provider, image)
    }
    pub async fn owner_status(&self, target: &Case, owner: &str) -> Result<Value> {
        validate_id(owner)?;
        let mut tx = self.locked(&target.id).await?;
        let work = self.load_work(&mut tx, &target.id, false).await?;
        work.bind_case(target, "answer-request")?;
        let row = work.head(&guard_id(owner), "owner-guard")?;
        let g = &row.body;
        if !work.owner
            && (work.worker
                || !self.provider.0.humans.contains(&self.principal)
                || g["reviewer"] != self.principal)
        {
            return Err(Error::Refused("observer-required"));
        }
        let result = status(
            row,
            work.active().map(pin).as_ref(),
            |id| work.heads.get(id).cloned().ok_or(Error::Missing),
            |p| work.evidence_at(p),
        )?;
        tx.commit().await?;
        Ok(result)
    }
}

/// Owner inspection uses the same relationship traversal on a live locked cut and on verified bytes.
pub(crate) fn status(
    row: &Resource,
    active: Option<&Value>,
    head: impl Fn(&str) -> Result<Resource>,
    exact: impl Fn(&Value) -> Result<Resource>,
) -> Result<Value> {
    let g = &row.body;
    let mut blockers = Vec::new();
    let mut runs = json!({});
    let mut current = json!({});
    if g["state"] == "enabled" {
        blockers.push("unsealed");
    }
    if g["state"] == "sealed" && active != Some(&g["active"]) {
        blockers.push("plan");
    }
    if g["state"] != "enabled" {
        if g["decision"].is_null() {
            blockers.push("answer");
        } else {
            let decision = exact(&g["decision"])?;
            require(decision.kind == "bpim/human-answer", "approval-required")?;
            if decision.body["choice"] != "approve" {
                blockers.push("rejected");
            }
        }
        for role in ["approval", "review"] {
            let run = head(string(&g[role]["run"]["id"])?)?;
            proof::verify(g, role, &run, &exact)?;
            let state = &run.body["state"];
            current[role] = state.clone();
            if *state != "completed" {
                blockers.push(role);
            }
            runs[role] = json!(run);
        }
    }
    let owner = head(string(&g["owner"]["id"])?)?;
    let dependent = head(string(&g["dependent"]["id"])?)?;
    Ok(
        json!({"guard":pin(row),"state":g,"blockers":blockers,"runs":runs,"states":current,"owner":owner,"dependent":dependent}),
    )
}
