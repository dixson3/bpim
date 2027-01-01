//! Each pass takes a new case lock. Only a committed terminal row permits unlink.
use super::*;
use restore::Ticket;

pub(super) const CASEFILE_INTENT: &str = "casefile/1:";

impl Session {
    pub(super) async fn retirement(
        &self,
        case: &Case,
        key: &str,
        mut args: Value,
        binding: Option<Value>,
    ) -> Result<Value> {
        let id = case.id.0.to_string();
        let request = args.as_object_mut().ok_or(Error::Invalid)?;
        let permit = request.remove("permit");
        let destination = request.remove("destination");
        loop {
            let mut tx = self.locked(&case.id).await?;
            let (live, scope, owner, _) = self.descriptor(&mut tx, &case.id).await?;
            guard(owner && live.generation == case.generation && args["scope_id"] == scope)?;
            let row: Value = sqlx::query_scalar(
                "SELECT jsonb_build_object('ticket',i.ticket,'entry',a.entry,'proof',p.proof,
                 'installation',(SELECT identity FROM bpim.installation),'intent',to_jsonb(r))
                 FROM bpim.integrity i JOIN bpim.catalog a USING(case_id)
                 JOIN bpim.restore_proofs p USING(case_id) LEFT JOIN bpim.retirements r USING(case_id)
                 WHERE i.case_id=$1")
                .bind(&id).fetch_optional(&mut *tx).await?.ok_or(Error::Guard("proof-required"))?;
            let ticket: Ticket =
                serde_json::from_value(row["ticket"].clone()).map_err(|_| Error::Invalid)?;
            let store = self.storage()?;
            ticket.authenticate(&store.key)?;
            let entry = &ticket.entry;
            let evidence = &row["proof"];
            restore::verify_evidence(evidence, &store.key)?;
            let intent = &row["intent"];
            guard(
                ticket.case_id == case.id.0
                    && ticket.scope_id.to_string() == scope
                    && ticket.generation == live.generation
                    && ticket.authority.owner == self.principal
                    && ticket.installation.to_string() == row["installation"]
                    && ticket.source_store == store.root.identity()?
                    && row["entry"] == json!(entry)
                    && evidence["ticket"] == row["ticket"]
                    && evidence["format"] == "bpim.restore-proof/1"
                    && evidence["destination"] != row["installation"]
                    && evidence["store"] != ticket.source_store
                    && evidence["destination"]
                        .as_str()
                        .is_some_and(|d| Uuid::parse_str(d).is_ok())
                    && args == entry.retirement_subject(&scope),
            )?;
            // Enrollment receipts are themselves purge targets. Persist the original
            // managed identity and reply IDs in the intent's opaque request key so
            // the same acknowledged transaction survives source cleanup.
            let mut encoded = key.to_owned();
            let mut envelope = None;
            if let Some(meta) = &binding {
                let authorization = restore::permit(evidence, &store.key)?;
                let presented = permit.as_ref().ok_or(Error::Invalid)?;
                guard(
                    bool::from(
                        authorization
                            .as_bytes()
                            .ct_eq(string(presented)?.as_bytes()),
                    ) && destination.as_ref() == Some(&evidence["destination"])
                        && live.address == case.address
                        && ticket.origin == self.provider.0.origin,
                )?;
                let saved = if intent.is_null() {
                    meta.clone()
                } else {
                    let raw = string(&intent["request_key"])?
                        .strip_prefix(CASEFILE_INTENT)
                        .ok_or(Error::Conflict)?;
                    let prior: Value = serde_json::from_str(raw).map_err(|_| Error::Invalid)?;
                    if prior["identity"] != meta["identity"] {
                        return Err(Error::Conflict);
                    }
                    prior
                };
                encoded = format!("{CASEFILE_INTENT}{saved}");
                envelope = Some(saved);
            } else {
                guard(permit.is_none() && destination.is_none())?;
            }
            let respond = |value: Value| match &envelope {
                Some(meta) => managed::reply(meta, value),
                None => value,
            };
            if !intent.is_null() {
                guard(
                    intent["request_key"] == encoded
                        && intent["arguments"] == args
                        && intent["evidence"] == *evidence,
                )?;
            }
            if live.state == "retired" && intent["cleaned"] == true {
                return Ok(respond(intent["terminal"].clone()));
            }
            let package =
                store
                    .root
                    .child("bundles", false, true)?
                    .child(&entry.locator, false, true)?;
            let pair = resume::read_pair(package, &store.key_file, entry)?;
            let mut history = Value::Null;
            let phase = match live.state.as_str() {
                "sealed" | "retiring" => {
                    guard(sealed_cut(&mut tx, &id).await? == entry.cut)?;
                    history = inventory(&mut tx, &id).await?;
                    let mut expected = pair.inventory;
                    expected["case"]["state"] = json!(live.state);
                    guard(history == expected)?;
                    for (name, bytes) in &pair.files {
                        guard(store.verify_blob(&scope, name, bytes.len())? == *bytes)?;
                    }
                    if live.state == "sealed" {
                        "intent"
                    } else {
                        "purge"
                    }
                }
                "retired" => {
                    guard(!intent["terminal"].is_null())?;
                    if store.root.exists("blobs")? {
                        store
                            .root
                            .child("blobs", false, true)?
                            .reclaim(&scope, &pair.files)?;
                    } else {
                        guard(pair.files.is_empty())?;
                    }
                    "cleanup"
                }
                _ => return Err(Error::Guard("retirement-state")),
            };
            let result: Value = sqlx::query_scalar("SELECT bpim.retire_step($1,$2,$3,$4,$5,$6,$7)")
                .bind(&id)
                .bind(&self.principal)
                .bind(&encoded)
                .bind(&args)
                .bind(evidence)
                .bind(phase)
                .bind(history)
                .fetch_one(&mut *tx)
                .await?;
            tx.commit().await?;
            (store.retirement_observer)(phase);
            if phase == "cleanup" {
                return Ok(respond(result));
            }
        }
    }
}
