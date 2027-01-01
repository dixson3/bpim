//! Owner commands use the native lock, cut and publisher. Catalog writes have
//! a separate key space in storage so they cannot change the sealed history.
use super::*;
use crate::workflow::guards::{CommittedCall, GuardedCommand};

pub(crate) const ARCHIVE_WRITES: &[&str] = &[
    "tombstone",
    "register-blob",
    "close",
    "seal",
    "export",
    "verify",
    "retire",
];

pub(crate) fn validate_operation(op: &str, c: &GuardedCommand) -> Result<Value> {
    let input = &c.input;
    if op == "tombstone" {
        fields(input, "id expected_head")?;
        let id = string(&input["id"])?;
        flag(
            c.expected == json!({(id):input["expected_head"]})
                && string(&input["expected_head"])?.parse::<Uuid>().is_ok(),
        )?;
    } else {
        flag(c.expected == json!({}))?;
        match op {
            "close" => {
                fields(input, "decision")?;
                flag(valid(string(&input["decision"])?, 1000))?;
            }
            "seal" => fields(input, "")?,
            "retire" => {
                fields(
                    input,
                    "scope_id cut handle locator inspection_digest private_digest destination permit",
                )?;
                flag(
                    string(&input["destination"])?.parse::<Uuid>().is_ok()
                        && input["scope_id"] == scope_of(&c.case)?
                        && input["cut"].as_i64().is_some_and(|n| n > 0)
                        && valid(string(&input["locator"])?, 256),
                )?;
                for field in ["handle", "inspection_digest", "private_digest", "permit"] {
                    flag(is_digest(string(&input[field])?))?;
                }
            }
            "register-blob" => {
                Blob::decode(&mut input.clone())?;
            }
            "export" | "verify" => {
                fields(input, "cut")?;
                flag(input["cut"].as_i64().is_some_and(|n| n > 0))?;
            }
            _ => return Err(Error::Invalid),
        }
    }
    let mut args = input.clone();
    if matches!(op, "close" | "seal" | "export" | "verify") {
        args["scope_id"] = json!(scope_of(&c.case)?);
    }
    Ok(args)
}

pub(super) fn reply(meta: &Value, value: Value) -> Value {
    let mut envelope = meta["reply"].clone();
    envelope["value"] = value;
    envelope
}
impl Session {
    // Purge deletes the enrollment row. Only an existing managed retirement
    // intent preserves the status and retry surface after that transaction.
    pub(crate) async fn retained_intent(&self, tx: &mut Tx<'_>, case: &Case) -> Result<bool> {
        if case.state != "retired" {
            return Ok(false);
        }
        Ok(sqlx::query_scalar("SELECT EXISTS(SELECT FROM bpim.retirements WHERE case_id=$1 AND starts_with(request_key,$2))")
            .bind(case.id.0.to_string()).bind(retire::CASEFILE_INTENT).fetch_one(&mut **tx).await?)
    }
    pub(crate) async fn managed_archive(
        &self,
        mut tx: Tx<'_>,
        case: &Case,
        name: &str,
        key: &str,
        command: Option<(&GuardedCommand, Value)>,
    ) -> Result<Value> {
        let (actual, _, owner, _) = self.descriptor(&mut tx, &case.id).await?;
        if !owner {
            return Err(Error::Refused("owner-required"));
        }
        guard(case.address == actual.address && case.generation == actual.generation)?;
        let (managed, occupied) = self.fence(&mut tx, case, name, key).await?;
        guard(
            managed
                || matches!(name, "status" | "retire")
                    && self.retained_intent(&mut tx, &actual).await?,
        )?;
        let Some((request, context)) = command else {
            let cut = key.parse::<i64>().map_err(|_| Error::Invalid)?;
            flag(name == "status" && cut > 0)?;
            return self
                .archive_operation(tx, case, "status", "status", scope_cut(case, cut)?, None)
                .await;
        };
        if occupied {
            return Err(Error::Conflict);
        }
        let args = validate_operation(name, request)?;
        let call = Uuid::new_v4();
        let cause = context["cause"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| call.to_string());
        let transaction = Uuid::new_v4();
        let mut identity = json!({"id":case.id,"generation":case.generation,"scope":case.address,"actor":self.principal,"operation":name,"key":key,"expected":request.expected,"context":context});
        let original = identity.clone();
        identity["identity"] = original;
        identity["call"] = json!(call);
        identity["transaction"] = json!(transaction);
        identity["reply"] = json!({"callId":call,"cause":cause,"transaction":transaction});
        self.archive_operation(tx, case, name, key, args, Some(identity))
            .await
    }

    /// The provider must reopen and compare both profiles before it can return
    /// even an existing publication receipt. Failure rolls back catalog admission.
    pub(super) async fn confirm_publication(
        &self,
        tx: &mut Tx<'_>,
        case: &Case,
        mut args: Value,
        proof: Value,
        result: Value,
    ) -> Result<Value> {
        let key = string(&proof["key"])?;
        let op = string(&proof["operation"])?;
        let id = case.id.0.to_string();
        let prior: Option<(Value, Value)> =
            sqlx::query_as("SELECT args,result FROM bpim.receipt($1,$2,$3,$4,$5,NULL)")
                .bind(&id)
                .bind(case.generation)
                .bind(&self.principal)
                .bind(op)
                .bind(key)
                .fetch_optional(&mut **tx)
                .await?;
        if let Some((mut input, stored)) = prior {
            let saved = input
                .as_object_mut()
                .and_then(|m| m.remove("_casefile"))
                .ok_or(Error::Conflict)?;
            if stored != result || input != args || saved["identity"] != proof["identity"] {
                return Err(Error::Conflict);
            }
            return Ok(reply(&saved, stored));
        }
        args["_casefile"] = proof.clone();
        sqlx::query("SELECT bpim.commit_work($1,$2,$3,$4,$5,$6,$7,'[]'::jsonb)")
            .bind(id)
            .bind(case.generation)
            .bind(&self.principal)
            .bind(op)
            .bind(key)
            .bind(args)
            .bind(&result)
            .execute(&mut **tx)
            .await?;
        Ok(reply(&proof, result))
    }
}

impl CasefileClient<'_> {
    async fn archive_write(
        &self,
        case: &Case,
        name: &str,
        key: &str,
        input: Value,
    ) -> Result<CommittedCall> {
        self.guarded(
            name,
            key,
            &GuardedCommand {
                case: case.clone(),
                expected: json!({}),
                input,
            },
        )
        .await
    }
    pub async fn close_case(
        &self,
        case: &Case,
        key: &str,
        decision: &str,
    ) -> Result<CommittedCall> {
        self.archive_write(case, "close", key, json!({"decision":decision}))
            .await
    }
    pub async fn seal(&self, case: &Case, key: &str) -> Result<CommittedCall> {
        self.archive_write(case, "seal", key, json!({})).await
    }
    pub async fn tombstone(&self, case: &Case, key: &str, pin: &Pin) -> Result<CommittedCall> {
        self.guarded(
            "tombstone",
            key,
            &GuardedCommand {
                case: case.clone(),
                expected: json!({(pin.id.clone()):pin.rev}),
                input: json!({"id":pin.id,"expected_head":pin.rev}),
            },
        )
        .await
    }
    pub async fn register_blob(
        &self,
        case: &Case,
        key: &str,
        data: &[u8],
    ) -> Result<CommittedCall> {
        flag(data.len() <= MAX_BLOB)?;
        let item = Blob::of(data);
        let mut payload = json!(item);
        payload["base64"] = json!(STANDARD.encode(data));
        let call = self
            .archive_write(case, "register-blob", key, payload)
            .await?;
        guard(call.value == item.reference())?;
        Ok(call)
    }
    pub async fn export(&self, case: &Case, key: &str, cut: i64) -> Result<CommittedCall> {
        self.archive_write(case, "export", key, json!({"cut":cut}))
            .await
    }
    /// Retire only the sealed source named by a committed verifier report.
    pub async fn retire(
        &self,
        case: &Case,
        key: &str,
        entry: &Entry,
        report: &Value,
    ) -> Result<CommittedCall> {
        flag(
            report["state"] == "restore-verified"
                && report["case_id"] == json!(case.id)
                && report["scope_id"] == scope_of(case)?
                && report["cut"] == entry.cut.seq
                && report["private_digest"] == entry.private_digest,
        )?;
        let mut terminal = entry.retirement_subject(scope_of(case)?);
        let mut intent = terminal.clone();
        intent["destination"] = report["destination"].clone();
        intent["permit"] = report["activation_permit"].clone();
        let call = self.archive_write(case, "retire", key, intent).await?;
        terminal["id"] = json!(case.id);
        terminal["generation"] = json!(case.generation);
        terminal["address"] = json!(case.address);
        terminal["state"] = json!("retired");
        terminal["source_objects"] = json!("reclaimed-after-commit");
        guard(call.value == terminal)?;
        Ok(call)
    }
    pub async fn verify_archive(&self, case: &Case, key: &str, cut: i64) -> Result<CommittedCall> {
        self.archive_write(case, "verify", key, json!({"cut":cut}))
            .await
    }
}
