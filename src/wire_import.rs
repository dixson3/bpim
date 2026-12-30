//! JSONL ingress for ordinary scopes. Every frame and every proposed identity is
//! checked before publication. The session high water and post-images commit
//! together; only an explicit import id gives a truncated prefix meaning.
use super::{wire::*, wire_data::*, wire_ops::*, wire_values::*, *};
use axum::{http::HeaderMap, response::Response};

const WINDOW: usize = 128;
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
struct Strategy {
    restore: bool,
    dedup: bool,
    stale: bool,
    root: Option<String>,
}
impl Strategy {
    fn parse(scope: &Scope, params: &Params) -> Checked<Self> {
        if params.keys().any(|k| {
            !matches!(
                k.as_str(),
                "importId"
                    | "fromOrdinal"
                    | "strategy"
                    | "dedup"
                    | "allowStale"
                    | "dryRun"
                    | "idRoot"
            )
        }) {
            return Err(INVALID);
        }
        let restore = match params.get("strategy").map(String::as_str) {
            None | Some("set-current") => false,
            Some("history-restore") if !scope.policy.current_only => true,
            _ => return Err(INVALID),
        };
        let root = params.get("idRoot").cloned();
        if let Some(root) = &root {
            safe(root)?;
        }
        Ok(Self {
            restore,
            dedup: flag(params, "dedup")?,
            stale: flag(params, "allowStale")?,
            root,
        })
    }
    fn destination(&self, name: &str) -> Checked<String> {
        safe(name)?;
        let final_id = if let Some(prefix) = &self.root {
            format!("{prefix}/{name}")
        } else {
            name.to_string()
        };
        safe(&final_id)?;
        Ok(final_id)
    }
}
fn safe(id: &str) -> Checked<()> {
    validate_name(id)?;
    if reserved(id) || id.contains(['%', '\\', '?', '#']) || id.split('/').any(|p| p == "-") {
        return Err(INVALID);
    }
    Ok(())
}
#[derive(Default, Serialize, Deserialize)]
struct Progress {
    ordinal: usize,
    complete: bool,
    source: String,
    policy: Strategy,
    imported: usize,
    skipped: usize,
    conflicts: Vec<Value>,
}
impl Progress {
    fn ack(&self, results: Vec<Value>) -> Value {
        let mut reply = json!({"acceptedThrough":self.ordinal,"credit":WINDOW as u64,"results":results,"tallies":{"imported":self.imported,"skipped":self.skipped,"conflicts":self.conflicts}});
        if self.complete {
            reply["complete"] = json!(true);
        }
        reply
    }
    fn conflict(&mut self, row: &Value, key: &str, reason: &str) -> Value {
        let mut item =
            json!({"ordinal":self.ordinal,"id":{"id":key},"reason":format!("{key}: {reason}")});
        if let Some(rev) = row["id"].get("rev") {
            item["revision"] = rev.clone();
        }
        self.conflicts.push(item.clone());
        item["kind"] = json!("conflicted");
        item
    }
}

fn origin(raw: &str) -> Checked<String> {
    let url = reqwest::Url::parse(raw).map_err(|_| BAD)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.fragment().is_some()
        || url.query().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(INVALID);
    }
    Ok(url.to_string())
}
fn opening(record: &Value, restore: bool) -> Checked<String> {
    fields(
        record,
        &[
            "kind",
            "scope",
            "cursor",
            "changeOrdinal",
            "filtered",
            "projected",
        ],
    )?;
    if record["kind"] != "export-begin" {
        return Err(BAD);
    }
    string(&record["cursor"])?;
    if record.get("changeOrdinal").is_some_and(|n| !n.is_u64())
        || record.get("projected").is_some_and(|v| v != false)
        || record
            .get("filtered")
            .is_some_and(|v| !v.is_boolean() || restore && v == true)
    {
        return Err(INVALID);
    }
    origin(string(&record["scope"])?)
}

/// Normalize only references, never arbitrary strings in an issue body.
fn remap(value: &mut Value, source: &str, scope: &Scope, policy: &Strategy) -> Checked<()> {
    match value {
        Value::Array(list) => {
            for child in list {
                remap(child, source, scope, policy)?;
            }
        }
        Value::Object(map)
            if map.contains_key("id")
                && map
                    .keys()
                    .all(|k| matches!(k.as_str(), "id" | "scope" | "rev"))
                && map["id"].is_string() =>
        {
            let home = map
                .get("scope")
                .filter(|s| !s.is_null())
                .map(string)
                .transpose()?;
            if home.is_none() || home == Some(source) {
                let mapped = policy.destination(string(&map["id"])?)?;
                if home.is_some() {
                    map.insert("scope".into(), json!(scope.address));
                }
                map.insert("id".into(), json!(mapped));
            }
        }
        Value::Object(map) => {
            for child in map.values_mut() {
                remap(child, source, scope, policy)?;
            }
        }
        _ => (),
    }
    Ok(())
}
fn prepare(
    row: &Value,
    source: &str,
    scope: &Scope,
    policy: &Strategy,
) -> Checked<(String, Value)> {
    fields(
        row,
        &[
            "id",
            "type",
            "body",
            "metadata",
            "authority",
            "createdAt",
            "retired",
            "storageClass",
            "provenance",
        ],
    )?;
    let pin = &row["id"];
    fields(pin, &["id", "rev", "scope"])?;
    let id = policy.destination(string(&pin["id"])?)?;
    if let Some(home) = pin.get("scope").filter(|s| !s.is_null())
        && origin(string(home)?)? != source
    {
        return Err(INVALID);
    }
    if let Some(rev) = pin.get("rev")
        && !valid(string(rev)?, 512)
    {
        return Err(INVALID);
    }
    if row.get("retired").is_some_and(|r| !r.is_boolean())
        || (row["retired"] == true) != row["body"].is_null()
        || row.get("body").is_none()
    {
        return Err(BAD);
    }
    if row.get("storageClass").is_some_and(|v| v != "durable") {
        return Err(INVALID);
    }
    let mut state = authored(row);
    if let Some(authority) = state.get_mut("authority") {
        remap(authority, source, scope, policy)?;
        absolute(scope, authority)?;
    }
    if row["retired"] == true {
        state["retired"] = json!(true);
        state["body"] = json!({});
    }
    validate_type(&state)?;
    if row["retired"] == true {
        state["body"] = Value::Null;
    }
    remap(&mut state["body"], source, scope, policy)?;
    if state["type"]
        .as_str()
        .is_some_and(|p| p == "dependency" || p.starts_with("dependency/") || p.starts_with("rel/"))
        && state["retired"] != true
    {
        for field in ["source", "target"] {
            if let Some(name) = state["body"][field].as_str() {
                state["body"][field] = json!(policy.destination(name)?);
            }
        }
    }
    if let Some(provenance) = row.get("provenance") {
        fields(
            provenance,
            &[
                "principals",
                "inception",
                "committedAt",
                "previousRevision",
                "message",
                "metadata",
            ],
        )?;
        for principal in provenance["principals"].as_array().ok_or(BAD)? {
            fields(
                principal,
                &["id", "basis", "displayName", "roles", "authority"],
            )?;
            // Even unauthenticated identity statements must be well-formed.
            reqwest::Url::parse(string(&principal["id"])?).map_err(|_| BAD)?;
            string(&principal["basis"])?;
            if let Some(service) = principal.get("authority") {
                reqwest::Url::parse(string(service)?).map_err(|_| BAD)?;
            }
            if principal.get("displayName").is_some_and(|v| !v.is_string())
                || principal.get("roles").is_some_and(|v| {
                    v.as_array()
                        .is_none_or(|list| list.iter().any(|item| !item.is_string()))
                })
            {
                return Err(BAD);
            }
        }
        if !matches!(
            string(&provenance["inception"])?,
            "create" | "import" | "revive" | "unknown"
        ) || provenance.get("message").is_some_and(|v| !v.is_string())
            || provenance.get("metadata").is_some_and(|v| !v.is_object())
        {
            return Err(BAD);
        }
        chrono::DateTime::parse_from_rfc3339(string(&provenance["committedAt"])?)
            .map_err(|_| BAD)?;
        if let Some(prior) = provenance.get("previousRevision") {
            string(prior)?;
        }
    }
    if let Some(created) = row.get("createdAt") {
        chrono::DateTime::parse_from_rfc3339(string(created)?).map_err(|_| BAD)?;
    }
    if policy.restore {
        string(&pin["rev"])?;
        string(&row["createdAt"])?;
        string(&row["provenance"]["committedAt"])?;
    }
    Ok((id, state))
}

/// Restore a revision's lineage without conferring local credentials. Only
/// exact immutable images from another readable local scope retain local
/// identity evidence. A URL in a frame is data, never a fetch instruction.
async fn proof(
    tx: &mut Commit<'_>,
    source: &str,
    record: &Value,
) -> Checked<Option<(String, String)>> {
    let Some(id) = source
        .strip_prefix(&format!(
            "{}/scopes/",
            tx.scope.address.split("/scopes/").next().ok_or(INVALID)?
        ))
        .and_then(|p| p.strip_suffix('/'))
        .and_then(|s| Uuid::parse_str(s).ok())
    else {
        return Ok(None);
    };
    let found = sqlx::query_as::<_, (String, String, String, Value, String)>(
        "SELECT v.document,c.tx::text,c.cause,s.policy,s.creator
         FROM bpim_wire.versions v
         JOIN bpim_wire.commits c USING(scope,ordinal) JOIN bpim_wire.scopes s USING(scope)
         WHERE scope=$1 AND s.address=$2 AND id=$3 AND rev=$4",
    )
    .bind(id)
    .bind(source)
    .bind(string(&record["id"]["id"])?)
    .bind(string(&record["id"]["rev"])?)
    .fetch_optional(&mut *tx.tx)
    .await
    .map_err(Error::from)?;
    let Some((text, group, cause, policy, creator)) = found else {
        return Ok(None);
    };
    let src = Scope {
        id,
        address: source.to_owned(),
        creator,
        policy: serde_json::from_value(policy).map_err(|_| BAD)?,
    };
    if src.authority(tx.actor) == Authority::Hidden || parse(text.as_bytes())? != *record {
        return Ok(None);
    }
    Ok(Some((group, cause)))
}

/// Trust source transaction grouping only for immutable version matches. A
/// remote file cannot pick a destination marker, actor, or channel principal.
struct Group {
    commits: usize,
    single: Option<Uuid>,
    request_cause: String,
    token: String,
    effects: Vec<Value>,
}
impl Group {
    async fn flush(&mut self, tx: &mut Commit<'_>) -> Checked<()> {
        if self.effects.is_empty() {
            return Ok(());
        }
        tx.stage(&self.effects, None, &Value::Null).await?;
        self.commits += 1;
        self.single = Some(tx.marker);
        for image in self.effects.drain(..) {
            tx.heads
                .insert(string(&image["id"]["id"])?.to_owned(), image);
        }
        tx.marker = Uuid::new_v4();
        Ok(())
    }
}
async fn apply(
    tx: &mut Commit<'_>,
    progress: &mut Progress,
    row: &Value,
    group: &mut Group,
    caller: &Value,
) -> Checked<Value> {
    let policy = &progress.policy;
    let (id, state) = prepare(row, &progress.source, tx.scope, policy)?;
    let ordinal = progress.ordinal;
    let proof = if policy.restore {
        proof(tx, &progress.source, row).await?
    } else {
        None
    };
    let token = proof
        .as_ref()
        .map_or_else(|| ordinal.to_string(), |p| p.0.clone());
    if token != group.token || group.effects.iter().any(|v| v["id"]["id"] == id) {
        group.flush(tx).await?;
        group.token = token;
        tx.cause.clone_from(
            proof
                .as_ref()
                .map_or(&group.request_cause, |(_, cause)| cause),
        );
    }
    let prior = tx.heads.get(&id);
    let retired = state["retired"] == true;
    let rev = &row["id"]["rev"];
    let duplicate = prior.is_some_and(|r| {
        if policy.restore {
            r["id"]["rev"] == *rev && same_state(r, &state)
        } else {
            same_state(r, &state) && (r["retired"] == true) == retired
        }
    });
    if policy.dedup && (duplicate || (!policy.restore && prior.is_some())) {
        progress.skipped += 1;
        return Ok(json!({"kind":"deduped","ordinal":ordinal}));
    }
    let reason = if prior.is_some_and(|v| v["retired"] == true) && !retired {
        Some("retired target")
    } else if prior.is_some_and(|v| {
        v["authority"].get("rev").is_some()
            && (v["authority"] != state["authority"] || v["type"] != state["type"])
    }) {
        Some("pinned type")
    } else if policy.restore
        && prior.map_or(!row["provenance"]["previousRevision"].is_null(), |p| {
            p["id"]["rev"] != row["provenance"]["previousRevision"]
        })
    {
        Some("revision chain")
    } else if !policy.restore && !policy.stale && prior.is_some_and(|p| p["id"]["rev"] != *rev) {
        Some("revision mismatch")
    } else if validate_edges(tx.scope, &tx.heads, &state).is_err() {
        Some("invalid relationship")
    } else {
        None
    };
    if let Some(reason) = reason {
        return Ok(progress.conflict(row, &id, reason));
    }
    if policy.restore {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM bpim_wire.versions WHERE scope=$1 AND id=$2 AND rev=$3)",
        )
        .bind(tx.scope.id)
        .bind(&id)
        .bind(string(rev)?)
        .fetch_one(&mut *tx.tx)
        .await
        .map_err(Error::from)?;
        if exists {
            return Ok(progress.conflict(row, &id, "revision exists"));
        }
    }
    if retired
        && prior.is_some_and(|head| head["retired"] != true)
        && proof.is_none()
        && !dependents(tx.scope, &tx.heads, &id)?.is_empty()
    {
        return Ok(progress.conflict(row, &id, "dependent relationships"));
    }
    if !duplicate || policy.restore {
        let mut image = version(tx, &id, state, caller);
        if policy.restore {
            image["id"]["rev"] = rev.clone();
            image["createdAt"] = row["createdAt"].clone();
            image["provenance"] = row["provenance"].clone();
            image["provenance"]["inception"] = json!("import");
            if proof.is_none() {
                for principal in image["provenance"]["principals"]
                    .as_array_mut()
                    .ok_or(BAD)?
                {
                    principal["basis"] = json!("writer-supplied");
                    principal.as_object_mut().ok_or(BAD)?.remove("authority");
                }
            }
        } else if prior.is_none() {
            image["provenance"]["inception"] = json!("import");
        }
        group.effects.push(image);
    }
    progress.imported += 1;
    Ok(json!({"kind":"accepted","ordinal":ordinal}))
}

fn decode_lines(data: &[u8]) -> Checked<Vec<Value>> {
    let text = std::str::from_utf8(data).map_err(|_| BAD)?;
    let mut lines = Vec::new();
    for line in text.lines() {
        let frame = parse_unique(line.as_bytes())?;
        if !frame.is_object() {
            return Err(BAD);
        }
        lines.push(frame);
    }
    if lines.is_empty() {
        return Err(BAD);
    }
    Ok(lines)
}
pub(super) async fn receive(
    session: &Session,
    scope: &Scope,
    headers: &HeaderMap,
    params: &Params,
    body: &[u8],
) -> Checked<Response> {
    media(headers, "application/jsonl")?;
    negotiate(headers, "application/json")?;
    let mut policy = Strategy::parse(scope, params)?;
    if one(headers, "idempotency-key")?.is_some() {
        return Err(INVALID);
    }
    let dry = flag(params, "dryRun")?;
    let key = params.get("importId");
    if key.is_some_and(|s| !valid(s, 256))
        || (key.is_none() && params.contains_key("fromOrdinal"))
        || (dry && key.is_some())
    {
        return Err(INVALID);
    }
    let from = match params.get("fromOrdinal") {
        None => 1,
        Some(raw) if raw.bytes().all(|b| b.is_ascii_digit()) => {
            raw.parse::<usize>().map_err(|_| INVALID)?
        }
        _ => return Err(INVALID),
    };
    let records = decode_lines(body)?;
    // An unlabelled, whole stream with a revision sequence is a history
    // transfer. A single current image can carry a previousRevision too.
    if key.is_none() && !params.contains_key("strategy") {
        let mut ids = std::collections::BTreeSet::new();
        policy.restore = records
            .iter()
            .filter_map(|r| r["id"]["id"].as_str())
            .any(|id| !ids.insert(id));
        if policy.restore && scope.policy.current_only {
            return Err(INVALID);
        }
    }
    if from == 0 || from.checked_add(records.len()).is_none() {
        return Err(INVALID);
    }
    let supplied = caller(headers)?;
    let cause =
        one(headers, "bdp-cause")?.map_or_else(|| Uuid::new_v4().to_string(), str::to_string);
    let mut tx = Commit::begin(session, scope, &cause).await?;
    // Recheck admission on the effective scope, including resumed loads.
    if !matches!(
        tx.scope.authority(tx.actor),
        Authority::Owner | Authority::Write
    ) {
        return Err(DENIED);
    }
    let digest = fingerprint(&json!(policy));
    let mut progress = Progress {
        policy: policy.clone(),
        ..Default::default()
    };
    if let Some(name) = key {
        // Receipts are immutable. Only forward movement produces a row, and
        // the scope lock serializes competing attempts to extend this session.
        let found = sqlx::query_scalar::<_, String>(
            "SELECT reply FROM bpim_wire.receipts
             WHERE scope=$1 AND actor=$2 AND operation='load' AND replay_key LIKE $3
             ORDER BY (reply::json->>'ordinal')::bigint DESC LIMIT 1",
        )
        .bind(scope.id)
        .bind(tx.actor)
        .bind(format!("{}:%", fingerprint(&json!(name))))
        .fetch_optional(&mut *tx.tx)
        .await
        .map_err(Error::from)?;
        if let Some(text) = found {
            progress = serde_json::from_str(&text).map_err(|_| INVALID)?;
        }
        if progress.policy != policy || from > progress.ordinal + 1 {
            return Err(INVALID);
        }
    }
    let prior = progress.ordinal;
    let mut outcomes = Vec::new();
    let mut group = Group {
        commits: 0,
        single: None,
        request_cause: cause.clone(),
        token: String::new(),
        effects: Vec::new(),
    };
    for (pos, row) in records.iter().enumerate() {
        let ordinal = from + pos;
        if ordinal <= prior {
            outcomes.push(json!({"kind":"deduped","ordinal":ordinal}));
            continue;
        }
        if progress.complete {
            return Err(BAD);
        }
        if key.is_some() && ordinal - prior > WINDOW {
            // A deferred resource has no effects. Still reject attempts to
            // address another scope or a protected namespace in this request.
            if row.get("kind").is_none() {
                prepare(row, &progress.source, scope, &policy)?;
            }
            outcomes.push(json!({"kind":"deferred"}));
            continue;
        }
        progress.ordinal = ordinal;
        if ordinal == 1 {
            progress.source = opening(row, policy.restore)?;
        } else if row["kind"] == "export-end" {
            fields(row, &["kind", "count"])?;
            if row["count"].as_u64() != Some((ordinal - 2) as u64) || pos + 1 != records.len() {
                return Err(BAD);
            }
            progress.complete = true;
        } else {
            if row.get("kind").is_some() {
                return Err(BAD);
            }
            outcomes.push(apply(&mut tx, &mut progress, row, &mut group, &supplied).await?);
            continue;
        }
        outcomes.push(json!({"kind":"accepted","ordinal":ordinal}));
    }
    if key.is_none() && !progress.complete {
        return Err(BAD);
    }
    group.flush(&mut tx).await?;
    let ack = progress.ack(outcomes);
    let mut response = reply(200, ack);
    if dry {
        tx.tx.rollback().await.map_err(Error::from)?;
        return Ok(response);
    }
    if let Some(name) = key
        && progress.ordinal > prior
    {
        let id = format!("{}:{}", fingerprint(&json!(name)), progress.ordinal);
        let receipt = Receipt {
            operation: "load",
            key: &id,
            fingerprint: &digest,
        };
        tx.stage(&[], Some(&receipt), &json!(&progress)).await?;
    }
    if group.commits > 0 {
        header(&mut response, "bdp-cause", &cause)?;
        if group.commits == 1
            && let Some(marker) = group.single
        {
            header(&mut response, "bdp-transaction", &marker.to_string())?;
        }
    }
    tx.tx.commit().await.map_err(Error::from)?;
    Ok(response)
}
