//! Scope-serialized cuts over immutable versions. Only the short snapshot descriptor
//! is stored. Later pages reconstruct the cut, never consulting newer heads.
use super::{wire::*, wire_data::*, wire_values::*, *};
use axum::{
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use std::cmp::Ordering;

const EXPIRED: Fault = Fault(410, "cursor-expired");
const PAGE: usize = 256;
const LINES: &str = "application/jsonl";

fn number(raw: &str) -> Checked<usize> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(INVALID);
    }
    raw.parse().map_err(|_| INVALID)
}
fn limit(params: &Params, default: usize) -> Checked<usize> {
    let n = params
        .get("limit")
        .map(|s| number(s))
        .transpose()?
        .unwrap_or(default);
    if n == 0 {
        return Err(INVALID);
    }
    Ok(n)
}
fn stream(rows: &[Value]) -> Checked<Response> {
    let mut bytes = Vec::new();
    for row in rows {
        serde_json::to_writer(&mut bytes, row).map_err(|_| BAD)?;
        bytes.push(b'\n');
    }
    let len = bytes.len();
    let mut out = bytes.into_response();
    header(&mut out, "content-type", LINES)?;
    header(&mut out, "content-length", &len.to_string())?;
    header(&mut out, "vary", "Accept")?;
    Ok(out)
}

// Position in the append-only effect order, not the commit number. In
// particular a delete and its cascades have distinct ordinals and one marker.
async fn feed(tx: &mut Commit<'_>, params: &Params) -> Checked<Response> {
    options(params, &["after", "limit"])?;
    let count = limit(params, usize::MAX)?;
    let after = params.get("after").map(|s| number(s)).transpose()?;
    let head: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM bpim_wire.effects WHERE scope=$1)
              + 2*(SELECT count(*) FROM bpim_wire.receipts WHERE scope=$1 AND operation='call')",
    )
    .bind(tx.scope.id)
    .fetch_one(&mut *tx.tx)
    .await
    .map_err(Error::from)?;
    let head = usize::try_from(head).map_err(|_| INVALID)?;
    let floor = tx
        .scope
        .policy
        .retention
        .map_or(0, |n| head.saturating_sub(n as usize));
    let start = after.unwrap_or(floor);
    if start < floor {
        return Err(EXPIRED);
    }
    if start > head {
        return Err(INVALID);
    }
    let rows = sqlx::query_as::<_, (String, String, String, String)>(
        r#"
        SELECT line.kind,line.document,c.tx::text,c.cause
        FROM bpim_wire.commits c
        LEFT JOIN bpim_wire.receipts r ON r.scope=c.scope AND r.operation='call'
          AND r.reply::json->'frame'->>'transaction'=c.tx::text
        CROSS JOIN LATERAL (
            SELECT -1 AS position,'call-enter' AS kind,r.reply AS document WHERE r.operation IS NOT NULL
            UNION ALL
            SELECT e.position,e.event,v.document FROM bpim_wire.effects e
             JOIN bpim_wire.versions v USING(scope,id,rev,ordinal)
             WHERE e.scope=c.scope AND e.ordinal=c.ordinal
            UNION ALL
            SELECT 2147483647,'call-leave',r.reply WHERE r.operation IS NOT NULL
        ) line
        WHERE c.scope=$1 ORDER BY c.ordinal,line.position OFFSET $2 LIMIT $3"#,
    )
    .bind(tx.scope.id)
    .bind(start as i64)
    .bind(count.min(head - start) as i64)
    .fetch_all(&mut *tx.tx)
    .await
    .map_err(Error::from)?;
    let mut events = Vec::new();
    for (i, (kind, text, marker, cause)) in rows.into_iter().enumerate() {
        let rep = parse(text.as_bytes())?;
        if matches!(kind.as_str(), "call-enter" | "call-leave") {
            let mut frame = rep["frame"].clone();
            frame["kind"] = json!(kind);
            frame["ordinal"] = json!(start + i + 1);
            if kind == "call-enter" {
                frame["operation"] = rep["operation"].clone();
            } else {
                frame["outcome"] = rep["reply"]["outcome"].clone();
            }
            events.push(frame);
            continue;
        }
        let mut event = json!({
            "kind":kind,"ordinal":start+i+1,"at":rep["provenance"]["committedAt"],
            "transaction":marker,"cause":cause,"subject":rep["id"]
        });
        event["subject"]["scope"] = json!(tx.scope.address);
        if let Some(t) = rep.get("type") {
            event["subjectType"] = t.clone();
        }
        if let Some(a) = rep.get("authority") {
            event["subjectAuthority"] = a.clone();
        }
        match kind.as_str() {
            "created" => event["representation"] = rep,
            "updated" => event["content"] = json!({"kind":"full","representation":rep}),
            "deleted" => event["provenance"] = rep["provenance"].clone(),
            _ => return Err(Error::Installation.into()),
        }
        events.push(event);
    }
    stream(&events)
}

fn rank(value: &Value) -> u8 {
    match value {
        Value::Null => 1,
        Value::Bool(_) => 2,
        Value::Number(_) => 3,
        Value::String(_) => 4,
        _ => 0,
    }
}
fn key(rep: &Value, path: &Value) -> Option<Value> {
    let mut v = field(rep, path).ok().flatten()?;
    if path == &json!(["id"]) {
        v = &v["id"];
    }
    Some(v.clone())
}
fn order(left: &Option<Value>, right: &Option<Value>) -> Ordering {
    let a = left.as_ref().map_or(0, rank);
    let b = right.as_ref().map_or(0, rank);
    a.cmp(&b).then_with(|| match (left, right) {
        (Some(l), Some(r)) => compare(l, r).unwrap_or(Ordering::Equal),
        _ => Ordering::Equal,
    })
}
pub(super) fn select(scope: &Scope, rows: &mut Vec<Value>, params: &Params) -> Checked<()> {
    if let Some(raw) = params.get("where") {
        let filter = parse(raw.as_bytes()).map_err(|_| INVALID)?;
        satisfies(scope, &Value::Null, &filter).map_err(|_| INVALID)?;
        let mut kept = Vec::new();
        for row in rows.drain(..) {
            if satisfies(scope, &row, &filter)? {
                kept.push(row);
            }
        }
        *rows = kept;
    }
    if let Some(raw) = params.get("sort") {
        let sort = parse(raw.as_bytes()).map_err(|_| INVALID)?;
        let mut keys = Vec::new();
        for spec in sort.as_array().ok_or(INVALID)? {
            fields(spec, &["field", "direction"])?;
            field(&Value::Null, &spec["field"])?;
            let reverse = match spec
                .get("direction")
                .map(string)
                .transpose()?
                .unwrap_or("asc")
            {
                "asc" => false,
                "desc" => true,
                _ => return Err(INVALID),
            };
            keys.push((&spec["field"], reverse));
        }
        for (path, reverse) in keys.into_iter().rev() {
            rows.sort_by_cached_key(|v| Scalar(key(v, path), reverse));
        }
    }
    Ok(())
}
struct Scalar(Option<Value>, bool);
impl Ord for Scalar {
    fn cmp(&self, other: &Self) -> Ordering {
        let cmp = order(&self.0, &other.0);
        if self.1 { cmp.reverse() } else { cmp }
    }
}
impl PartialOrd for Scalar {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Scalar {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl Eq for Scalar {}

// An unguessable per-cut seed authenticates the offset. The seed and the
// selected view stay in the same restricted ledger as operation receipts.
fn cursor(snapshot: &Value, offset: usize) -> String {
    let digest = super::wire_ops::fingerprint(&json!([snapshot["secret"], offset]));
    format!(
        "{}.{offset}.{digest}",
        snapshot["key"].as_str().unwrap_or_default()
    )
}
async fn generation(tx: &mut Commit<'_>) -> Checked<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM bpim_wire.receipts WHERE scope=$1 AND actor=$2 AND operation='snapshot'")
        .bind(tx.scope.id).bind(tx.actor).fetch_one(&mut *tx.tx).await.map_err(Error::from)?)
}
async fn resume(
    tx: &mut Commit<'_>,
    route: &str,
    params: &Params,
    token: &str,
) -> Checked<(Value, usize)> {
    let mut parts = token.split('.');
    let key = parts.next().ok_or(INVALID)?;
    let offset = number(parts.next().ok_or(INVALID)?)?;
    let saved = tx
        .replay(&Receipt {
            operation: "snapshot",
            key,
            fingerprint: route,
        })
        .await
        .map_err(|_| INVALID)?
        .ok_or(INVALID)?;
    if offset == 0 || cursor(&saved, offset) != token || saved["view"] != json!(tx.scope.policy) {
        return Err(INVALID);
    }
    for (name, value) in params {
        if !matches!(name.as_str(), "after" | "limit") && saved["params"][name] != *value {
            return Err(INVALID);
        }
    }
    if generation(tx).await? - saved["generation"].as_i64().ok_or(INVALID)?
        >= i64::from(tx.scope.policy.snapshots.unwrap_or(256))
    {
        return Err(EXPIRED);
    }
    Ok((saved, offset))
}
async fn cut(tx: &mut Commit<'_>, params: &Params) -> Checked<Value> {
    let (head, count): (i64, i64) = sqlx::query_as(
        "SELECT coalesce(max(ordinal),0),(SELECT count(*) FROM bpim_wire.effects WHERE scope=$1)+2*(SELECT count(*) FROM bpim_wire.receipts WHERE scope=$1 AND operation='call') FROM bpim_wire.commits WHERE scope=$1",
    )
    .bind(tx.scope.id)
    .fetch_one(&mut *tx.tx)
    .await
    .map_err(Error::from)?;
    let args: Params = params
        .iter()
        .filter(|(k, _)| !matches!(k.as_str(), "limit" | "after"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    Ok(
        json!({"key":Uuid::new_v4(),"secret":Uuid::new_v4(),"head":head,"ordinal":count,"generation":generation(tx).await?+1,"params":args,"view":tx.scope.policy}),
    )
}
async fn members(
    tx: &mut Commit<'_>,
    head: i64,
    id: Option<&str>,
    history: bool,
) -> Checked<Vec<Value>> {
    // The id tie-breaker is byte ordered under the installation's C collation.
    let query = if history {
        "SELECT document FROM bpim_wire.versions v JOIN bpim_wire.effects e USING(scope,id,rev,ordinal) WHERE scope=$1 AND ordinal<=$2 AND ($3::text IS NULL OR id=$3) ORDER BY ordinal,position"
    } else {
        "SELECT DISTINCT ON (id) document FROM bpim_wire.versions WHERE scope=$1 AND ordinal<=$2 AND ($3::text IS NULL OR id=$3) ORDER BY id,ordinal DESC"
    };
    sqlx::query_scalar::<_, String>(query)
        .bind(tx.scope.id)
        .bind(head)
        .bind(id)
        .fetch_all(&mut *tx.tx)
        .await
        .map_err(Error::from)?
        .into_iter()
        .map(|s| parse(s.as_bytes()))
        .collect()
}
fn export(
    scope: &Scope,
    cut: &Value,
    params: &Params,
    offset: usize,
    rows: &[Value],
    end: usize,
) -> Checked<Response> {
    let mut lines = Vec::new();
    if offset == 0 {
        let mut first = json!({"kind":"export-begin","scope":scope.address,"cursor":cursor(cut,0),"changeOrdinal":cut["ordinal"]});
        if params.contains_key("where") {
            first["filtered"] = json!(true);
        }
        lines.push(first);
    }
    lines.extend_from_slice(&rows[offset..end]);
    if end == rows.len() {
        lines.push(json!({"kind":"export-end","count":end}));
    }
    let mut out = stream(&lines)?;
    if end < rows.len() {
        header(&mut out, "bdp-cursor", &cursor(cut, end))?;
    }
    Ok(out)
}
fn validate_export(params: &Params) -> Checked<()> {
    // Route-level option refusals precede content negotiation. Validate the
    // merged snapshot too when the client repeats just part of the selection.
    if params
        .keys()
        .any(|k| !matches!(k.as_str(), "where" | "revisions" | "limit" | "after"))
        || (params.contains_key("where") && flag(params, "revisions")?)
    {
        return Err(INVALID);
    }
    Ok(())
}

pub(super) async fn read(
    session: &Session,
    scope: &Scope,
    route: &Endpoint,
    headers: &HeaderMap,
    params: &Params,
) -> Checked<Response> {
    let bulk = matches!(route, Endpoint::Export);
    if bulk {
        validate_export(params)?;
    }
    negotiate(
        headers,
        if bulk || matches!(route, Endpoint::Changes) {
            LINES
        } else {
            "application/json"
        },
    )?;
    if matches!(route, Endpoint::Changes) && headers.contains_key("last-event-id") {
        return Err(INVALID);
    }
    // The lock is released before response transmission. All member, feed and
    // receipt reads below use the same durable order as normal writers.
    let mut tx = Commit::locked(session, scope, "read").await?;
    let target = match route {
        Endpoint::Changes => return feed(&mut tx, params).await,
        Endpoint::Revisions(id) => Some(id.as_str()),
        Endpoint::Enumerate | Endpoint::Export => None,
        _ => return Err(UNSUPPORTED),
    };
    let route = if let Some(id) = target {
        format!("revisions/{id}")
    } else if bulk {
        "export".to_string()
    } else {
        "enumerate".to_string()
    };
    let size = limit(params, if bulk { usize::MAX } else { PAGE })?;
    let (snapshot, offset) = if let Some(token) = params.get("after") {
        resume(&mut tx, &route, params, token).await?
    } else {
        (cut(&mut tx, params).await?, 0)
    };
    let bound: Params = serde_json::from_value(snapshot["params"].clone()).map_err(|_| INVALID)?;
    if bulk {
        validate_export(&bound)?;
    } else if target.is_some() {
        options(&bound, &[])?;
    } else {
        options(&bound, &["where", "sort"])?;
    }
    let history = target.is_some() || flag(&bound, "revisions")?;
    if history && bound.contains_key("where") {
        return Err(INVALID);
    }
    // Rebuild only from immutable versions at or before the sealed head.
    // A head may change or retire between pages. Read immutable versions up to
    // the original commit ordinal and reapply the captured deterministic order.
    let mut rows = members(
        &mut tx,
        snapshot["head"].as_i64().ok_or(INVALID)?,
        target,
        history,
    )
    .await?;
    if route == "enumerate" {
        rows.push(super::wire::capabilities(&scope.address, Some(scope)));
        rows.extend(super::wire_calls::catalog(scope));
    }
    if target.is_some() && rows.is_empty() {
        return Err(NOT_FOUND);
    }
    if !history {
        rows.retain(|v| v["retired"] != true);
    }
    select(scope, &mut rows, &bound)?;
    if offset > rows.len() {
        return Err(INVALID);
    }
    let end = offset
        .saturating_add(if bulk { size } else { size.min(PAGE) })
        .min(rows.len());
    let mut response = if bulk {
        export(scope, &snapshot, &bound, offset, &rows, end)?
    } else {
        let mut page = json!({"items":rows[offset..end]});
        if end < rows.len() {
            page["cursor"] = json!(cursor(&snapshot, end));
        }
        reply(200, page)
    };
    header(&mut response, "cache-control", "no-store")?;
    if offset == 0 && end < rows.len() {
        let key = string(&snapshot["key"])?;
        let receipt = Receipt {
            operation: "snapshot",
            key,
            fingerprint: &route,
        };
        tx.publish(&[], Some(&receipt), &snapshot).await?;
    }
    Ok(response)
}
