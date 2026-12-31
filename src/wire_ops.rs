//! The ordinary scope state machine. Planning runs under the same scope lock as
//! publication. Authentication, guard checks and validation precede every effect.
use super::{wire::*, wire_data::*, wire_values::*, *};
use axum::{
    http::{HeaderMap, Method},
    response::Response,
};
use percent_encoding::percent_decode_str;
use std::collections::BTreeMap;
use std::collections::{BTreeSet, VecDeque};

fn url_name(value: &str) -> Checked<String> {
    if value.starts_with('/')
        || value.contains(['\\', '?', '#'])
        || value.split('/').any(|p| p == "-")
    {
        return Err(INVALID);
    }
    let id = percent_decode_str(value)
        .decode_utf8()
        .map_err(|_| INVALID)?
        .into_owned();
    validate_name(&id)?;
    Ok(id)
}
fn proposed_id(input: &Value) -> Checked<String> {
    let random = Uuid::new_v4().to_string();
    let Some(proposal) = input.get("requestedId") else {
        return Ok(natural_id(input)?.unwrap_or(random));
    };
    fields(proposal, &["kind", "value"])?;
    let name = string(&proposal["value"])?;
    match string(&proposal["kind"])? {
        "exact" => url_name(name),
        _ => Err(INVALID),
    }
}
pub(super) fn core_authority(authority: &Value) -> bool {
    authority["scope"] == "uri" && authority["id"] == CORE_DOCUMENT
}
pub(super) fn absolute(scope: &Scope, v: &mut Value) -> Checked<()> {
    fields(v, &["scope", "id", "rev"])?;
    if let Some(rev) = v.get("rev") {
        string(rev)?;
    }
    let name = string(&v["id"])?;
    let original = v
        .get("scope")
        .filter(|s| !s.is_null())
        .map(string)
        .transpose()?;
    let mut local = original.is_none() || original == Some(&scope.address);
    if let Some(address) = original {
        if address == "uri" {
            let uri = reqwest::Url::parse(name).map_err(|_| INVALID)?;
            if !uri.username().is_empty() || uri.password().is_some() {
                return Err(INVALID);
            }
            if uri.as_str() == CORE_DOCUMENT {
                v["id"] = json!(CORE_DOCUMENT);
            }
            return Ok(());
        }
        {
            let u = reqwest::Url::parse(address).map_err(|_| INVALID)?;
            if !u.username().is_empty()
                || u.password().is_some()
                || u.fragment().is_some()
                || u.query().is_some()
                || !matches!(u.scheme(), "http" | "https")
            {
                return Err(INVALID);
            }
            local = local || u.as_str() == scope.address;
        }
    }
    validate_name(name)?;
    if local {
        v["scope"] = json!(scope.address);
    }
    Ok(())
}
pub(super) fn reserved(id: &str) -> bool {
    matches!(id.split('/').next(), Some("sys" | "bdp"))
}
pub(super) fn validate_type(rep: &Value) -> Checked<()> {
    let kind = string(&rep["type"])?;
    validate_name(kind)?;
    if kind.contains(['%', '?', '#', '\\']) || kind.chars().any(char::is_whitespace) {
        return Err(INVALID);
    }
    let system = matches!(
        kind,
        "rel" | "beadtype" | "beadtype/relationship-type" | "alias" | "capabilities" | "content"
    );
    if kind.split('/').any(|part| part == "-") {
        return Err(INVALID);
    }
    if (rep.get("authority").is_none() || core_authority(&rep["authority"]))
        && (system
            || matches!(
                kind.split('/').next(),
                Some("bpim" | "casefile" | "sys" | "bdp")
            ))
    {
        return Err(INVALID);
    }
    // History restore validates the type of a tombstone with an empty body.
    // Only live, locally bound operations have a dispatch declaration.
    if kind == "operation"
        && rep["retired"] != true
        && rep.get("authority").is_none_or(core_authority)
    {
        super::wire_calls::definition(rep)?;
    }
    if rep["body"].is_null() {
        return Err(INVALID_STATE);
    }
    if rep.get("metadata").is_some_and(|m| !m.is_object()) {
        return Err(INVALID);
    }
    if rep["type"] == "issue/gate"
        && rep.get("authority").is_none()
        && let Some(duration) = rep["body"].get("timeout")
        && !duration.as_str().is_some_and(valid_duration)
    {
        return Err(INVALID_STATE);
    }
    Ok(())
}

// Appendix A has two branches. Each accepts only a contiguous chain of units.
fn valid_duration(value: &str) -> bool {
    static PROFILE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(concat!(
            r"^P(?:[0-9]+W|(?:[0-9]+Y(?:[0-9]+M(?:[0-9]+D)?)?|[0-9]+M(?:[0-9]+D)?|[0-9]+D)",
            r"(?:T(?:[0-9]+H(?:[0-9]+M(?:[0-9]+S)?)?|[0-9]+M(?:[0-9]+S)?|[0-9]+S))?",
            r"|T(?:[0-9]+H(?:[0-9]+M(?:[0-9]+S)?)?|[0-9]+M(?:[0-9]+S)?|[0-9]+S))$"
        ))
        .expect("duration grammar")
    });
    PROFILE.is_match(value)
}

const READY_TREE: &str = "dependency/ready-affecting/";
fn dependency(rep: &Value) -> bool {
    rep.get("authority").is_none()
        && rep["type"]
            .as_str()
            .is_some_and(|s| s.starts_with("dependency/"))
}
fn natural_id(rep: &Value) -> Checked<Option<String>> {
    if !dependency(rep) {
        return Ok(None);
    }
    let pair = dependency_pair(rep)?;
    Ok(Some(format!(
        "dependency-{}",
        fingerprint(&json!(["dependency", pair]))
    )))
}
fn dependency_pair(rep: &Value) -> Checked<[Value; 2]> {
    let mut ends = [rep["body"]["source"].clone(), rep["body"]["target"].clone()];
    for value in &mut ends {
        if value.is_string() {
            *value = json!({"id":value.take()});
        }
        if !value["id"].is_string() {
            return Err(INVALID_STATE);
        }
    }
    Ok(ends)
}
fn edge_type(rep: &Value) -> bool {
    rep["type"].as_str().is_some_and(|kind| {
        kind == "dependency" || kind.starts_with("dependency/") || kind.starts_with("rel/")
    }) && !rep["retired"].as_bool().unwrap_or(false)
}
fn cascading(rep: &Value) -> bool {
    edge_type(rep)
        && rep["type"].as_str().is_some_and(|s| {
            (dependency(rep) && s.starts_with(READY_TREE)) || s.starts_with("rel/cascade/")
        })
}
pub(super) fn local_endpoint<'a>(scope: &Scope, reference: &'a Value) -> Checked<Option<&'a str>> {
    let Some(name) = reference.as_str() else {
        fields(reference, &["scope", "id", "rev"])?;
        let key = string(&reference["id"])?;
        // Pinned and remote ends dangle independently of a local head.
        let mut normalized = reference.clone();
        absolute(scope, &mut normalized)?;
        if normalized.get("rev").is_some() || normalized["scope"] != scope.address {
            return Ok(None);
        }
        return Ok(Some(key));
    };
    validate_name(name)?;
    Ok(Some(name))
}
fn dependency_key(scope: &Scope, rep: &Value) -> Checked<[Value; 2]> {
    let mut ends = dependency_pair(rep)?;
    for value in &mut ends {
        if let Some(key) = local_endpoint(scope, value)? {
            *value = json!({"id":key});
        }
    }
    Ok(ends)
}
fn check_graph(scope: &Scope, heads: &Heads, id: &str, rep: &Value) -> Checked<()> {
    let kind = string(&rep["type"])?;
    let pair = dependency_key(scope, rep)?;
    if pair[0] == pair[1] {
        return Err(INVALID_STATE);
    }
    let mut neighbors = BTreeMap::<String, Vec<String>>::new();
    for (name, edge) in heads {
        if name == id || !dependency(edge) || !edge_type(edge) {
            continue;
        }
        let existing = dependency_key(scope, edge)?;
        if existing == pair {
            return Err(Fault(409, "identity-taken"));
        }
        if edge["type"] == kind {
            neighbors
                .entry(existing[0].to_string())
                .or_default()
                .push(existing[1].to_string());
        }
    }
    if matches!(
        kind,
        "dependency/ready-affecting/hard-blocking/blocks"
            | "dependency/ready-affecting/hard-blocking/conditional-blocks"
            | "dependency/ready-affecting/parent-child"
    ) {
        let source = pair[0].to_string();
        let mut todo = vec![pair[1].to_string()];
        let mut visited = BTreeSet::new();
        while let Some(key) = todo.pop() {
            if key == source {
                return Err(INVALID_STATE);
            }
            if visited.insert(key.clone())
                && let Some(next) = neighbors.get(&key)
            {
                todo.extend(next.iter().cloned());
            }
        }
    }
    Ok(())
}
pub(super) fn validate_edges(scope: &Scope, heads: &Heads, id: &str, rep: &Value) -> Checked<()> {
    if edge_type(rep) && dependency(rep) {
        check_graph(scope, heads, id, rep)?;
    }
    if edge_type(rep) {
        for endpoint in ["source", "target"] {
            let key = local_endpoint(scope, &rep["body"][endpoint])?;
            if cascading(rep)
                && key.is_some_and(|key| heads.get(key).is_some_and(|head| head["retired"] == true))
            {
                return Err(Fault(409, "referential-integrity"));
            }
        }
    }
    Ok(())
}
pub(super) fn dependents(scope: &Scope, heads: &Heads, root: &str) -> Checked<Vec<String>> {
    let mut reverse: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (key, rep) in heads.iter().filter(|(_, rep)| cascading(rep)) {
        for side in ["source", "target"] {
            if let Some(id) = local_endpoint(scope, &rep["body"][side])? {
                reverse.entry(id).or_default().push(key);
            }
        }
    }
    let mut seen = BTreeSet::from([root]);
    let mut queue = VecDeque::from([root]);
    let mut result = Vec::new();
    while let Some(id) = queue.pop_front() {
        for &key in reverse.get(id).into_iter().flatten() {
            if seen.insert(key) {
                queue.push_back(key);
                result.push(key.to_string());
            }
        }
    }
    Ok(result)
}

pub(super) fn caller(headers: &HeaderMap) -> Checked<Value> {
    let input = one(headers, "bdp-provenance")?
        .map(|v| parse_unique(v.as_bytes()))
        .transpose()?
        .unwrap_or(json!({}));
    validate_caller(input)
}
pub(super) fn validate_caller(input: Value) -> Checked<Value> {
    fields(&input, &["principals", "message", "metadata"])?;
    if let Some(message) = input.get("message")
        && !message.is_string()
    {
        return Err(INVALID);
    }
    if let Some(metadata) = input.get("metadata")
        && !metadata.is_object()
    {
        return Err(INVALID);
    }
    if let Some(actors) = input.get("principals") {
        for p in actors.as_array().ok_or(INVALID)? {
            fields(p, &["id", "displayName", "roles"])?;
            reqwest::Url::parse(string(&p["id"])?).map_err(|_| INVALID)?;
            if p.get("displayName").is_some_and(|n| !n.is_string())
                || p.get("roles").is_some_and(|roles| {
                    roles
                        .as_array()
                        .is_none_or(|r| r.iter().any(|v| !v.is_string()))
                })
            {
                return Err(INVALID);
            }
        }
    }
    Ok(input)
}
/// Stamp exactly one final representation of a changed resource. Do not trust
/// identity basis, timestamps or previous revisions from any caller payload.
pub(super) fn version(tx: &Commit<'_>, id: &str, mut next: Value, caller: &Value) -> Value {
    let before = tx.heads.get(id);
    let mut provenance = caller.clone();
    let mut principals = provenance["principals"]
        .take()
        .as_array()
        .cloned()
        .unwrap_or_default();
    for p in &mut principals {
        p["basis"] = json!("writer-supplied");
    }
    let service = tx
        .scope
        .address
        .split("/scopes/")
        .next()
        .unwrap_or_default();
    let principal = format!(
        "{service}/bpim/v1/principals/{}",
        percent_encoding::utf8_percent_encode(tx.actor, percent_encoding::NON_ALPHANUMERIC)
    );
    principals.push(json!({"id":principal,"basis":"channel-authenticated","authority":service}));
    provenance["principals"] = json!(principals);
    provenance["committedAt"] = json!(tx.stamp);
    provenance["inception"] = json!(before.map_or("create", |prev| if prev["retired"] == true {
        "revive"
    } else {
        prev["provenance"]["inception"]
            .as_str()
            .unwrap_or("unknown")
    }));
    if let Some(previous) = before {
        provenance["previousRevision"] = previous["id"]["rev"].clone();
    }
    next["id"] = json!({"id":id,"rev":Uuid::new_v4()});
    if next.get("metadata").is_none() {
        next["metadata"] = json!({});
    }
    next["storageClass"] = json!("durable");
    next["createdAt"] = before.map_or_else(|| json!(tx.stamp), |old| old["createdAt"].clone());
    next["provenance"] = provenance;
    next
}
pub(super) fn tombstone(tx: &Commit<'_>, id: &str, caller: &Value) -> Value {
    let mut state = authored(&tx.heads[id]);
    state["body"] = Value::Null;
    state["retired"] = Value::Bool(true);
    version(tx, id, state, caller)
}

pub(super) struct Request<'a> {
    pub method: Method,
    pub target: Option<&'a str>,
    pub headers: &'a HeaderMap,
    pub query: &'a Params,
    pub data: &'a [u8],
}
fn check_envelope(input: &Value, create: bool) -> Checked<Value> {
    let writable = &["type", "authority", "body", "metadata", "requestedId"][..];
    fields(
        input,
        &[
            "type",
            "authority",
            "body",
            "metadata",
            "requestedId",
            "id",
            "createdAt",
            "storageClass",
            "retired",
            "provenance",
        ],
    )?;
    if create {
        fields(input, writable)?;
    } else {
        fields(
            input,
            &[
                "type",
                "authority",
                "body",
                "metadata",
                "id",
                "createdAt",
                "storageClass",
                "retired",
                "provenance",
            ],
        )?;
    }
    if !input.is_object() || !input["type"].is_string() || input.get("body").is_none() {
        return Err(BAD);
    }
    Ok(authored(input))
}
fn proposed(input: &Value) -> Checked<String> {
    let id = proposed_id(input)?;
    if reserved(&id) {
        return Err(INVALID);
    }
    Ok(id)
}
fn revision_tag(value: &str) -> Checked<&str> {
    // The pin's Rust client sends the opaque token directly. Preserve the
    // single-token binding alongside D.3's strong quoted form. Reject weak
    // validators, lists and all partial or ambiguous forms. A wildcard asserts existence.
    if value == "*" {
        return Ok(value);
    }
    if value.starts_with('"') && value.ends_with('"') && value.len() > 2 {
        let token = &value[1..value.len() - 1];
        if !token.contains(['"', ' ']) {
            return Ok(token);
        }
    } else if !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_~.".contains(&b))
    {
        return Ok(value);
    }
    Err(BAD)
}
impl Request<'_> {
    fn verify(&self, restricted: bool) -> Checked<()> {
        let create = self.method == Method::POST;
        let put = self.method == Method::PUT;
        let delete = self.method == Method::DELETE;
        if !create {
            options(self.query, &["precondition", "revive", "dryRun", "cascade"])?;
        } else {
            options(self.query, &[])?;
        }
        if one(self.headers, "idempotency-key")?.is_some() && !create {
            return Err(INVALID);
        }
        let absent = one(self.headers, "if-none-match")?;
        let guard = one(self.headers, "if-match")?;
        if guard.is_some() && create
            || absent.is_some() && (!put || absent != Some("*") || guard.is_some())
        {
            return Err(BAD);
        }
        if restricted
            && (absent.is_some() || guard.is_some() || self.query.contains_key("precondition"))
        {
            return Err(INVALID);
        }
        if let Some(token) = guard {
            revision_tag(token)?;
        }
        for arg in self.query.keys() {
            match arg.as_str() {
                "revive" if !put || flag(self.query, arg)? => return Err(INVALID),
                "cascade" | "dryRun" if !delete => return Err(INVALID),
                _ => (),
            }
        }
        if delete {
            if !self.data.is_empty() {
                return Err(BAD);
            }
        } else if self.method == Method::PATCH {
            media(self.headers, "application/json-patch+json")?;
        } else {
            media(self.headers, "application/json")?;
        }
        Ok(())
    }
    fn guards(&self, scope: &Scope, previous: Option<&Value>) -> Checked<()> {
        if self.headers.contains_key("if-none-match") && previous.is_some() {
            return Err(TAKEN);
        }
        if let Some(validator) = one(self.headers, "if-match")? {
            let rev = revision_tag(validator)?;
            if previous.is_none_or(|r| rev != "*" && r["id"]["rev"] != rev) {
                return Err(Fault(412, "revision-mismatch"));
            }
        }
        if let Some(filter) = self.query.get("precondition") {
            let conditions = parse(filter.as_bytes()).map_err(|_| INVALID)?;
            let fits = satisfies(scope, previous.unwrap_or(&Value::Null), &conditions)?;
            if previous.is_none() || !fits {
                return Err(UNMET);
            }
        }
        Ok(())
    }
}
fn idempotency(headers: &HeaderMap) -> Checked<Option<&str>> {
    let key = one(headers, "idempotency-key")?;
    if key.is_some_and(|s| !valid(s, 1024)) {
        return Err(INVALID);
    }
    Ok(key)
}
pub(super) fn fingerprint(request: &Value) -> String {
    format!("{:x}", Sha256::digest(request.to_string()))
}
fn created(scope: &Scope, pin: Value) -> Checked<Response> {
    let mut result = reply(201, pin.clone());
    let id = string(&pin["id"])?;
    header(&mut result, "location", &location(&scope.address, id))?;
    header(
        &mut result,
        "etag",
        &format!("\"{}\"", string(&pin["rev"])?),
    )?;
    Ok(result)
}
fn resolve_guard<'a>(
    tx: &'a Commit<'_>,
    id: &str,
    request: &Request<'_>,
) -> Checked<Option<&'a Value>> {
    let existing = tx.heads.get(id);
    if request.method == Method::POST && existing.is_some() {
        return Err(TAKEN);
    }
    if existing.is_none() && matches!(request.method, Method::PATCH | Method::DELETE) {
        return Err(NOT_FOUND);
    }
    if existing.is_some_and(|old| old["retired"] == true)
        && request.method != Method::DELETE
        && !request.headers.contains_key("if-none-match")
    {
        return Err(GONE);
    }
    request.guards(tx.scope, existing)?;
    Ok(existing)
}
fn plan_write(
    tx: &Commit<'_>,
    id: &str,
    request: &Request<'_>,
    input: &Value,
    caller: &Value,
) -> Checked<(Vec<Value>, Value)> {
    let previous = resolve_guard(tx, id, request)?;
    if request.method == Method::DELETE {
        return plan_delete(tx, id, caller, request.query);
    }
    let mut state = if request.method == Method::PATCH {
        patch(previous.ok_or(NOT_FOUND)?, input)?
    } else {
        check_envelope(input, request.method == Method::POST)?
    };
    if let Some(authority) = state.get_mut("authority") {
        absolute(tx.scope, authority)?;
    }
    validate_type(&state)?;
    validate_edges(tx.scope, &tx.heads, id, &state)?;
    if let Some(old) = previous {
        if same_state(old, &state) {
            return Ok((vec![], old["id"].clone()));
        }
        if old.get("authority").is_some_and(|v| v.get("rev").is_some())
            && (old["authority"] != state["authority"] || old["type"] != state["type"])
        {
            return Err(INVALID_STATE);
        }
    }
    let next = version(tx, id, state, caller);
    let reply = next["id"].clone();
    Ok((vec![next], reply))
}
fn plan_delete(
    tx: &Commit<'_>,
    id: &str,
    caller: &Value,
    params: &Params,
) -> Checked<(Vec<Value>, Value)> {
    let preview = flag(params, "dryRun")?;
    let cascade = flag(params, "cascade")?;
    let mut response = json!({"dryRun":preview,"cascaded":[]});
    if tx.heads[id]["retired"] == true {
        if !preview {
            response["rev"] = tx.heads[id]["id"]["rev"].clone();
        }
        return Ok((vec![], response));
    }
    let closure = dependents(tx.scope, &tx.heads, id)?;
    if !preview && !cascade && !closure.is_empty() {
        return Err(Fault(409, "referential-integrity"));
    }
    let mut changes = vec![];
    let mut children = vec![];
    for child in closure {
        if preview {
            children.push(json!({"id":child}));
        } else {
            let tomb = tombstone(tx, &child, caller);
            children.push(tomb["id"].clone());
            changes.push(tomb);
        }
    }
    if !preview {
        let parent = tombstone(tx, id, caller);
        response["rev"] = parent["id"]["rev"].clone();
        changes.insert(0, parent);
    }
    response["cascaded"] = json!(children);
    Ok((changes, response))
}

pub(super) async fn write(
    session: &Session,
    scope: &Scope,
    request: Request<'_>,
) -> Checked<Response> {
    let creating = request.method == Method::POST;
    request.verify(scope.policy.restricted)?;
    if request.target.is_some_and(reserved) {
        return Err(INVALID);
    }
    let caller = caller(request.headers)?;
    let key = idempotency(request.headers)?;
    let payload = if request.method == Method::DELETE {
        Value::Null
    } else {
        parse_unique(request.data)?
    };
    if request.method == Method::PATCH && !payload.is_array() {
        return Err(BAD);
    }
    if creating && scope.policy.restricted && payload.get("requestedId").is_some() {
        return Err(INVALID);
    }
    let id = if let Some(target) = request.target {
        target.to_string()
    } else {
        proposed(&payload)?
    };
    let cause = one(request.headers, "bdp-cause")?
        .map_or_else(|| Uuid::new_v4().to_string(), str::to_string);
    let mut tx = Commit::begin(session, scope, &cause).await?;
    // Claims report occupancy without disclosing a hidden representation. Never
    // feed hidden state to a predicate or patch, even when a guard was supplied.
    if matches!(
        scope.authority(tx.actor),
        Authority::Read | Authority::Hidden
    ) {
        let claiming = request.method == Method::POST
            || request.headers.contains_key("if-none-match")
            || matches!(scope.authority(tx.actor), Authority::Hidden)
                && request.method == Method::PUT;
        return Err(if claiming && tx.heads.contains_key(&id) {
            TAKEN
        } else {
            DENIED
        });
    }
    // The opaque key alone identifies a create within the actor's scope.
    // A retry with a different proposal must return the original pin.
    let digest = fingerprint(&json!(key));
    let receipt = key.map(|key| Receipt {
        key,
        operation: "create",
        fingerprint: &digest,
    });
    if let Some(receipt) = receipt.as_ref()
        && let Some(replayed) = tx.replay(receipt).await?
    {
        return created(scope, replayed);
    }
    let (effects, response) = plan_write(&tx, &id, &request, &payload, &caller)?;
    let mut out = if creating {
        created(scope, response.clone())?
    } else {
        reply(200, response.clone())
    };
    if let Some(rev) = response["rev"].as_str() {
        header(&mut out, "etag", &format!("\"{rev}\""))?;
    }
    if !effects.is_empty() {
        header(&mut out, "bdp-cause", &tx.cause)?;
        header(&mut out, "bdp-transaction", &tx.marker.to_string())?;
    }
    tx.publish(&effects, receipt.as_ref(), &response).await?;
    Ok(out)
}
