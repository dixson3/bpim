//! Closed operation registry. Resource data can select an existing implementation
//! but never provides executable instructions, credentials or a dispatch URL.
use super::{wire::*, wire_data::*, wire_ops::*, wire_values::*, *};
use axum::{
    http::HeaderMap,
    response::{IntoResponse, Response},
};

pub(super) const PARAM: Fault = Fault(400, "invalid-parameter");
const QUERY: Fault = Fault(400, "malformed-query");
const ROOT: &str = "sys/packages/";

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Member {
    Reflect,
    Query,
    Ready,
    Claim,
    Release,
    Close,
    Reopen,
    Assign,
    Echo,
    Refuse,
    Broken,
    Remove,
}
use Member::*;

fn registry(scope: &Scope) -> Vec<(&'static str, Member)> {
    let mut entries = vec![
        ("stdlib/reflect", Reflect),
        ("stdlib/query", Query),
        ("issue/ready", Ready),
    ];
    if !scope.policy.read_only {
        entries.extend([
            ("issue/claim", Claim),
            ("issue/unclaim", Release),
            ("issue/close", Close),
            ("issue/reopen", Reopen),
            ("native/assign", Assign),
        ]);
    }
    entries
}
fn scalar(name: &str) -> Value {
    json!({"kind":"scalar","of":name})
}
fn any() -> Value {
    json!({"kind":"json-type","jsonSchema":{"kind":"inline","text":"{}"}})
}
fn array(element: Value) -> Value {
    json!({"kind":"array","element":element})
}
fn parameter(name: &str, ty: Value, required: bool) -> Value {
    json!({"name":name,"type":ty,"required":required})
}
impl Member {
    fn safe(self) -> bool {
        matches!(self, Reflect | Query | Ready | Echo | Remove)
    }
    fn body(self, path: &str) -> Value {
        let (package, name) = path.split_once('/').unwrap_or(("native", path));
        let text = |name| parameter(name, scalar("string"), false);
        let issue = || parameter("issue", json!({"kind":"ref"}), true);
        let params = match self {
            Reflect => vec![text("memberType"), text("authority")],
            Query => vec![
                parameter("where", any(), true),
                parameter("sort", array(any()), false),
                parameter("select", any(), false),
                parameter("limit", scalar("integer"), false),
            ],
            Ready => vec![
                text("type"),
                text("excludeType"),
                text("assignee"),
                parameter("limit", scalar("integer"), false),
            ],
            Claim => vec![issue()],
            Release => vec![issue(), text("ifAssignee")],
            Close => vec![
                issue(),
                text("closeReason"),
                parameter("force", scalar("bool"), false),
            ],
            Reopen => vec![issue(), text("reason")],
            Assign => vec![parameter("issues", array(json!({"kind":"ref"})), true)],
            Echo => vec![
                parameter("n", scalar("number"), true),
                parameter(
                    "tags",
                    json!({"kind":"union","options":[array(scalar("string")),{"kind":"json-type","jsonSchema":{"kind":"inline","text":"{\"type\":\"null\"}"}}]}),
                    false,
                ),
            ],
            Refuse | Broken | Remove => vec![],
        };
        let authority = if package == "native" {
            "https://bpim.dev/operations".to_owned()
        } else {
            format!(
                "{}/packages/{package}.md",
                CORE_DOCUMENT.trim_end_matches("/core.md")
            )
        };
        let mut body = json!({"packageAuthority":{"scope":"uri","id":authority,"rev":BDP_REVISION},"memberName":name,"signature":{"parameters":params,"success":if matches!(self,Reflect|Query|Ready|Assign){array(any())}else{any()}},"produces":["json"],"safe":self.safe(),"atomic":true});
        if self == Query {
            body["produces"] = json!(["json", "jsonl"])
        }
        if !self.safe() {
            body["signature"]["failure"] = any()
        }
        body
    }
}
pub(super) fn installed(scope: &Scope, id: &str) -> Option<Value> {
    let path = id.strip_prefix(ROOT)?;
    let (_, member) = registry(scope).into_iter().find(|(p, _)| *p == path)?;
    Some(representation(member, path, id))
}
fn representation(member: Member, path: &str, id: &str) -> Value {
    let body = member.body(path);
    json!({"id":{"id":id,"rev":fingerprint(&body)},"type":"operation","authority":{"scope":"uri","id":CORE_DOCUMENT,"rev":BDP_REVISION},"body":body,"metadata":{},"createdAt":"2026-01-01T00:00:00Z","provenance":{"principals":[],"inception":"unknown","committedAt":"2026-01-01T00:00:00Z"},"storageClass":"intrinsic"})
}
pub(super) fn catalog(scope: &Scope) -> impl Iterator<Item = Value> + '_ {
    registry(scope)
        .into_iter()
        .map(|(path, member)| representation(member, path, &format!("{ROOT}{path}")))
}
/// Only this closed set of local handlers
/// can be stored. Validate this on writes, restore and again at resolution.
fn stored(rep: &Value) -> Checked<Member> {
    let body = &rep["body"];
    fields(body, &["implementation", "signature"])?;
    let op = match string(&body["implementation"])? {
        "issue-ready" => Ready,
        "issue-claim" => Claim,
        "echo" => Echo,
        "always-refuses" => Refuse,
        "always-faults" => Broken,
        "remove-dependency" => Remove,
        _ => return Err(INVALID_STATE),
    };
    if let Some(signature) = body.get("signature")
        && signature != &op.body("stored")["signature"]
    {
        return Err(INVALID_STATE);
    }
    Ok(op)
}
pub(super) fn definition(rep: &Value) -> Checked<()> {
    if rep.get("authority").is_some_and(|a| !core_authority(a)) {
        return Err(INVALID);
    }
    stored(rep).map(|_| ())
}

pub(super) fn envelope(value: Value) -> Checked<Value> {
    fields(
        &value,
        &[
            "arguments",
            "idempotencyKey",
            "causedBy",
            "calledBy",
            "metadata",
            "provenance",
        ],
    )
    .map_err(|_| BAD)?;
    if !value["arguments"].is_object() {
        return Err(BAD);
    }
    let key = value["idempotencyKey"].as_str().ok_or(BAD)?;
    if !(1..=256).contains(&key.len())
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(BAD);
    }
    for k in ["causedBy", "calledBy"] {
        if let Some(v) = value.get(k) {
            string(v)?;
        }
    }
    if value.get("metadata").is_some_and(|m| !m.is_object()) {
        return Err(BAD);
    }
    Ok(value)
}
fn check_type(v: &Value, ty: &Value) -> bool {
    match ty["kind"].as_str() {
        Some("scalar") => match ty["of"].as_str() {
            Some("string") => v.is_string(),
            Some("number") => v.is_number(),
            Some("integer") => v.is_i64() || v.is_u64(),
            Some("bool") => v.is_boolean(),
            _ => false,
        },
        Some("array") => v
            .as_array()
            .is_some_and(|a| a.iter().all(|item| check_type(item, &ty["element"]))),
        Some("union") => ty["options"]
            .as_array()
            .is_some_and(|a| a.iter().any(|t| check_type(v, t))),
        Some("literal") => v == &ty["value"],
        Some("ref") => {
            v.is_object()
                && v["id"].is_string()
                && v.get("scope").is_none_or(|s| s.is_string() || s.is_null())
                && v.get("rev").is_none_or(Value::is_string)
        }
        Some("json-type") => match ty["jsonSchema"]["text"].as_str() {
            Some("{}") => true,
            Some(r#"{"type":"null"}"#) => v.is_null(),
            _ => false,
        },
        _ => false,
    }
}
fn bind(args: &Value, signature: &Value) -> Checked<()> {
    let declarations = signature["parameters"].as_array().ok_or(PARAM)?;
    for name in args.as_object().ok_or(BAD)?.keys() {
        if !declarations.iter().any(|p| p["name"] == name.as_str()) {
            return Err(PARAM);
        }
    }
    for p in declarations {
        match args.get(string(&p["name"])?) {
            None if p["required"] == true => return Err(PARAM),
            Some(v) if !check_type(v, &p["type"]) => return Err(PARAM),
            _ => {}
        }
    }
    Ok(())
}
pub(super) fn settle(mut result: Value, lines: bool) -> Checked<Response> {
    let status = match result["outcome"]["kind"].as_str() {
        Some("success") => 200,
        Some("failure") => 409,
        Some("fault") => result["outcome"]["problem"]["status"]
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .filter(|value| (400..600).contains(value))
            .ok_or(BAD)?,
        _ => return Err(BAD),
    };
    let mut output = if lines && status == 200 {
        let mut bytes = Vec::new();
        for item in result["outcome"]["value"]
            .take()
            .as_array()
            .ok_or(INVALID)?
        {
            serde_json::to_writer(&mut bytes, item).map_err(|_| BAD)?;
            bytes.push(b'\n');
        }
        serde_json::to_writer(&mut bytes, &result).map_err(|_| BAD)?;
        let len = bytes.len();
        let mut response = bytes.into_response();
        header(&mut response, "content-type", "application/jsonl")?;
        header(&mut response, "content-length", &len.to_string())?;
        response
    } else {
        reply(status, result.clone())
    };
    if let Some(rev) = result["outcome"]["value"]
        .get("rev")
        .and_then(Value::as_str)
    {
        header(&mut output, "etag", &format!("\"{rev}\""))?
    }
    header(&mut output, "vary", "Accept")?;
    for (k, h) in [
        ("callId", "bdp-call-id"),
        ("cause", "bdp-cause"),
        ("transaction", "bdp-transaction"),
    ] {
        if let Some(v) = result[k].as_str() {
            header(&mut output, h, v)?
        }
    }
    Ok(output)
}
fn resolve(tx: &Commit<'_>, id: &str) -> Checked<(Member, Value)> {
    if let Some(path) = id.strip_prefix(ROOT) {
        let (_, member) = registry(tx.scope)
            .into_iter()
            .find(|(name, _)| *name == path)
            .ok_or(NOT_FOUND)?;
        return Ok((member, representation(member, path, id)));
    }
    let rep = tx.heads.get(id).ok_or(NOT_FOUND)?;
    if rep["retired"] == true {
        return Err(GONE);
    }
    if rep["type"] != "operation" || rep.get("authority").is_some_and(|a| !core_authority(a)) {
        return Err(NOT_FOUND);
    }
    Ok((stored(rep)?, rep.clone()))
}
fn accept(id: &str, headers: &HeaderMap) -> Checked<bool> {
    let ordinary = quality(headers, "application/json")?;
    let stream = id.strip_prefix(ROOT) == Some("stdlib/query")
        && quality(headers, "application/jsonl")? > ordinary;
    if !stream && ordinary <= 0.0 {
        return Err(Fault(406, "not-acceptable"));
    }
    Ok(stream)
}
pub(super) struct Context<'a> {
    pub(super) cause: &'a str,
    pub(super) provenance: Value,
    pub(super) inherited: Option<&'a str>,
}
/// The bearer has already terminated at authentication. No handler receives the
/// request headers. Only validated provenance and correlation enter the commit.
pub(super) fn context_for_call<'a>(
    headers: &'a HeaderMap,
    input: &'a Value,
    call: &'a str,
) -> Checked<Context<'a>> {
    let mut provenance = caller(headers)?;
    if let Some(p) = input.get("provenance") {
        if one(headers, "bdp-provenance")?.is_some() {
            return Err(PARAM);
        }
        provenance = validate_caller(p.clone())?;
    }
    let inherited = one(headers, "bdp-cause")?;
    if let (Some(incoming), Some(body)) = (inherited, input.get("causedBy"))
        && body != incoming
    {
        return Err(PARAM);
    }
    let cause = input
        .get("causedBy")
        .and_then(Value::as_str)
        .or(inherited)
        .unwrap_or(call);
    if cause.is_empty() || cause.parse::<axum::http::HeaderValue>().is_err() {
        return Err(PARAM);
    }
    if input.get("metadata").is_some() && one(headers, "bdp-metadata")?.is_some() {
        return Err(PARAM);
    }
    if input
        .get("metadata")
        .is_some_and(|m| m.to_string().len() > 16384)
    {
        return Err(Fault(413, "request-too-large"));
    }

    Ok(Context {
        cause,
        provenance,
        inherited,
    })
}
pub(super) async fn invoke(
    session: &Session,
    scope: &Scope,
    id: &str,
    headers: &HeaderMap,
    raw: &[u8],
) -> Checked<Response> {
    if scope.authority(&session.principal) == Authority::Hidden {
        return Err(DENIED);
    }
    let lines = accept(id, headers)?;
    let input = envelope(parse_unique(raw)?)?;
    let args = &input["arguments"];
    let call = Uuid::new_v4().to_string();
    let Context {
        cause,
        provenance,
        inherited,
    } = context_for_call(headers, &input, &call)?;
    let mut tx = Commit::begin(session, scope, cause).await?;
    let (member, rep) = resolve(&tx, id)?;
    if !member.safe() && (scope.policy.read_only || scope.authority(tx.actor) == Authority::Read) {
        return Err(DENIED);
    }
    // Installed and stored handlers use the same declaration for reflection and binding.
    let declaration;
    let signature = if let Some(builtin) = rep["body"].get("signature") {
        builtin
    } else {
        declaration = member.body("stored");
        &declaration["signature"]
    };
    bind(args, signature)?;
    let digest = fingerprint(&json!([
        id,
        input,
        provenance,
        inherited,
        one(headers, "bdp-metadata")?
    ]));
    let receipt = Receipt {
        operation: "call",
        key: string(&input["idempotencyKey"])?,
        fingerprint: &digest,
    };
    if !member.safe()
        && let Some(previous) = tx.replay(&receipt).await?
    {
        return settle(previous["reply"].clone(), false);
    }
    let (outcome, changes) = execute(&tx, member, args, &provenance, &rep)?;
    let mut result = json!({"outcome":outcome,"callId":call,"cause":cause});
    if !member.safe() {
        result["transaction"] = json!(tx.marker);
        let mut frame = json!({"callId":call,"at":tx.stamp,"transaction":tx.marker,"cause":cause});
        for field in ["calledBy", "causedBy"] {
            if let Some(v) = input.get(field) {
                frame[field] = v.clone()
            }
        }
        let mut operation = rep["id"].clone();
        operation["scope"] = json!(scope.address);
        tx.publish(
            &changes,
            Some(&receipt),
            &json!({"reply":result,"frame":frame,"operation":operation}),
        )
        .await?;
    }
    settle(result, lines)
}
fn execute(
    tx: &Commit<'_>,
    member: Member,
    args: &Value,
    provenance: &Value,
    operation: &Value,
) -> Checked<(Value, Vec<Value>)> {
    let success = |v: Value| Ok((json!({"kind":"success","value":v}), vec![]));
    match member {
        Echo => success(args.clone()),
        Refuse => Ok((json!({"kind":"failure","error":{"kind":"refused"}}), vec![])),
        Broken => Ok((
            json!({"kind":"fault","problem":{"type":"tag:bdp.dev,2026:problem/temporarily-unavailable","code":"temporarily-unavailable","title":"Operation unavailable","status":503,"retry":"after-delay"}}),
            vec![],
        )),
        // A nullary revision witness for the upstream bare-return fixture.
        Remove => success(json!({"rev":operation["id"]["rev"]})),
        Reflect => {
            if let Some(t) = args.get("memberType")
                && !matches!(t.as_str(), Some("operation" | "type"))
            {
                return Err(PARAM);
            }
            if let Some(authority) = args.get("authority") {
                reqwest::Url::parse(string(authority)?).map_err(|_| PARAM)?;
            }
            let mut result = Vec::new();
            for member in catalog(tx.scope) {
                let body = &member["body"];
                if args.get("memberType").is_none_or(|v| v == "operation")
                    && args
                        .get("authority")
                        .is_none_or(|v| v == &body["packageAuthority"]["id"])
                {
                    result.push(body.clone())
                }
            }
            success(json!(result))
        }
        Query => success(query(tx, args)?),
        _ => super::wire_issue::issue(tx, member, args, provenance),
    }
}

fn predicate(scope: &Scope, row: &Value, expr: &Value) -> Checked<bool> {
    match expr["kind"].as_str() {
        Some("cond") => {
            fields(expr, &["kind", "condition"])?;
            satisfies(scope, row, &json!([expr["condition"]]))
        }
        Some("all" | "any") => {
            fields(expr, &["kind", "of"])?;
            let all = expr["kind"] == "all";
            let mut matched = all;
            for child in expr["of"].as_array().ok_or(QUERY)? {
                // Check all children, even those beyond a true disjunction.
                if predicate(scope, row, child)? != all {
                    matched = !all
                }
            }
            Ok(matched)
        }
        Some("not") => {
            fields(expr, &["kind", "expr"])?;
            Ok(!predicate(scope, row, &expr["expr"])?)
        }
        Some("via") => {
            fields(expr, &["kind", "edge", "direction", "where"])?;
            string(&expr["edge"])?;
            if expr
                .get("direction")
                .is_some_and(|d| d != "out" && d != "in")
            {
                return Err(QUERY);
            }
            Err(Fault(422, "query-capability-unsupported"))
        }
        _ => Err(QUERY),
    }
}
fn query(tx: &Commit<'_>, args: &Value) -> Checked<Value> {
    let count = bound(args)?;
    let mut rows = Vec::new();
    let scope = tx.scope;
    let inventory = tx
        .heads
        .values()
        .filter(|v| v["retired"] != true)
        .cloned()
        .chain([capabilities(&scope.address, Some(scope))])
        .chain(catalog(scope));
    for row in inventory {
        if predicate(scope, &row, &args["where"]).map_err(|f| if f.0 == 422 { f } else { QUERY })? {
            rows.push(row)
        }
    }
    rows.sort_by(|a, b| a["id"]["id"].as_str().cmp(&b["id"]["id"].as_str()));
    if let Some(keys) = args.get("sort") {
        let mut params = Params::new();
        params.insert("sort".into(), keys.to_string());
        super::wire_history::select(scope, &mut rows, &params).map_err(|_| PARAM)?;
    }
    rows.truncate(count);
    if let Some(mask) = args.get("select") {
        let params = Params::from([("select".to_owned(), mask.to_string())]);
        let selector = Selector::from_params(&params).map_err(|_| PARAM)?;
        if !scope.policy.selectors || selector.requires_expansion() {
            return Err(Fault(422, "query-capability-unsupported"));
        }
        for row in &mut rows {
            *row = selector.apply(row.take());
        }
    }
    Ok(Value::Array(rows))
}
pub(super) fn bound(args: &Value) -> Checked<usize> {
    args.get("limit").map_or(Ok(usize::MAX), |v| {
        v.as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n > 0)
            .ok_or(PARAM)
    })
}
