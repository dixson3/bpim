//! The Core HTTP binding, including the public discovery floor. Split the
//! action fence before decoding ids. Never dispatch a scope URI as a network URL.
use super::{wire_data::*, wire_values::*, *};
use axum::{
    Json,
    body::Bytes,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use std::collections::BTreeMap;

const CAPS: &str = "sys/capabilities";
pub(super) const VERSION: &str = "0.2.3";
pub(super) const CORE_DOCUMENT: &str =
    "https://github.com/gastownhall/bdp/blob/main/specs/generated/core.md";
const ESCAPE: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'-');
pub(super) fn location(base: &str, id: &str) -> String {
    let path = id
        .split('/')
        .map(|part| {
            if part == "-" {
                "%2D".to_owned()
            } else {
                utf8_percent_encode(part, ESCAPE).to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    format!("{base}{path}")
}
fn decode(raw: &str) -> Checked<String> {
    for (i, b) in raw.bytes().enumerate() {
        if b == b'%'
            && !raw
                .as_bytes()
                .get(i + 1..i + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
        {
            return Err(INVALID);
        }
    }
    let text = percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| INVALID)?
        .into_owned();
    if text.chars().any(char::is_control) {
        return Err(INVALID);
    }
    Ok(text)
}
pub(super) fn validate_name(id: &str) -> Checked<()> {
    if !valid(id, 2000) || id.len() > 2000 || id.split('/').any(|s| matches!(s, "" | "." | "..")) {
        Err(INVALID)
    } else {
        Ok(())
    }
}
fn path_id(raw: &str) -> Checked<String> {
    if raw.split('/').any(|segment| segment == "-") {
        return Err(INVALID);
    }
    let id = decode(raw)?;
    validate_name(&id)?;
    Ok(id)
}
#[derive(Debug)]
pub(super) enum Endpoint {
    Signpost,
    Resource(String),
    Create,
    Revisions(String),
    Enumerate,
    Changes,
    Export,
    Import,
    Call(String),
}
fn endpoint(path: &str, method: &Method) -> Checked<Endpoint> {
    if path.is_empty() {
        return if method == Method::GET {
            Ok(Endpoint::Signpost)
        } else {
            Err(UNSUPPORTED)
        };
    }
    if let Some((raw, action)) = path
        .rsplit_once("-/")
        .filter(|(raw, _)| raw.is_empty() || raw.ends_with('/'))
    {
        let key = raw.strip_suffix('/').unwrap_or(raw);
        let (route, expected) = match (key, action) {
            ("", "create") => (Endpoint::Create, Method::POST),
            ("", "enumerate") => (Endpoint::Enumerate, Method::GET),
            ("", "changes") => (Endpoint::Changes, Method::GET),
            ("", "export") => (Endpoint::Export, Method::GET),
            ("", "import") => (Endpoint::Import, Method::POST),
            (_, "revisions") if !key.is_empty() => {
                (Endpoint::Revisions(path_id(key)?), Method::GET)
            }
            (_, "call") if !key.is_empty() => (Endpoint::Call(path_id(key)?), Method::POST),
            (_, "put" | "patch" | "delete") if *method == Method::POST => return Err(INVALID),
            _ => return Err(NOT_FOUND),
        };
        if method != expected {
            return Err(UNSUPPORTED);
        }
        return Ok(route);
    }
    if path.ends_with("/-") || path == "-" {
        return Err(NOT_FOUND);
    }
    Ok(Endpoint::Resource(path_id(path)?))
}

pub(super) fn one<'a>(headers: &'a HeaderMap, name: &str) -> Checked<Option<&'a str>> {
    let mut iter = headers.get_all(name).iter();
    let value = iter
        .next()
        .map(|h| h.to_str().map_err(|_| INVALID))
        .transpose()?;
    if iter.next().is_some() {
        return Err(INVALID);
    }
    Ok(value)
}
/// Inspect object keys before Value's map decoder can collapse duplicates.
/// serde_json performs syntax and depth validation first. Only quoted tokens
/// followed by a colon are keys, including escaped spellings of earlier keys.
pub(super) fn parse_unique(raw: &[u8]) -> Checked<Value> {
    let value = parse(raw)?;
    let mut stack = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'{' => stack.push(std::collections::HashSet::<String>::new()),
            b'}' => {
                stack.pop();
            }
            b'"' => {
                let start = i;
                i += 1;
                while raw[i] != b'"' {
                    if raw[i] == b'\\' {
                        i += 1
                    }
                    i += 1
                }
                let key = &raw[start..=i];
                if raw[i + 1..].iter().find(|c| !c.is_ascii_whitespace()) == Some(&b':')
                    && !stack
                        .last_mut()
                        .ok_or(BAD)?
                        .insert(serde_json::from_slice(key).map_err(|_| BAD)?)
                {
                    return Err(BAD);
                }
            }
            _ => {}
        }
        i += 1;
    }
    Ok(value)
}
pub(super) fn parse(raw: &[u8]) -> Checked<Value> {
    if raw.len() > 6 * 1024 * 1024 {
        return Err(Fault(413, "request-too-large"));
    }
    serde_json::from_slice(raw).map_err(|_| BAD)
}
pub(super) fn origin_session(provider: &Provider, headers: &HeaderMap) -> Checked<Session> {
    let unauthorized = Fault(401, "unauthenticated");
    let (scheme, bearer) = one(headers, "authorization")
        .ok()
        .flatten()
        .and_then(|v| v.split_once(' '))
        .ok_or(unauthorized)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(unauthorized);
    }
    provider.authenticate(bearer).map_err(|_| unauthorized)
}
pub(super) fn negotiate(headers: &HeaderMap, mime: &str) -> Checked<()> {
    if quality(headers, mime)? <= 0.0 {
        return Err(Fault(406, "not-acceptable"));
    }
    Ok(())
}
pub(super) fn quality(headers: &HeaderMap, mime: &str) -> Checked<f32> {
    let mut preference = None;
    for header in headers.get_all("accept") {
        for choice in header.to_str().map_err(|_| INVALID)?.split(',') {
            let mut parts = choice.split(';');
            let media = parts.next().unwrap_or_default().trim().to_ascii_lowercase();
            let rank = if media == mime {
                3
            } else if media == "application/*" && mime.starts_with("application/") {
                2
            } else if media == "*/*" {
                1
            } else {
                continue;
            };
            let mut quality = 1.0;
            for parameter in parts {
                let (key, value) = parameter.split_once('=').ok_or(INVALID)?;
                if key.trim().eq_ignore_ascii_case("q") {
                    quality = value
                        .trim()
                        .parse::<f32>()
                        .map_err(|_| Fault(406, "not-acceptable"))?;
                    if !(0.0..=1.0).contains(&quality) {
                        return Err(Fault(406, "not-acceptable"));
                    }
                }
            }
            if preference.is_none_or(|p| (rank, quality) > p) {
                preference = Some((rank, quality));
            }
        }
    }
    Ok(preference.map_or(
        if headers.contains_key("accept") {
            0.0
        } else {
            1.0
        },
        |(_, q)| q,
    ))
}
pub(super) fn media(headers: &HeaderMap, mime: &str) -> Checked<()> {
    if one(headers, "content-type")?
        .and_then(|s| s.split(';').next())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case(mime))
    {
        Ok(())
    } else {
        Err(Fault(415, "unsupported-media-type"))
    }
}
pub(super) type Params = BTreeMap<String, String>;
pub(super) fn parameters(uri: &Uri) -> Checked<Params> {
    let mut params = Params::new();
    for part in uri
        .query()
        .into_iter()
        .flat_map(|query| query.split('&'))
        .filter(|s| !s.is_empty())
    {
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        let key = decode(&k.replace('+', " "))?;
        let value = decode(&v.replace('+', " "))?;
        if params.insert(key, value).is_some() {
            return Err(INVALID);
        }
    }
    Ok(params)
}
pub(super) fn options(params: &Params, allowed: &[&str]) -> Checked<()> {
    for k in params.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(
                if matches!(
                    k.as_str(),
                    "include"
                        | "omit"
                        | "expand"
                        | "select"
                        | "where"
                        | "sort"
                        | "after"
                        | "limit"
                        | "cascade"
                        | "dryRun"
                        | "revive"
                        | "precondition"
                        | "revision"
                ) {
                    INVALID
                } else {
                    BAD
                },
            );
        }
    }
    Ok(())
}
pub(super) fn flag(params: &Params, key: &str) -> Checked<bool> {
    match params.get(key).map(String::as_str) {
        Some("true") => Ok(true),
        None | Some("false") => Ok(false),
        _ => Err(BAD),
    }
}
pub(super) fn context(headers: &HeaderMap) -> Checked<()> {
    let mut total = 0;
    for key in ["bdp-cause", "bdp-metadata", "bdp-provenance"] {
        if headers.contains_key(key.replace('-', "_")) {
            return Err(INVALID);
        }
        if let Some(value) = one(headers, key)? {
            total += value.len();
            if total > 16384 {
                return Err(Fault(413, "request-too-large"));
            }
            if key == "bdp-cause" {
                if value.is_empty() {
                    return Err(INVALID);
                }
            } else if !parse_unique(value.as_bytes())?.is_object() {
                return Err(INVALID);
            }
        }
    }
    Ok(())
}

pub(super) fn reply(status: u16, value: Value) -> Response {
    (
        StatusCode::from_u16(status).expect("registered status"),
        Json(value),
    )
        .into_response()
}
pub(super) fn header(response: &mut Response, name: &'static str, text: &str) -> Checked<()> {
    response
        .headers_mut()
        .insert(name, text.parse().map_err(|_| INVALID)?);
    Ok(())
}
impl Fault {
    fn response(self) -> Response {
        let Self(status, code) = self;
        let retry = match status {
            409 | 412 => "after-state-change",
            503 => "after-delay",
            _ => "never",
        };
        let mut out = reply(
            status,
            json!({"status":status,"type":format!("tag:bdp.dev,2026:problem/{code}"),"code":code,"title":code,"detail":if code=="invalid-parameter"{"Invalid parameter or service-managed field (id; propose it via requestedId, provenance, createdAt, retired, storageClass)."}else{code},"retry":retry}),
        );
        let h = out.headers_mut();
        h.insert("content-type", "application/problem+json".parse().unwrap());
        if status == 406 {
            h.insert("vary", "Accept".parse().unwrap());
        }
        if status == 401 {
            h.insert("www-authenticate", "Bearer".parse().unwrap());
        }
        out
    }
}
pub(super) fn discovery(base: &str) -> Value {
    json!({"version":VERSION,"revision":BDP_REVISION,"scope":base,"base":base,"links":{"serviceMeta":format!("{base}sys/capabilities")}})
}
pub(super) fn capabilities(base: &str, ordinary: Option<&Scope>) -> Value {
    let mut core = json!({"show":{"selector":ordinary.is_some_and(|s|s.policy.selectors)}});
    // The event stream is finite JSON Lines. No follow mode is advertised.
    if base.ends_with("/casefile/") {
        core["call"] = json!({});
    }
    if let Some(s) = ordinary {
        core["call"] = json!({});
        core["enumerate"] = json!({"conditions":["compare","matches","has","missing","contains","contains-any","excludes","is-type","not"],"selector":false,"sort":true,"compactFilter":false,"matchModes":["substring","glob","regex"],"maxLimit":256});
        core["revisions"] = json!({"selector":false});
        core["changes"] = json!({"sse":false});
        core["export"] = json!({"revisions":true,"selector":false});
        if !s.policy.read_only {
            core["import"] = json!({"historyRestore":!s.policy.current_only,"window":128});
        }
    }
    if let Some(s) = ordinary.filter(|s| !s.policy.read_only) {
        let allow = !s.policy.restricted;
        core["create"] =
            json!({"serverAllocatesId":true,"clientProposedId":allow,"idempotencyKey":true});
        core["put"] =
            json!({"ifRevision":allow,"ifAbsent":allow,"precondition":allow,"revive":false});
        core["patch"] = json!({"ifRevision":allow,"precondition":allow});
        core["delete"] = json!({"ifRevision":allow,"precondition":allow,"referentialIntegrity":true,"cascade":true,"dryRun":true});
    }
    let mut body = json!({"core":core,"scope":{"storageClasses":["durable"],"idModel":"permanent","revisionModel":"versioned","bodyFormSpill":false}});
    let rev = format!("{:x}", Sha256::digest(body.to_string()));
    json!({"id":{"id":CAPS,"rev":rev},"type":"capabilities","authority":{"scope":"uri","id":CORE_DOCUMENT,"rev":BDP_REVISION},"body":body.take(),"metadata":{},"createdAt":"2026-01-01T00:00:00Z","provenance":{"principals":[],"inception":"unknown","committedAt":"2026-01-01T00:00:00Z"},"storageClass":"intrinsic"})
}
fn discovery_read(
    base: &str,
    scope: Option<&Scope>,
    route: &Endpoint,
    params: &Params,
    headers: &HeaderMap,
) -> Checked<Response> {
    let can_select =
        scope.is_some_and(|s| s.policy.selectors) && !matches!(route, Endpoint::Signpost);
    options(
        params,
        if can_select {
            &["include", "omit", "select", "expand"]
        } else {
            &[]
        },
    )?;
    negotiate(headers, "application/json")?;
    if matches!(route, Endpoint::Signpost) {
        let signpost = discovery(base);
        let mut response = if base.ends_with("/casefile/") {
            let tag = format!("\"{}\"", super::wire_ops::fingerprint(&signpost));
            conditional(headers, &tag, signpost)?
        } else {
            reply(200, signpost)
        };
        header(&mut response, "link", CASEFILE_LINK)?;
        return Ok(response);
    }
    let rep = capabilities(base, scope);
    let tag = format!("\"{}\"", string(&rep["id"]["rev"])?);
    conditional(headers, &tag, Selector::from_params(params)?.apply(rep))
}
fn conditional(headers: &HeaderMap, tag: &str, rep: Value) -> Checked<Response> {
    let unchanged = one(headers, "if-none-match")?.is_some_and(|v| {
        v.split(',')
            .any(|item| item.trim().trim_start_matches("W/") == tag || item.trim() == "*")
    });
    let mut out = if unchanged {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        reply(200, rep)
    };
    header(&mut out, "etag", tag)?;
    Ok(out)
}
async fn retrieve(
    session: &Session,
    headers: &HeaderMap,
    scope: Option<&Scope>,
    sid: Uuid,
    id: &str,
    query: &Params,
) -> Checked<Response> {
    if scope.is_none_or(|s| !s.policy.selectors) {
        options(query, &["revision"])?;
    } else {
        options(query, &["revision", "select", "include", "omit", "expand"])?;
    }
    let pin = query.get("revision").map(String::as_str);
    if pin.is_some_and(str::is_empty) {
        return Err(INVALID);
    }
    let rep = if let Some(s) = scope {
        if let Some(member) = super::wire_calls::installed(s, id) {
            if pin.is_some() {
                return Err(INVALID);
            }
            member
        } else {
            s.read(&session.provider, id, pin).await?.ok_or(NOT_FOUND)?
        }
    } else {
        let pin = pin
            .map(|s| s.parse::<Uuid>().map_err(|_| NOT_FOUND))
            .transpose()?;
        serde_json::to_value(session.show(&ScopeId(sid), id, pin).await?).map_err(|_| INVALID)?
    };
    if rep["retired"] == true && pin.is_none() {
        return Err(GONE);
    }
    let rev = string(&rep["id"]["rev"])?.to_owned();
    let projected = if let Some(s) = scope {
        Selector::from_params(query)?
            .expand(rep, s, &session.provider)
            .await?
    } else {
        rep
    };
    conditional(headers, &format!("\"{rev}\""), projected)
}
async fn dispatch(
    provider: &Provider,
    path: &str,
    method: Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &Bytes,
) -> Checked<Response> {
    let (raw, relative) = path.split_once('/').ok_or(NOT_FOUND)?;
    let sid = raw.parse::<Uuid>().map_err(|_| NOT_FOUND)?;
    if sid.to_string() != raw {
        return Err(NOT_FOUND);
    }
    let scope = Scope::lookup(provider, sid).await?;
    let base = format!("{}/scopes/{sid}/", provider.0.origin);
    let route = endpoint(relative, &method)?;
    let public = method == Method::GET
        && (matches!(route, Endpoint::Signpost)
            || matches!(&route,Endpoint::Resource(id) if id==CAPS));
    if public {
        if scope.is_none()
            && !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT FROM bpim.cases WHERE address=$1)",
            )
            .bind(&base)
            .fetch_one(&provider.0.pool)
            .await
            .map_err(Error::from)?
        {
            return Err(NOT_FOUND);
        }
        if !body.is_empty() {
            return Err(BAD);
        }
        return discovery_read(&base, scope.as_ref(), &route, &parameters(uri)?, headers);
    }
    let actor = origin_session(provider, headers)?;
    if let Some(s) = &scope
        && s.authority(&actor.principal) == Authority::Hidden
        && !matches!(method, Method::PUT | Method::POST)
    {
        return Err(NOT_FOUND);
    }
    context(headers)?;
    let params = parameters(uri)?;
    match &route {
        Endpoint::Resource(id) if method == Method::GET => {
            if !body.is_empty() {
                return Err(BAD);
            }
            negotiate(headers, "application/json")?;
            retrieve(&actor, headers, scope.as_ref(), sid, id, &params).await
        }
        Endpoint::Resource(_)
            if !matches!(method, Method::PUT | Method::PATCH | Method::DELETE) =>
        {
            Err(UNSUPPORTED)
        }
        Endpoint::Create | Endpoint::Resource(_) => {
            let Some(scope) = scope.as_ref() else {
                return Err(UNSUPPORTED);
            };
            if scope.policy.read_only {
                return Err(UNSUPPORTED);
            }
            let target = if let Endpoint::Resource(id) = &route {
                Some(id.as_str())
            } else {
                None
            };
            if scope.authority(&actor.principal) == Authority::Read
                && matches!(method, Method::DELETE | Method::PATCH)
            {
                if let Some(id) = target
                    && matches!(method, Method::DELETE | Method::PATCH)
                    && scope.read(provider, id, None).await?.is_none()
                {
                    return Err(NOT_FOUND);
                }
                return Err(DENIED);
            }
            negotiate(headers, "application/json")?;
            super::wire_ops::write(
                &actor,
                scope,
                super::wire_ops::Request {
                    method,
                    target,
                    headers,
                    query: &params,
                    data: body,
                },
            )
            .await
        }
        Endpoint::Revisions(_)
        | Endpoint::Enumerate
        | Endpoint::Changes
        | Endpoint::Export
        | Endpoint::Import => {
            let s = scope.as_ref().ok_or(UNSUPPORTED)?;
            if let Endpoint::Revisions(id) = &route
                && (id == CAPS || super::wire_calls::installed(s, id).is_some())
            {
                return Err(INVALID);
            }
            if matches!(route, Endpoint::Import) {
                if s.policy.read_only {
                    return Err(UNSUPPORTED);
                }
                if !matches!(
                    s.authority(&actor.principal),
                    Authority::Owner | Authority::Write
                ) {
                    return Err(DENIED);
                }
                return super::wire_import::receive(&actor, s, headers, &params, body).await;
            }
            if !body.is_empty() {
                negotiate(
                    headers,
                    if matches!(route, Endpoint::Changes | Endpoint::Export) {
                        "application/jsonl"
                    } else {
                        "application/json"
                    },
                )?;
                return Err(BAD);
            }
            super::wire_history::read(&actor, s, &route, headers, &params).await
        }
        Endpoint::Call(op) => {
            let scope = scope.as_ref().ok_or(UNSUPPORTED)?;
            options(&params, &[])?;
            media(headers, "application/json")?;
            super::wire_calls::invoke(&actor, scope, op, headers, body).await
        }
        Endpoint::Signpost => Err(UNSUPPORTED),
    }
}
pub(super) fn body_error(status: StatusCode) -> Response {
    if status == StatusCode::PAYLOAD_TOO_LARGE {
        Fault(413, "request-too-large").response()
    } else {
        BAD.response()
    }
}

pub(super) const CASEFILE_LINK: &str =
    "</casefile/>; rel=\"urn:bpim:casefile\"; type=\"application/json\"";

pub(super) fn catalog_link() -> String {
    format!(
        "</casefile/{}>; rel=\"service-desc\"; type=\"application/json\"",
        super::casefile::CATALOG
    )
}

pub(super) async fn casefile(
    provider: &Provider,
    path: &str,
    method: Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response {
    async {
        let route = endpoint(path, &method)?;
        if let Endpoint::Call(id) = &route {
            context(headers)?;
            options(&parameters(uri)?, &[])?;
            media(headers, "application/json")?;
            return super::casefile::call(provider, id, headers, body).await;
        }
        if method != Method::GET {
            return Err(UNSUPPORTED);
        }
        if !body.is_empty() {
            return Err(BAD);
        }
        let base = format!("{}/casefile/", provider.0.origin);
        let params = parameters(uri)?;
        match &route {
            Endpoint::Signpost => discovery_read(&base, None, &route, &params, headers),
            Endpoint::Resource(id) if id == CAPS => {
                let mut meta = discovery_read(&base, None, &route, &params, headers)?;
                header(&mut meta, "link", &catalog_link())?;
                Ok(meta)
            }
            Endpoint::Resource(id) => {
                options(&params, &[])?;
                negotiate(headers, "application/json")?;
                let rep = super::casefile::representation(id).ok_or(NOT_FOUND)?;
                conditional(headers, &format!("\"{}\"", string(&rep["id"]["rev"])?), rep)
            }
            _ => Err(UNSUPPORTED),
        }
    }
    .await
    .unwrap_or_else(Fault::response)
}

pub(super) async fn serve(
    provider: &Provider,
    path: &str,
    method: Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response {
    dispatch(provider, path, method, uri, headers, body)
        .await
        .unwrap_or_else(Fault::response)
}
