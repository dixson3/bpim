use super::*;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{OriginalUri, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
};
use reqwest::{RequestBuilder, redirect::Policy};
const CASES: &str = "/bpim/v1/casefiles";
impl Error {
    fn status(&self) -> u16 {
        match self {
            Self::Invalid | Self::Malformed => 400,
            Self::Unauthorized => 401,
            Self::Refused(_) => 403,
            Self::Guard(_) => 409,
            Self::Parameter(_) | Self::Definition { .. } => 400,
            Self::Missing => 404,
            Self::Negotiation => 406,
            Self::Conflict => 409,
            _ => 503,
        }
    }
    fn from_status(status: u16) -> Self {
        match status {
            400 => Self::Invalid,
            401 => Self::Unauthorized,
            403 => Self::Refused("access-denied"),
            404 => Self::Missing,
            406 => Self::Negotiation,
            409 => Self::Conflict,
            _ => Self::Unavailable,
        }
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = self.status();
        let code = self.to_string();
        let mut problem = json!({
            "status":status,"title":code,"code":code,
            "type":format!("tag:bdp.dev,2026:problem/{code}"),
            "retry":if status==503{"after-delay"}else{"never"}
        });
        if let Error::Definition { field, cause } = &self {
            problem["field"] = json!(field);
            problem["cause"] = json!(cause);
        }
        let mut response = (StatusCode::from_u16(status).unwrap(), Json(problem)).into_response();
        response
            .headers_mut()
            .insert("content-type", "application/problem+json".parse().unwrap());
        if status == 401 {
            response
                .headers_mut()
                .insert("www-authenticate", "Bearer".parse().unwrap());
        }
        response
    }
}
pub fn router(provider: Provider) -> Router {
    Router::new()
        .fallback(handle)
        .layer(axum::extract::DefaultBodyLimit::max(6 * 1024 * 1024))
        .with_state(provider)
        .layer(axum::middleware::from_fn(context))
}
async fn context(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let path = request.uri().path();
    let scoped = path.starts_with("/scopes/") || path.starts_with("/casefile/");
    let cause = request
        .headers()
        .get("bdp-cause")
        .cloned()
        .filter(|v| !v.is_empty());
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert("cache-control", "no-store".parse().unwrap());
    if scoped {
        headers.insert("bdp-revision", BDP_REVISION.parse().unwrap());
        headers.entry("bdp-cause").or_insert_with(|| {
            cause.unwrap_or_else(|| Uuid::new_v4().to_string().parse().unwrap())
        });
        // Preserve route-specific negotiation (especially the finite feed).
        // Private point reads also depend on the presented bearer.
        headers
            .entry("vary")
            .or_insert_with(|| "Accept, Authorization".parse().unwrap());
    }
    response
}
fn accepts(headers: &HeaderMap) -> bool {
    if !headers.contains_key("accept") {
        return true;
    }
    let mut best = [None; 3];
    for header in headers.get_all("accept") {
        for item in header.to_str().unwrap_or_default().split(',') {
            let mut parts = item.split(';');
            let mime = parts.next().unwrap().trim().to_ascii_lowercase();
            let Some(i) = ["application/json", "application/*", "*/*"]
                .iter()
                .position(|v| *v == mime)
            else {
                continue;
            };
            let quality = parts
                .filter_map(|p| p.trim().split_once('='))
                .find(|(k, _)| k.eq_ignore_ascii_case("q"))
                .map_or(1., |(_, v)| v.parse::<f32>().unwrap_or(0.));
            best[i] = Some(quality > 0. && quality <= 1.);
        }
    }
    best.into_iter().flatten().next().unwrap_or(false)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Title {
    title: String,
}
async fn handle(
    State(provider): State<Provider>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    headers: HeaderMap,
    body: std::result::Result<Bytes, axum::extract::rejection::BytesRejection>,
) -> Result<Response> {
    let path = uri.path();
    let body = match body {
        Ok(data) => data,
        Err(e) if path.starts_with("/scopes/") || path.starts_with("/casefile/") => {
            return Ok(crate::wire::body_error(e.status()));
        }
        Err(e) => return Ok(e.into_response()),
    };
    if path == "/health" && method == Method::GET {
        return Ok(Json(json!({"ready":true})).into_response());
    }
    if let Some(target) = path.strip_prefix("/casefile/") {
        return Ok(crate::wire::casefile(&provider, target, method, &uri, &headers, &body).await);
    }
    if let Some(target) = path.strip_prefix("/scopes/") {
        return Ok(crate::wire::serve(&provider, target, method, &uri, &headers, &body).await);
    }
    let token = single(&headers, "authorization")
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
        .ok_or(Error::Unauthorized)?
        .1;
    let session = provider.authenticate(token)?;
    if path == "/bpim/v1/scopes" && method == Method::POST {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Allocate {
            key: String,
            policy: ScopePolicy,
        }
        let request: Allocate = serde_json::from_slice(&body).map_err(|_| Error::Invalid)?;
        return Ok(Json(
            session
                .provision_scope(&request.key, request.policy)
                .await?,
        )
        .into_response());
    }
    if path == "/bpim/v1/candidates" && method == Method::GET {
        return Ok(Json(session.candidates().await?).into_response());
    }
    if let Some((id, suffix)) = path
        .strip_prefix("/bpim/v1/casefiles/")
        .and_then(|s| s.split_once('/'))
    {
        let id = CaseId(id.parse().map_err(|_| Error::Missing)?);
        match (method.clone(), suffix) {
            (Method::POST, "resolve-pin") => {
                let case = session.open(&id).await?;
                let pin: Reference = serde_json::from_slice(&body).map_err(|_| Error::Invalid)?;
                return Ok(Json(session.resolve(&case, &pin).await?).into_response());
            }
            (Method::GET, "ready") => return Ok(Json(session.ready(&id).await?).into_response()),
            (Method::GET, "definitions/profile") => {
                return Ok(Json(session.definition_profile(&id).await?).into_response());
            }
            (Method::POST, _)
                if suffix == "definitions/validate" || suffix.starts_with("workflow/") =>
            {
                let op = suffix.strip_prefix("workflow/");
                if matches!(op, Some("publish-definition" | "invoke-definition") | None)
                    && body.len() > definitions::MAX_WIRE
                {
                    return Err(definitions::bad(
                        if op == Some("invoke-definition") {
                            "bindings"
                        } else {
                            "source"
                        },
                        "size-limit",
                    ));
                }
                let mut args: Value =
                    crate::wire::parse_unique(&body).map_err(|_| Error::Malformed)?;
                let generation = args
                    .as_object_mut()
                    .and_then(|m| m.remove("generation"))
                    .and_then(|g| g.as_i64())
                    .and_then(|n| i32::try_from(n).ok())
                    .filter(|n| *n > 0)
                    .ok_or(Error::Invalid)?;
                let mut case = session.open(&id).await?;
                case.generation = generation;
                let result = if let Some(op) = op {
                    let key = single(&headers, "idempotency-key").ok_or(Error::Invalid)?;
                    session.workflow(&case, op, key, args).await?
                } else {
                    let definition = serde_json::from_value(args)
                        .map_err(|_| definitions::bad("arguments", "invalid-arguments"))?;
                    session.validate_definition(&case, &definition).await?
                };
                return Ok(Json(result).into_response());
            }
            _ => return Err(Error::Missing),
        }
    }
    if path == CASES && method == Method::POST {
        let key = single(&headers, "idempotency-key")
            .ok_or(Error::Invalid)?
            .into();
        let title = serde_json::from_slice::<Title>(&body)
            .map_err(|e| {
                if e.is_syntax() || e.is_eof() {
                    Error::Malformed
                } else {
                    Error::Invalid
                }
            })?
            .title;
        return Ok(Json(session.provision(Provision { key, title }).await?).into_response());
    }
    if method != Method::GET {
        return Ok(StatusCode::METHOD_NOT_ALLOWED.into_response());
    }
    if path == CASES {
        return Ok(Json(session.list().await?).into_response());
    }
    if let Some(id) = path.strip_prefix("/bpim/v1/casefiles/") {
        return Ok(Json(
            session
                .open(&CaseId(id.parse().map_err(|_| Error::Missing)?))
                .await?,
        )
        .into_response());
    }
    let (scope, id) = path
        .strip_prefix("/scopes/")
        .and_then(|s| s.split_once('/'))
        .ok_or(Error::Missing)?;
    let mut revision = None;
    for part in uri.query().into_iter().flat_map(|q| q.split('&')) {
        match part.split_once('=').unwrap_or((part, "")) {
            ("revision", v) if revision.is_none() => revision = Some(v),
            ("revision" | "include" | "omit" | "expand" | "select", _) => {
                return Err(Error::Invalid);
            }
            _ => return Err(Error::Malformed),
        }
    }
    if !accepts(&headers) {
        return Err(Error::Negotiation);
    }
    let resource = session
        .show(
            &ScopeId(scope.parse().map_err(|_| Error::Missing)?),
            id,
            revision
                .map(|s| s.parse().map_err(|_| Error::Missing))
                .transpose()?,
        )
        .await?;
    Ok((
        [("etag", format!("\"{}\"", resource.id.rev))],
        Json(resource),
    )
        .into_response())
}
fn single<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    let mut values = headers.get_all(key).iter();
    let first = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(first)
}

#[path = "casefile_client.rs"]
mod casefile_client;
pub use casefile_client::CasefileClient;

/// An origin-bound bearer client. Redirects are never followed.
pub struct Client {
    origin: String,
    token: String,
    http: reqwest::Client,
}
impl Client {
    pub fn new(base: &str, token: String) -> Result<Self> {
        let origin = origin(base)?;
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Error::Invalid);
        }
        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|_| Error::Unavailable)?;
        Ok(Self {
            origin,
            token,
            http,
        })
    }
    pub async fn provision_scope(&self, key: &str, policy: ScopePolicy) -> Result<OrdinaryScope> {
        self.send(
            self.http
                .post(format!("{}/bpim/v1/scopes", self.origin))
                .json(&json!({"key":key,"policy":policy})),
        )
        .await
    }
    pub async fn candidates(&self) -> Result<Vec<Discovery>> {
        self.send(self.http.get(format!("{}/bpim/v1/candidates", self.origin)))
            .await
    }
    fn endpoint(&self, case: &Case, tail: &str) -> Result<String> {
        self.scope(&case.address)?;
        Ok(format!("{}/{}/{tail}", self.cases(), case.id.0))
    }
    pub async fn ready(&self, case: &Case) -> Result<Discovery> {
        self.send(self.http.get(self.endpoint(case, "ready")?))
            .await
    }
    pub async fn definition_profile(&self, case: &Case) -> Result<Value> {
        let cap: Value = self
            .send(self.http.get(self.endpoint(case, "definitions/profile")?))
            .await?;
        if cap["profile"] != definitions::PROFILE
            || cap["scope"] != case.address
            || !["validate", "publish-definition", "pinned-show"]
                .iter()
                .all(|name| {
                    cap["operations"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|op| op == name))
                })
        {
            return Err(Error::Parameter("unsupported-profile"));
        }
        Ok(cap)
    }
    pub async fn validate_definition(
        &self,
        case: &Case,
        document: &definitions::Definition,
    ) -> Result<Value> {
        let cap = self.definition_profile(case).await?;
        if !definitions::supports(&cap, &case.address, &document.format, None) {
            return Err(Error::Parameter("unsupported-format"));
        }
        let mut args = serde_json::to_value(document).map_err(|_| Error::Invalid)?;
        args["generation"] = json!(case.generation);
        self.send(
            self.http
                .post(self.endpoint(case, "definitions/validate")?)
                .json(&args),
        )
        .await
    }
    pub async fn publish_definition(
        &self,
        case: &Case,
        key: &str,
        document: &definitions::Definition,
    ) -> Result<Pin> {
        let result = self
            .workflow(
                case,
                "publish-definition",
                key,
                serde_json::to_value(document).map_err(|_| Error::Invalid)?,
            )
            .await?;
        serde_json::from_value(result).map_err(|_| Error::Malformed)
    }
    pub async fn get_definition(&self, case: &Case, reference: &Reference) -> Result<Resource> {
        if !reference.id.starts_with("definition/") || reference.rev.is_none() {
            return Err(Error::Invalid);
        }
        let result = self.resolve(case, reference).await?;
        if result.kind != "bpim/workflow-definition"
            || result.body["profile"] != definitions::PROFILE
        {
            return Err(Error::Malformed);
        }
        Ok(result)
    }
    pub async fn workflow(
        &self,
        case: &Case,
        op: &str,
        key: &str,
        mut args: Value,
    ) -> Result<Value> {
        let name = op.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
        if !name || op.is_empty() || !args.is_object() || args.get("generation").is_some() {
            return Err(Error::Invalid);
        }
        if matches!(op, "publish-definition" | "invoke-definition") {
            let cap = self.definition_profile(case).await?;
            if op == "publish-definition"
                && !definitions::supports(
                    &cap,
                    &case.address,
                    args["format"].as_str().ok_or(Error::Invalid)?,
                    None,
                )
            {
                return Err(Error::Parameter("unsupported-format"));
            }
            if op == "invoke-definition"
                && (!cap["operations"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == op))
                    || !cap["targets"]
                        .as_array()
                        .is_some_and(|a| a.contains(&args["target"])))
            {
                return Err(Error::Parameter("unsupported-target"));
            }
        }
        if args.get("expected").is_some() && args.get("scope").is_none() {
            args["scope"] = json!(case.address);
        }
        args["generation"] = json!(case.generation);
        self.send(
            self.http
                .post(self.endpoint(case, &format!("workflow/{op}"))?)
                .header("idempotency-key", key)
                .json(&args),
        )
        .await
    }
    async fn send<T: serde::de::DeserializeOwned>(&self, request: RequestBuilder) -> Result<T> {
        let response = request
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        if !response.status().is_success() {
            let status = response.status().as_u16();
            if status == 400
                && let Ok(problem) = response.json::<Value>().await
                && problem["code"] == "invalid-definition"
            {
                return Err(definitions::bad(
                    problem["field"].as_str().unwrap_or("source"),
                    problem["cause"].as_str().unwrap_or("invalid-source"),
                ));
            }
            return Err(Error::from_status(status));
        }
        response.json().await.map_err(|_| Error::Malformed)
    }
    fn cases(&self) -> String {
        format!("{}{CASES}", self.origin)
    }
    pub async fn provision(&self, r: &Provision) -> Result<Case> {
        self.send(
            self.http
                .post(self.cases())
                .header("idempotency-key", &r.key)
                .json(&json!({"title":r.title})),
        )
        .await
    }
    pub async fn open(&self, id: &CaseId) -> Result<Case> {
        self.send(self.http.get(format!("{}/{}", self.cases(), id.0)))
            .await
    }
    pub async fn list(&self) -> Result<Vec<Case>> {
        self.send(self.http.get(self.cases())).await
    }
    pub fn scope(&self, address: &str) -> Result<ScopeId> {
        parse_scope(&self.origin, address)
    }
    /// Resolve a serialized local reference only inside the case the caller opened.
    pub async fn resolve(&self, case: &Case, reference: &Reference) -> Result<Resource> {
        if reference.scope.as_ref().is_some_and(|s| s != &case.address) {
            let route = self.endpoint(case, "resolve-pin")?;
            // Validate imported aliases against the destination's installation record.
            // The address in the pin never becomes the request URL.
            return self.send(self.http.post(route).json(reference)).await;
        }
        self.show(&case.address, &reference.id, reference.rev).await
    }
    pub async fn show(&self, address: &str, id: &str, rev: Option<Uuid>) -> Result<Resource> {
        self.scope(address)?;
        validate_id(id)?;
        let mut request = self.http.get(format!("{address}{id}"));
        if let Some(r) = rev {
            request = request.query(&[("revision", r)])
        }
        let result: Resource = self.send(request).await?;
        if result.id.id != id || rev.is_some_and(|r| r != result.id.rev) {
            return Err(Error::Malformed);
        }
        Ok(result)
    }
}
