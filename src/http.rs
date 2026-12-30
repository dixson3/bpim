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
        let problem = json!({
            "status":status,"title":code,"code":code,
            "type":format!("tag:bdp.dev,2026:problem/{code}"),
            "retry":if status==503{"after-delay"}else{"never"}
        });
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
        .with_state(provider)
        .layer(axum::middleware::from_fn(context))
}
async fn context(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let scoped = request.uri().path().starts_with("/scopes/");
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
        headers.insert(
            "bdp-cause",
            cause.unwrap_or_else(|| Uuid::new_v4().to_string().parse().unwrap()),
        );
        headers.insert("vary", "Accept, Authorization".parse().unwrap());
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
    body: Bytes,
) -> Result<Response> {
    let path = uri.path();
    if path == "/health" && method == Method::GET {
        return Ok(Json(json!({"ready":true})).into_response());
    }
    let token = single(&headers, "authorization")
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
        .ok_or(Error::Unauthorized)?
        .1;
    let session = provider.authenticate(token)?;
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
    async fn send<T: serde::de::DeserializeOwned>(&self, request: RequestBuilder) -> Result<T> {
        let response = request
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        if !response.status().is_success() {
            return Err(Error::from_status(response.status().as_u16()));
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
            return Err(Error::Invalid);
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
