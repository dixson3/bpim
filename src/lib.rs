//! Durable case registry and scoped Core reads. The host owns the Tokio runtime.
#![doc = include_str!("../docs/native-provider.md")]
pub mod archive;
pub mod case_evidence;
mod casefile;

/// Process-local tag for a settled Casefile operation. Contains only a static
/// dictionary entry and is never serialized as a response header.
#[derive(Clone, Copy)]
pub struct CasefileMethod {
    pub(crate) operation: &'static str,
    pub(crate) actor: &'static str,
    pub(crate) settlement: &'static str,
    pub(crate) refusal: Option<&'static str>,
}

impl CasefileMethod {
    /// The operation selected by the compiled dispatch registry.
    pub fn name(self) -> &'static str {
        self.operation
    }

    /// Closed synthetic slot, never an arbitrary principal or case identifier.
    pub fn synthetic_role(self) -> &'static str {
        self.actor
    }

    /// Registry reply, guarded receipt, read or declared refusal.
    pub fn settlement(self) -> &'static str {
        self.settlement
    }

    /// Static service refusal. Never derived from a principal, argument or free-form diagnostic.
    pub fn refusal(self) -> Option<&'static str> {
        self.refusal
    }
}
pub mod definitions;
mod http;
mod wire;
// Closed dispatch is available only on ordinary scopes.
mod wire_calls;
mod wire_data;
// Shared ordinary scope history and transfer primitives.
mod wire_history;
mod wire_import;
mod wire_issue;
mod wire_ops;
mod wire_values;
pub use wire_data::{OrdinaryScope, ScopePolicy};
mod workflow;
pub use http::{CasefileClient, Client, router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{Connection, PgConnection, PgPool, Row, postgres::PgRow};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use subtle::ConstantTimeEq;
use uuid::Uuid;
pub use workflow::*;

pub const BDP_REVISION: &str = "8d9cab6765af898f67e88cd91fd2e09aa3767eaa";
pub const CORE: &str = include_str!("bpim/baseline/core.openapi.json");
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid-parameter")]
    Invalid,
    #[error("malformed-request")]
    Malformed,
    #[error("not-acceptable")]
    Negotiation,
    #[error("unauthenticated")]
    Unauthorized,
    #[error("resource-not-found")]
    Missing,
    #[error("request-conflict")]
    Conflict,
    #[error("incompatible-installation")]
    Installation,
    #[error("temporarily-unavailable")]
    Unavailable,
    #[error("{0}")]
    Refused(&'static str),
    #[error("{0}")]
    Guard(&'static str),
    #[error("{0}")]
    Parameter(&'static str),
    #[error("invalid-definition")]
    Definition { field: String, cause: String },
}
impl From<sqlx::Error> for Error {
    fn from(e: sqlx::Error) -> Self {
        if e.as_database_error().and_then(|e| e.code()).as_deref() == Some("BP001") {
            Self::Conflict
        } else if e.as_database_error().and_then(|e| e.code()).as_deref() == Some("BP002") {
            Self::Guard("case-immutable")
        } else {
            Self::Unavailable
        }
    }
}
type Result<T> = std::result::Result<T, Error>;

// Opaque handles may be included in diagnostics. Keep credentials, principals, URLs and SQL out.
macro_rules! opaque_debug {
    ($($kind:ty),*) => {$(impl std::fmt::Debug for $kind {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>)->std::fmt::Result {
            f.debug_struct(stringify!($kind)).finish_non_exhaustive()
        }
    })*};
}
opaque_debug!(Config, Provider, Session, Client, Acquisition, Submission);

fn database_options(url: &str) -> Result<sqlx::postgres::PgConnectOptions> {
    use sqlx::{
        ConnectOptions,
        postgres::{PgConnectOptions, PgSslMode},
    };
    let opts = url
        .parse::<PgConnectOptions>()
        .map_err(|_| Error::Invalid)?;
    if opts.get_socket().is_none()
        && !opts.get_host().starts_with('/')
        && !matches!(opts.get_ssl_mode(), PgSslMode::VerifyFull)
    {
        return Err(Error::Invalid);
    }
    Ok(opts.disable_statement_logging())
}

/// Prepare dedicated roles in a fresh, single-purpose database using an administrator.
pub async fn bootstrap(url: &str) -> Result<()> {
    let mut db = PgConnection::connect_with(&database_options(url)?).await?;
    let mut tx = db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(1543800)")
        .execute(&mut *tx)
        .await?;
    for role in [
        "bpim_installer",
        "bpim_app",
        "bpim_storage",
        "bpim_importer",
        "bpim_verifier",
    ] {
        if !sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT FROM pg_roles WHERE rolname=$1)")
            .bind(role)
            .fetch_one(&mut *tx)
            .await?
        {
            sqlx::query(&format!("CREATE ROLE {role} LOGIN NOINHERIT"))
                .execute(&mut *tx)
                .await?;
        }
    }
    sqlx::raw_sql(include_str!("bootstrap.sql"))
        .execute(&mut *tx)
        .await?;
    check_role(&mut tx, None).await?;
    tx.commit().await?;
    Ok(())
}
async fn check_role(db: &mut PgConnection, role: Option<&str>) -> Result<()> {
    let valid: bool = sqlx::query_scalar(include_str!("roles.sql"))
        .bind(role)
        .fetch_one(db)
        .await?;
    if !valid {
        return Err(Error::Installation);
    }
    Ok(())
}
async fn verify_schema(db: &mut PgConnection, version: i32) -> Result<()> {
    let source = include_str!("install.sql")
        .split("$$")
        .nth(1)
        .ok_or(Error::Installation)?;
    let mut statement = if version == 1 {
        sqlx::query_scalar(include_str!("verify_v1.sql"))
    } else if version == 2 {
        sqlx::query_scalar(include_str!("verify_v2.sql"))
    } else if version == 3 {
        sqlx::query_scalar(include_str!("verify_v3.sql"))
    } else if version == 4 {
        sqlx::query_scalar(include_str!("verify_v4.sql"))
    } else if version == 5 {
        sqlx::query_scalar(include_str!("verify_v5.sql"))
    } else if version == 6 {
        sqlx::query_scalar(include_str!("verify_v6.sql"))
    } else if version == 7 {
        sqlx::query_scalar(include_str!("verify_v7.sql"))
    } else if version == 8 {
        sqlx::query_scalar(include_str!("verify_v8.sql"))
    } else if version == 9 {
        sqlx::query_scalar(include_str!("verify_v9.sql"))
    } else if version == 10 {
        sqlx::query_scalar(include_str!("verify_v10.sql"))
    } else if version == 11 {
        sqlx::query_scalar(include_str!("verify_v11.sql"))
    } else {
        sqlx::query_scalar(include_str!("verify.sql"))
    }
    .bind(source);
    if version >= 2 {
        for (i, body) in include_str!("workflow.sql")
            .split("$$")
            .skip(1)
            .step_by(2)
            .enumerate()
        {
            if i == 1 && version >= 3 {
                continue;
            }
            statement = statement.bind(body)
        }
    }
    if version >= 3 {
        for (pos, body) in include_str!("archive.sql")
            .split("$$")
            .skip(1)
            .step_by(2)
            .enumerate()
        {
            if pos == 2 && version >= 4 {
                continue;
            }
            statement = statement.bind(body)
        }
    }
    if version >= 4 {
        for (position, body) in include_str!("restore.sql")
            .split("$$")
            .skip(1)
            .step_by(2)
            .enumerate()
        {
            if version == 12 && position == 1 {
                statement = statement.bind(
                    include_str!("sealing.sql")
                        .split("$$")
                        .nth(5)
                        .ok_or(Error::Installation)?,
                );
                continue;
            }
            if version >= 11 && position == 1 {
                statement = statement.bind(
                    include_str!("bindings.sql")
                        .split("$$")
                        .nth(3)
                        .ok_or(Error::Installation)?,
                );
                continue;
            }
            if version >= 5 && position == 6 {
                continue;
            }
            statement = statement.bind(body);
        }
    }
    if version >= 5 {
        for body in include_str!("retire.sql").split("$$").skip(1).step_by(2) {
            statement = statement.bind(body);
        }
    }
    if version >= 6 {
        let mut bodies = include_str!("guards.sql").split("$$").skip(1).step_by(2);
        let guard = if version == 12 {
            include_str!("sealing.sql").split("$$").nth(1)
        } else {
            bodies.next()
        };
        statement = statement.bind(guard.ok_or(Error::Installation)?);
        let function = if version == 12 {
            include_str!("sealing.sql").split("$$").nth(3)
        } else if version == 6 {
            bodies.next()
        } else if version == 11 {
            include_str!("bindings.sql").split("$$").nth(1)
        } else if version == 10 {
            include_str!("generations.sql").split("$$").nth(1)
        } else if version == 9 {
            include_str!("processes.sql").split("$$").nth(1)
        } else if version == 8 {
            include_str!("decisions.sql").split("$$").nth(1)
        } else {
            include_str!("ownership.sql").split("$$").nth(1)
        };
        statement = statement.bind(function.ok_or(Error::Installation)?);
    }

    let valid: bool = statement
        .fetch_one(&mut *db)
        .await
        .map_err(|_| Error::Installation)?;
    if !valid {
        return Err(Error::Installation);
    }
    Ok(())
}
/// Serialize schema installation and validation under the installer login.
pub async fn install(url: &str) -> Result<()> {
    let mut db = PgConnection::connect_with(&database_options(url)?).await?;
    let mut tx = db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(1543800)")
        .execute(&mut *tx)
        .await?;
    check_role(&mut tx, Some("bpim_installer")).await?;
    let predecessor = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT FROM pg_namespace WHERE nspname IN ('bpim_registry','bpim_scopes'))",
    )
    .fetch_one(&mut *tx)
    .await?;
    if predecessor {
        return Err(Error::Installation);
    }
    if !sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT FROM pg_namespace WHERE nspname='bpim')",
    )
    .fetch_one(&mut *tx)
    .await?
    {
        sqlx::raw_sql(include_str!("install.sql"))
            .execute(&mut *tx)
            .await?;
    }
    let version = sqlx::query_scalar::<_, i32>("SELECT version FROM bpim.version")
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| Error::Installation)?;
    if version == 1 {
        verify_schema(&mut tx, 1).await?;
        sqlx::raw_sql(include_str!("workflow.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if matches!(version, 1 | 2) {
        verify_schema(&mut tx, 2).await?;
        sqlx::raw_sql(include_str!("archive.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if matches!(version, 1..=3) {
        verify_schema(&mut tx, 3).await?;
        sqlx::raw_sql(include_str!("restore.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if matches!(version, 1..=4) {
        verify_schema(&mut tx, 4).await?;
        sqlx::raw_sql(include_str!("retire.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if matches!(version, 1..=5) {
        verify_schema(&mut tx, 5).await?;
        if sqlx::query_scalar::<_, bool>("SELECT to_regnamespace('bpim_wire') IS NOT NULL")
            .fetch_one(&mut *tx)
            .await?
        {
            wire_data::verify_previous(&mut tx).await?;
        }
        sqlx::raw_sql(include_str!("guards.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if matches!(version, 1..=6) {
        verify_schema(&mut tx, 6).await?;
        if version == 6 {
            wire_data::verify_six(&mut tx).await?;
        }
        sqlx::raw_sql(include_str!("ownership.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if matches!(version, 1..=7) {
        verify_schema(&mut tx, 7).await?;
        if version == 7 {
            wire_data::verify_seven(&mut tx).await?;
        }
        sqlx::raw_sql(include_str!("decisions.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if matches!(version, 1..=8) {
        verify_schema(&mut tx, 8).await?;
        if version == 8 {
            wire_data::verify_eight(&mut tx).await?;
        }
        sqlx::raw_sql(include_str!("processes.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if matches!(version, 1..=9) {
        verify_schema(&mut tx, 9).await?;
        if version == 9 {
            wire_data::verify_nine(&mut tx).await?;
        }
        sqlx::raw_sql(include_str!("generations.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if matches!(version, 1..=10) {
        verify_schema(&mut tx, 10).await?;
        if version == 10 {
            wire_data::verify_ten(&mut tx).await?;
        }
        sqlx::raw_sql(include_str!("bindings.sql"))
            .execute(&mut *tx)
            .await?;
    }
    if (1..=11).contains(&version) {
        // An existing installation must pass both predecessor checks before the archive upgrade.
        verify_schema(&mut tx, 11).await?;
        if version == 11 {
            wire_data::verify_eleven(&mut tx).await?;
        }
        sqlx::raw_sql(include_str!("sealing.sql"))
            .execute(&mut *tx)
            .await?;
    }
    verify_schema(&mut tx, 12).await?;
    if !sqlx::query_scalar::<_, bool>("SELECT to_regnamespace('bpim_wire') IS NOT NULL")
        .fetch_one(&mut *tx)
        .await?
    {
        sqlx::raw_sql(include_str!("wire.sql"))
            .execute(&mut *tx)
            .await?;
    }
    wire_data::verify(&mut tx, None).await?;
    tx.commit().await?;
    Ok(())
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaseId(pub Uuid);
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScopeId(pub Uuid);
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pin {
    pub id: String,
    pub rev: Uuid,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Resource {
    pub id: Pin,
    #[serde(rename = "type")]
    pub kind: String,
    pub body: Value,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Case {
    pub id: CaseId,
    pub address: String,
    pub generation: i32,
    pub state: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    pub id: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub scope: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub rev: Option<Uuid>,
}
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Provision {
    pub key: String,
    pub title: String,
}
#[derive(Deserialize)]
pub struct Config {
    pub database_url: String,
    pub origin: String,
    pub credentials: HashMap<String, String>,
    #[serde(default)]
    pub humans: HashSet<String>,
}
struct Inner {
    pool: PgPool,
    origin: String,
    credentials: Vec<(String, [u8; 32])>,
    // Each online instance signs public inspection cuts. Exported anchors retain its verification key.
    evidence_signer: ring::signature::Ed25519KeyPair,
    archive: std::sync::OnceLock<archive::Storage>,
    provenance: Option<archive::restore::Provenance>,
    // Match complete bearer values even inside arbitrary explicitly released bytes.
    release_filter: aho_corasick::AhoCorasick,
    humans: HashSet<String>,
}
#[derive(Clone)]
pub struct Provider(Arc<Inner>);
#[derive(Clone)]
pub struct Session {
    provider: Provider,
    principal: String,
}
fn origin(raw: &str) -> Result<String> {
    let u = reqwest::Url::parse(raw).map_err(|_| Error::Invalid)?;
    let value = u.origin().ascii_serialization();
    if !matches!(u.scheme(), "http" | "https")
        || raw.trim_end_matches('/') != value
        || raw.ends_with("//")
    {
        return Err(Error::Invalid);
    }
    Ok(value)
}
fn valid(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.chars().count() <= max && !value.contains('\0')
}
impl Provider {
    /// Public Ed25519 release authority for this serving instance.
    pub fn evidence_authority(&self) -> String {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use ring::signature::KeyPair;
        URL_SAFE_NO_PAD.encode(self.0.evidence_signer.public_key().as_ref())
    }
    pub async fn connect(config: Config) -> Result<Self> {
        let origin = origin(&config.origin)?;
        if config.credentials.is_empty()
            || !config
                .humans
                .iter()
                .all(|p| config.credentials.contains_key(p))
        {
            return Err(Error::Invalid);
        }
        let mut secrets = HashSet::new();
        let mut credentials = vec![];
        for (name, token) in config.credentials {
            if !valid(&name, 200)
                || token.is_empty()
                || !token.bytes().all(|b| b.is_ascii_graphic())
                || !secrets.insert(token.clone())
            {
                return Err(Error::Invalid);
            }
            credentials.push((name, Sha256::digest(token).into()));
        }
        let provenance;
        let pool = PgPool::connect_with(database_options(&config.database_url)?).await?;
        {
            let mut db = pool.acquire().await?;
            check_role(&mut db, Some("bpim_app")).await?;
            verify_schema(&mut db, 12).await?;
            wire_data::verify(&mut db, Some(&origin)).await?;
            provenance =
                archive::restore::reopen(&mut db, &origin, &credentials, &config.humans).await?;
            let mismatched = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT FROM bpim.cases
                 WHERE address<>$1 || '/scopes/' || scope || '/')",
            )
            .bind(&origin)
            .fetch_one(&mut *db)
            .await?;
            if mismatched {
                return Err(Error::Installation);
            }
        }
        Ok(Self(Arc::new(Inner {
            evidence_signer: case_evidence::key()?,
            pool,
            origin,
            credentials,
            archive: Default::default(),
            provenance,
            release_filter: aho_corasick::AhoCorasick::new(secrets.iter())
                .map_err(|_| Error::Invalid)?,
            humans: config.humans,
        })))
    }
    fn trusted_scope(&self, case: &Case, address: &str) -> bool {
        address == case.address
            || self.0.provenance.as_ref().is_some_and(|p| {
                p.ticket.case_id == case.id.0 && address == p.ticket.address(&p.ticket.origin)
            })
    }
    pub fn scope(&self, address: &str) -> Result<ScopeId> {
        parse_scope(&self.0.origin, address)
    }
    /// Bind a credential to the same authority used by the HTTP router.
    pub fn authenticate(&self, token: &str) -> Result<Session> {
        if self.0.provenance.is_some() && self.0.archive.get().is_none() {
            return Err(Error::Installation);
        }
        let hash = Sha256::digest(token);
        let mut found = None;
        for (name, secret) in &self.0.credentials {
            if bool::from(secret.ct_eq(&hash[..])) {
                found = Some(name.clone())
            }
        }
        Ok(Session {
            provider: self.clone(),
            principal: found.ok_or(Error::Unauthorized)?,
        })
    }
    /// Drain the pool shared by all sessions and routers after stopping ingress.
    pub async fn close(&self) {
        self.0.pool.close().await
    }
}
const VISIBLE: &str = include_str!("visible.sql");
impl Session {
    fn case(&self, row: PgRow) -> Result<Case> {
        Ok(Case {
            id: CaseId(
                row.get::<String, _>("id")
                    .parse()
                    .map_err(|_| Error::Installation)?,
            ),
            address: row.get("address"),
            generation: row.get("generation"),
            state: row.get("state"),
        })
    }
    fn visible<'a>(
        &'a self,
        sql: &'a str,
    ) -> sqlx::query::Query<'a, sqlx::Postgres, sqlx::postgres::PgArguments> {
        sqlx::query(sql)
            .bind(&self.principal)
            .bind(self.provider.0.humans.contains(&self.principal))
    }
    /// Retry the same principal, key and title to recover a committed case after a lost response.
    pub async fn provision(&self, request: Provision) -> Result<Case> {
        self.register_case(request, false).await
    }
    async fn register_case(&self, request: Provision, managed: bool) -> Result<Case> {
        if !valid(&request.key, 200)
            || !valid(&request.title, 1000)
            || !request
                .key
                .bytes()
                .all(|b| b.is_ascii_graphic() || b == b' ')
            || request.key.trim() != request.key
        {
            return Err(Error::Invalid);
        }
        let mut tx = self.provider.0.pool.begin().await?;
        // Use the native allocation lock before deciding whether this is a fresh case.
        // Never turn a pre-existing principal/key replay into an implicit migration.
        let initialize = if managed {
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1),hashtext($2))")
                .bind(&self.principal)
                .bind(&request.key)
                .execute(&mut *tx)
                .await?;
            sqlx::query_scalar::<_, bool>(
                "SELECT NOT EXISTS(SELECT FROM bpim.requests WHERE principal=$1 AND key=$2)",
            )
            .bind(&self.principal)
            .bind(&request.key)
            .fetch_one(&mut *tx)
            .await?
        } else {
            false
        };
        let id: String = sqlx::query_scalar("SELECT bpim.provision($1,$2,$3,$4)")
            .bind(&self.principal)
            .bind(request.key)
            .bind(request.title)
            .bind(&self.provider.0.origin)
            .fetch_one(&mut *tx)
            .await?;
        let case = self.case(
            self.visible(&format!("{VISIBLE} AND id=$3"))
                .bind(id)
                .fetch_one(&mut *tx)
                .await?,
        )?;
        if initialize {
            self.initialize_guards(&mut tx, &case).await?;
        }
        tx.commit().await?;
        Ok(case)
    }
    pub async fn list(&self) -> Result<Vec<Case>> {
        self.visible(&format!("{VISIBLE} ORDER BY id"))
            .fetch_all(&self.provider.0.pool)
            .await?
            .into_iter()
            .map(|r| self.case(r))
            .collect()
    }
    pub async fn open(&self, id: &CaseId) -> Result<Case> {
        self.case(
            self.visible(&format!("{VISIBLE} AND id=$3"))
                .bind(id.0.to_string())
                .fetch_optional(&self.provider.0.pool)
                .await?
                .ok_or(Error::Missing)?,
        )
    }
    /// Resolve a visible resource from the current head or its exact historical revision.
    pub async fn resolve(&self, case: &Case, pin: &Reference) -> Result<Resource> {
        let opened = self.open(&case.id).await?;
        if case.address != opened.address
            || pin
                .scope
                .as_ref()
                .is_some_and(|s| !self.provider.trusted_scope(&opened, s))
        {
            return Err(Error::Invalid);
        }
        let scope = self.provider.scope(&opened.address)?;
        self.read_visible(&scope, &pin.id, pin.rev, Some(case))
            .await
    }
    pub async fn show(
        &self,
        scope: &ScopeId,
        id: &str,
        revision: Option<Uuid>,
    ) -> Result<Resource> {
        self.read_visible(scope, id, revision, None).await
    }
    async fn read_visible(
        &self,
        scope: &ScopeId,
        id: &str,
        revision: Option<Uuid>,
        case: Option<&Case>,
    ) -> Result<Resource> {
        validate_id(id)?;
        let sql = format!(
            "SELECT r.rev,r.kind,r.body
             FROM bpim.revisions r JOIN ({VISIBLE}) allowed USING(scope)
             JOIN bpim.current_resource h ON h.scope=r.scope AND h.id=r.id
             WHERE allowed.state<>'retired' AND r.scope=$3 AND r.id=$4 AND r.rev=coalesce($5,h.rev)
             AND ($6::text IS NULL OR (allowed.id=$6 AND allowed.generation=$7 AND allowed.address=$8))"
        );
        let row = self
            .visible(&sql)
            .bind(scope.0.to_string())
            .bind(id)
            .bind(revision.map(|r| r.to_string()))
            .bind(case.map(|c| c.id.0.to_string()))
            .bind(case.map(|c| c.generation))
            .bind(case.map(|c| &c.address))
            .fetch_optional(&self.provider.0.pool)
            .await?
            .ok_or(Error::Missing)?;
        Ok(Resource {
            id: Pin {
                id: id.into(),
                rev: row
                    .get::<String, _>("rev")
                    .parse()
                    .map_err(|_| Error::Installation)?,
            },
            kind: row.get("kind"),
            body: row.get("body"),
        })
    }
}
fn parse_scope(origin: &str, address: &str) -> Result<ScopeId> {
    let raw = address
        .strip_prefix(&format!("{}/scopes/", origin))
        .and_then(|s| s.strip_suffix('/'))
        .ok_or(Error::Invalid)?;
    let id: Uuid = raw.parse().map_err(|_| Error::Invalid)?;
    if raw != id.to_string() {
        return Err(Error::Invalid);
    }
    Ok(ScopeId(id))
}

impl std::fmt::Display for CaseId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
fn validate_id(id: &str) -> Result<()> {
    if !valid(id, 2000)
        || id.split('/').any(|s| matches!(s, "" | "." | ".." | "-"))
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~/".contains(&b))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
