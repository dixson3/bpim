//! Storage boundary shared by the scoped HTTP primitives. Scope serialization
//! also protects predicates over absent ids and the transitive dependent set.
use super::*;
use sqlx::{Postgres, Transaction};
use std::collections::BTreeMap;

const DDL: &str = include_str!("wire.sql");
pub(super) async fn verify_previous(db: &mut PgConnection) -> Result<()> {
    check_schema(db, include_str!("wire_check.sql")).await
}
pub(super) async fn verify_six(db: &mut PgConnection) -> Result<()> {
    let legacy = include_str!("wire_check.sql").replace("ARRAY[5]", "ARRAY[6]");
    check_schema(db, &legacy).await
}
pub(super) async fn verify_seven(db: &mut PgConnection) -> Result<()> {
    let previous = include_str!("wire_check.sql").replace("ARRAY[5]", "ARRAY[7]");
    check_schema(db, &previous).await
}
pub(super) async fn verify_eight(db: &mut PgConnection) -> Result<()> {
    let legacy = include_str!("wire_check.sql").replace("ARRAY[5]", "ARRAY[8]");
    check_schema(db, &legacy).await
}
pub(super) async fn verify_nine(db: &mut PgConnection) -> Result<()> {
    let old = include_str!("wire_check.sql").replace("ARRAY[5]", "ARRAY[9]");
    check_schema(db, &old).await
}
pub(super) async fn verify_ten(db: &mut PgConnection) -> Result<()> {
    let current = include_str!("wire_check.sql").replace("ARRAY[5]", "ARRAY[10]");
    check_schema(db, &current).await
}
pub(super) async fn verify_eleven(db: &mut PgConnection) -> Result<()> {
    let sql = include_str!("wire_check.sql").replace("ARRAY[5]", "ARRAY[11]");
    check_schema(db, &sql).await
}
pub(super) async fn verify(db: &mut PgConnection, origin: Option<&str>) -> Result<()> {
    let current = include_str!("wire_check.sql").replace("ARRAY[5]", "ARRAY[12]");
    check_schema(db, &current).await?;
    if let Some(origin) = origin {
        let drift = sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM bpim_wire.scopes s WHERE address<>$1||'/scopes/'||scope||'/' OR EXISTS(SELECT FROM bpim.cases c WHERE c.scope=s.scope::text))")
            .bind(origin).fetch_one(db).await?;
        if drift {
            return Err(Error::Installation);
        }
    }
    Ok(())
}
async fn check_schema(db: &mut PgConnection, sql: &str) -> Result<()> {
    let mut check = sqlx::query_scalar::<_, Option<bool>>(sql);
    for body in DDL.split("$$").skip(1).step_by(2) {
        check = check.bind(body);
    }
    if check
        .fetch_one(&mut *db)
        .await
        .map_err(|_| Error::Installation)?
        != Some(true)
    {
        return Err(Error::Installation);
    }
    Ok(())
}

/// Scope policy is fixed at allocation. Credentials remain in the host's Config.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ScopePolicy {
    pub readers: Vec<String>,
    pub writers: Vec<String>,
    pub restricted: bool,
    pub read_only: bool,
    pub selectors: bool,
    pub retention: Option<u32>,
    pub snapshots: Option<u32>,
    pub current_only: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrdinaryScope {
    pub scope: Uuid,
    pub address: String,
}

/// Allocation is independent of Casefile provisioning. A human can share only
/// this new scope, with existing named principals. Keys are per creator.
impl Session {
    pub async fn provision_scope(
        &self,
        key: &str,
        mut policy: ScopePolicy,
    ) -> Result<OrdinaryScope> {
        let inner = &self.provider.0;
        if !inner.humans.contains(&self.principal) {
            return Err(Error::Refused("forbidden"));
        }
        if !valid(key, 200) || policy.retention == Some(0) || policy.snapshots == Some(0) {
            return Err(Error::Invalid);
        }
        for names in [&mut policy.readers, &mut policy.writers] {
            if names
                .iter()
                .any(|name| !inner.credentials.iter().any(|(p, _)| p == name))
            {
                return Err(Error::Invalid);
            }
            names.sort();
            names.dedup();
        }
        let scope = Uuid::new_v4();
        let address = format!("{}/scopes/{scope}/", inner.origin);
        let mut tx = inner.pool.begin().await?;
        sqlx::query("SELECT bpim_wire.allocate($1,$2,$3,$4,$5)")
            .bind(scope)
            .bind(&address)
            .bind(&self.principal)
            .bind(key)
            .bind(json!(&policy))
            .execute(&mut *tx)
            .await?;
        let row = sqlx::query(
            "SELECT scope,address,policy FROM bpim_wire.scopes WHERE creator=$1 AND request_key=$2",
        )
        .bind(&self.principal)
        .bind(key)
        .fetch_one(&mut *tx)
        .await?;
        if row.get::<Value, _>("policy") != json!(policy) {
            return Err(Error::Conflict);
        }
        tx.commit().await?;
        Ok(OrdinaryScope {
            scope: row.get("scope"),
            address: row.get("address"),
        })
    }
}

pub(super) struct Scope {
    pub id: Uuid,
    pub address: String,
    pub creator: String,
    pub policy: ScopePolicy,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Authority {
    Owner,
    Write,
    Read,
    Hidden,
}
impl Scope {
    pub fn authority(&self, actor: &str) -> Authority {
        if self.creator == actor {
            Authority::Owner
        } else if self.policy.writers.iter().any(|s| s == actor) {
            Authority::Write
        } else if self.policy.readers.iter().any(|s| s == actor) {
            Authority::Read
        } else {
            Authority::Hidden
        }
    }
    pub async fn lookup(provider: &Provider, scope: Uuid) -> Result<Option<Self>> {
        let base = format!("{}/scopes/{scope}/", provider.0.origin);
        sqlx::query("SELECT creator,policy FROM bpim_wire.scopes WHERE scope=$1 AND address=$2")
            .bind(scope)
            .bind(&base)
            .fetch_optional(&provider.0.pool)
            .await?
            .map(|row| {
                Ok(Self {
                    id: scope,
                    address: base,
                    creator: row.get("creator"),
                    policy: serde_json::from_value(row.get("policy"))
                        .map_err(|_| Error::Installation)?,
                })
            })
            .transpose()
    }
    pub async fn read(
        &self,
        provider: &Provider,
        id: &str,
        pin: Option<&str>,
    ) -> Result<Option<Value>> {
        sqlx::query_scalar::<_,String>("SELECT document FROM bpim_wire.versions WHERE scope=$1 AND id=$2 AND rev=coalesce($3,(SELECT rev FROM bpim_wire.heads WHERE scope=$1 AND id=$2))")
            .bind(self.id).bind(id).bind(pin).fetch_optional(&provider.0.pool).await?.map(|s|decode(&s)).transpose()
    }
}
fn decode(text: &str) -> Result<Value> {
    serde_json::from_str(text).map_err(|_| Error::Installation)
}

pub(super) type Heads = BTreeMap<String, Value>;
pub(super) struct Commit<'a> {
    pub scope: &'a Scope,
    pub actor: &'a str,
    pub marker: Uuid,
    pub cause: String,
    pub stamp: String,
    pub heads: Heads,
    pub tx: Transaction<'a, Postgres>,
}
pub(super) struct Receipt<'a> {
    pub operation: &'a str,
    pub key: &'a str,
    pub fingerprint: &'a str,
}
impl<'a> Commit<'a> {
    pub async fn begin(session: &'a Session, scope: &'a Scope, cause: &str) -> Result<Self> {
        let mut commit = Self::locked(session, scope, cause).await?;
        // Only writers need all current heads for guards and relationship checks.
        let heads = sqlx::query_as::<_, (String, String)>(
            "SELECT id, document FROM bpim_wire.heads
             JOIN bpim_wire.versions USING(scope,id,rev) WHERE scope=$1",
        )
        .bind(scope.id)
        .fetch_all(&mut *commit.tx)
        .await?;
        for (id, doc) in heads {
            commit.heads.insert(id, decode(&doc)?);
        }
        Ok(commit)
    }
    /// Cut readers use the same per-scope lock without copying the live heads.
    pub async fn locked(session: &'a Session, scope: &'a Scope, cause: &str) -> Result<Self> {
        let mut tx = session.provider.0.pool.begin().await?;
        sqlx::query("SELECT bpim_wire.acquire($1)")
            .bind(scope.id)
            .execute(&mut *tx)
            .await?;
        // Read after the lock in a separate READ COMMITTED statement. A waiter
        // must validate against the preceding writer's committed heads.
        let stamp = sqlx::query_scalar(
                "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')",
        ).fetch_one(&mut *tx).await?;
        Ok(Self {
            scope,
            actor: &session.principal,
            marker: Uuid::new_v4(),
            cause: cause.to_owned(),
            stamp,
            heads: BTreeMap::new(),
            tx,
        })
    }
    pub async fn replay(&mut self, receipt: &Receipt<'_>) -> Result<Option<Value>> {
        let found = sqlx::query_as::<_,(String,String)>(
                "SELECT fingerprint,reply FROM bpim_wire.receipts WHERE scope=$1 AND actor=$2 AND operation=$3 AND replay_key=$4",
        )
            .bind(self.scope.id).bind(self.actor).bind(receipt.operation).bind(receipt.key).fetch_optional(&mut *self.tx).await?;
        match found {
            Some((hash, _)) if hash != receipt.fingerprint => Err(Error::Conflict),
            Some((_, text)) => decode(&text).map(Some),
            None => Ok(None),
        }
    }
    /// `changes` contains each final post-image exactly once. Ordering is the
    /// caller's dependency order and becomes the order within a transaction.
    pub async fn publish(
        mut self,
        changes: &[Value],
        receipt: Option<&Receipt<'_>>,
        reply: &Value,
    ) -> Result<()> {
        self.stage(changes, receipt, reply).await?;
        self.tx.commit().await?;
        Ok(())
    }
    /// Keep all import groups and their final receipt inside the same SQL transaction.
    pub async fn stage(
        &mut self,
        changes: &[Value],
        receipt: Option<&Receipt<'_>>,
        reply: &Value,
    ) -> Result<()> {
        let mut items = Vec::new();
        for rep in changes {
            let id = rep["id"]["id"].as_str().ok_or(Error::Invalid)?;
            let previous = self.heads.get(id);
            let retired = rep["retired"] == true;
            let event = if retired {
                "deleted"
            } else if previous.is_none_or(|r| r["retired"] == true) {
                "created"
            } else {
                "updated"
            };
            items.push(json!({"id":id,"rev":rep["id"]["rev"],"previous":previous.map(|r|&r["id"]["rev"]),"document":rep.to_string(),"event":event}).to_string());
        }
        if !items.is_empty() || receipt.is_some() {
            sqlx::query(
                "SELECT bpim_wire.publish($1,$2,$3,$4::text::timestamptz,$5,$6,$7,$8,$9,$10)",
            )
            .bind(self.scope.id)
            .bind(self.actor)
            .bind(self.marker)
            .bind(&self.stamp)
            .bind(&self.cause)
            .bind(items)
            .bind(receipt.map(|r| r.operation))
            .bind(receipt.map(|r| r.key))
            .bind(receipt.map(|r| r.fingerprint))
            .bind(reply.to_string())
            .execute(&mut *self.tx)
            .await?;
        }
        Ok(())
    }
}
