//! Disconnected installation and independent source-side verification.
//! All source evidence is carried in the authenticated pair and a separately
//! pinned integrity receipt. Import never takes or opens a source connection.
use super::*;
use ring::hmac;
use std::collections::BTreeSet as OrderedSet;

fn ensure(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::Guard("restore-integrity"))
    }
}
fn decode<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T> {
    serde_json::from_value(value.clone()).map_err(|_| Error::Invalid)
}
fn secretless<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    encode(&json!(value))
}
fn sign(bytes: &[u8], key: &[u8]) -> String {
    let domain = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, key),
        b"bpim/import-admission/1",
    );
    let sig = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, domain.as_ref()), bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.as_ref())
}
/// The historical identities whose authority was exercised or frozen. Runtime
/// credentials can rotate. Additional outsiders acquire no access to this case.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub owner: String,
    pub workers: OrderedSet<String>,
    pub humans: OrderedSet<String>,
}
fn collect_gate(v: &Value, out: &mut OrderedSet<String>) -> Result<()> {
    if let Some(people) = v.get("approvers") {
        for p in list(people)? {
            out.insert(string(p)?.to_owned());
        }
    }
    Ok(())
}
impl Authority {
    fn historical(history: &Value) -> Result<Self> {
        let owner = string(&history["case"]["owner_id"])?.to_owned();
        let workers: OrderedSet<String> = decode(&history["workers"])?;
        let mut humans = OrderedSet::new();
        for r in list(&history["revisions"])? {
            let body = &r["body"];
            match r["kind"].as_str() {
                Some("bpim/policy") => {
                    for g in body["gates"].as_object().ok_or(Error::Invalid)?.values() {
                        collect_gate(g, &mut humans)?
                    }
                }
                Some("bpim/proposal") => collect_gate(&body["gate"], &mut humans)?,
                _ => {}
            }
        }
        ensure(history["request"]["principal"] == owner)?;
        for receipt in list(&history["receipts"])? {
            let p = string(&receipt["principal"])?;
            ensure(p == owner || workers.contains(p) || humans.contains(p))?;
        }
        Ok(Self {
            owner,
            workers,
            humans,
        })
    }
    pub(crate) fn configured(
        &self,
        names: &[(String, [u8; 32])],
        humans: &HashSet<String>,
    ) -> Result<()> {
        let known = |name: &String| names.iter().any(|(k, _)| k == name);
        ensure(
            known(&self.owner)
                && self.workers.iter().all(known)
                && self.humans.iter().all(|p| known(p) && humans.contains(p)),
        )
    }
}
/// Obtain this value from the original owner's successful integrity verification.
/// No database password, archive key, bearer proof or filesystem path appears here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    pub installation: Uuid,
    pub origin: String,
    pub case_id: Uuid,
    pub scope_id: Uuid,
    pub generation: i32,
    pub entry: Entry,
    pub authority: Authority,
    pub source_store: Value,
    pub tag: String,
}
impl Ticket {
    fn signature(&self, key: &[u8]) -> Result<String> {
        let mut unsigned = self.clone();
        unsigned.tag.clear();
        Ok(sign(&secretless(&unsigned)?, key))
    }
    pub(super) fn authenticate(&self, key: &[u8]) -> Result<()> {
        ensure(
            self.generation == 1
                && self.entry.cut.seq > 0
                && self.origin == origin(&self.origin)?
                && self.entry.locator == locator(&self.entry.handle)
                && self
                    .tag
                    .as_bytes()
                    .ct_eq(self.signature(key)?.as_bytes())
                    .into(),
        )
    }
    fn check_case(&self, history: &Value) -> Result<()> {
        let case = &history["case"];
        ensure(
            case["state"] == "sealed"
                && case["id"] == self.case_id.to_string()
                && case["scope"] == self.scope_id.to_string()
                && case["generation"] == self.generation
                && case["address"] == self.address(&self.origin)
                && Authority::historical(history)? == self.authority,
        )?;
        closure::validate(history)?;
        admission::validate(history)?;
        validate_rows(history, self)
    }
    pub(crate) fn address(&self, base: &str) -> String {
        format!("{base}/scopes/{}/", self.scope_id)
    }
    fn id(&self) -> String {
        self.case_id.to_string()
    }
}

pub(super) async fn pin(
    session: &Session,
    tx: &mut Tx<'_>,
    history: &Value,
    entry: &Entry,
) -> Result<Value> {
    let store = session.storage()?;
    let case = &history["case"];
    let mut ticket = Ticket {
        installation: sqlx::query_scalar::<_, String>("SELECT identity FROM bpim.installation")
            .fetch_one(&mut **tx)
            .await?
            .parse()
            .map_err(|_| Error::Installation)?,
        case_id: string(&case["id"])?.parse().map_err(|_| Error::Invalid)?,
        scope_id: string(&case["scope"])?
            .parse()
            .map_err(|_| Error::Invalid)?,
        generation: case["generation"].as_i64().ok_or(Error::Invalid)? as i32,
        origin: session.provider.0.origin.clone(),
        entry: entry.clone(),
        authority: Authority::historical(history)?,
        source_store: store.root.identity()?,
        tag: String::new(),
    };
    ticket
        .authority
        .configured(&session.provider.0.credentials, &session.provider.0.humans)?;
    ticket.tag = ticket.signature(&store.key)?;
    sqlx::query("SELECT bpim.pin_catalog($1,$2,$3)")
        .bind(ticket.id())
        .bind(&session.principal)
        .bind(json!(&ticket))
        .execute(&mut **tx)
        .await?;
    Ok(json!(ticket))
}

/// Destination pins come from the installer and configuration operator, never
/// from a routing hint inside a transported package.
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub installation: Uuid,
    pub origin: String,
    pub authority: Authority,
}
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ImportRequest {
    pub ticket: Ticket,
    pub destination: Destination,
}
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct RestoreReceipt {
    pub case_id: Uuid,
    pub scope_id: Uuid,
    pub installation: Uuid,
    pub generation: i32,
    pub cut: i64,
    pub private_digest: String,
    pub state: String,
}

async fn connect(url: &str, role: &str) -> Result<PgConnection> {
    let mut db = PgConnection::connect_with(&database_options(url)?).await?;
    check_role(&mut db, Some(role)).await?;
    verify_schema(&mut db, 12).await?;
    Ok(db)
}
async fn install_lock(tx: &mut Tx<'_>, exclusive: bool) -> Result<Uuid> {
    let raw: String = sqlx::query_scalar("SELECT bpim.lock_installation($1)")
        .bind(exclusive)
        .fetch_one(&mut **tx)
        .await?;
    raw.parse().map_err(|_| Error::Installation)
}
async fn view(tx: &mut Tx<'_>, c: &str) -> Result<Value> {
    Ok(sqlx::query_scalar("SELECT bpim.restore_view($1)")
        .bind(c)
        .fetch_one(&mut **tx)
        .await?)
}
/// Read a target identity through the confined installer interface.
pub async fn installation_id(url: &str) -> Result<Uuid> {
    let mut conn = connect(url, "bpim_importer").await?;
    let mut tx = conn.begin().await?;
    let id = install_lock(&mut tx, false).await?;
    tx.commit().await?;
    Ok(id)
}

// Reject foreign, duplicate or incomplete identities before trying to materialize
// rows. Postgres independently rechecks types, frame bytes and foreign keys.
fn validate_rows(data: &Value, ticket: &Ticket) -> Result<()> {
    let id = ticket.id();
    let scope = ticket.scope_id.to_string();
    fields(
        data,
        "case request workers revisions heads leases receipts journal blobs",
    )?;
    fields(&data["case"], "id scope address owner_id generation state")?;
    fields(&data["request"], "principal key title case_id")?;
    let mut receipts = BTreeMap::new();
    let mut operations = HashSet::new();
    let mut live = BTreeMap::new();
    for (name, shape) in [
        ("revisions", "scope id rev kind body"),
        ("heads", "scope id rev"),
        ("blobs", "scope digest length"),
        (
            "leases",
            "case_id generation occurrence_id principal attempt_id proof deadline",
        ),
        (
            "receipts",
            "case_id generation principal operation key args result",
        ),
        ("journal", "case_id seq previous digest frame source"),
    ] {
        for row in list(&data[name])? {
            fields(row, shape)?;
            if row.get("scope").is_some() {
                ensure(row["scope"] == scope)?;
            } else {
                ensure(row["case_id"] == id)?;
            }
            if row.get("generation").is_some() {
                ensure(row["generation"] == ticket.generation)?;
            }
            match name {
                "receipts" => {
                    let actor = string(&row["principal"])?;
                    let op = string(&row["operation"])?;
                    let key = string(&row["key"])?;
                    ensure(receipts.insert((actor, op, key), row).is_none())?;
                    if op == "handoff" {
                        let hold = &row["result"]["reservation"];
                        ensure(
                            live.insert(
                                string(&hold["id"])?,
                                (
                                    string(&row["result"]["target"])?,
                                    "reserved".to_owned(),
                                    string(&row["args"]["occurrence"]["id"])?,
                                ),
                            )
                            .is_none(),
                        )?;
                    }
                    if matches!(op, "claim" | "redeem") {
                        let proof = string(&row["result"]["token"])?;
                        let lease = string(&row["result"]["attempt"]["id"])?;
                        ensure(
                            live.insert(
                                lease,
                                (
                                    actor,
                                    digest(proof.as_bytes()),
                                    string(&row["args"]["occurrence"]["id"])?,
                                ),
                            )
                            .is_none(),
                        )?;
                    }
                }
                "journal" => {
                    let event = &row["frame"];
                    if event["operation"] != "checkpoint" {
                        ensure(operations.insert((
                            string(&event["principal"])?,
                            string(&event["operation"])?,
                            string(&event["key"])?,
                        )))?;
                    }
                }
                "revisions" => {
                    let _: Uuid = decode(&row["rev"])?;
                    ensure(!string(&row["id"])?.is_empty())?;
                }
                _ => {}
            }
        }
    }
    ensure(receipts.keys().copied().collect::<HashSet<_>>() == operations)?;
    let tail = list(&data["journal"])?.last().ok_or(Error::Invalid)?;
    ensure(
        tail["seq"] == ticket.entry.cut.seq
            && tail["digest"] == ticket.entry.cut.digest
            && tail["frame"]["operation"] == "seal",
    )?;
    for lease in list(&data["leases"])? {
        let (worker, proof, occ) = live
            .get(string(&lease["attempt_id"])?)
            .ok_or(Error::Invalid)?;
        ensure(
            lease["principal"] == *worker
                && lease["proof"] == *proof
                && lease["occurrence_id"] == *occ,
        )?;
    }
    Ok(())
}

impl ImportRequest {
    fn validate(&self) -> Result<()> {
        let target = &self.destination;
        ensure(
            target.installation != self.ticket.installation
                && target.origin == origin(&target.origin)?
                && target.origin != self.ticket.origin
                && target.authority == self.ticket.authority,
        )
    }
    fn receipt(&self) -> RestoreReceipt {
        RestoreReceipt {
            case_id: self.ticket.case_id,
            scope_id: self.ticket.scope_id,
            installation: self.destination.installation,
            generation: self.ticket.generation,
            cut: self.ticket.entry.cut.seq,
            private_digest: self.ticket.entry.private_digest.clone(),
            state: "replay-only".into(),
        }
    }
    fn audit(&self, view: &Value, inventory: &Value, root: &Value) -> Result<()> {
        let owner = &self.ticket;
        let dest = &self.destination;
        ensure(
            view["installation"] == dest.installation.to_string()
                && view["count"] == 1
                && view["cut"] == json!(owner.entry.cut)
                && view["entry"].is_null()
                && view["proof"].is_null()
                && view["integrity"].is_null(),
        )?;
        ensure(
            view["installed"]
                == json!({"case_id":owner.case_id,"ticket":owner,"destination":dest.installation,"target":dest.origin,"store":root,"activation":null}),
        )?;
        let mut canonical = view["case"].clone();
        ensure(
            canonical["case"]["state"] == "replay-only"
                && canonical["case"]["address"] == owner.address(&dest.origin)
                && list(&canonical["leases"])?.is_empty(),
        )?;
        canonical["case"]["state"] = json!("sealed");
        canonical["case"]["address"] = json!(owner.address(&owner.origin));
        canonical["leases"] = view["inert"].clone();
        ensure(canonical == *inventory)
    }
}
// The package admits original decoded members only. A failed commit can leave
// inert bytes in a private store. A retry may reuse exactly those bytes under
// the identical installation, origin and package fingerprint.
fn materialize(store: &Dir, package: &Resume, request: &ImportRequest, create: bool) -> Result<()> {
    let scope = request.ticket.scope_id.to_string();
    let marker = encode(&json!({"version":1,"binding":digest(&secretless(request)?)}))?;
    if create && store.names()?.is_empty() {
        store.put("restore.json", &marker, true, false)?;
    }
    ensure(store.read("restore.json", 4096, true)? == marker)?;
    let names = store.names()?;
    ensure(names.iter().all(|s| s == "blobs" || s == "restore.json"))?;
    if package.files.is_empty() {
        return ensure(!names.contains("blobs"));
    }
    let blobs = store.child("blobs", create, true)?;
    let row = blobs.child(&scope, create, true)?;
    ensure(blobs.names()? == BTreeSet::from([scope]))?;
    for (name, bytes) in &package.files {
        ensure(is_digest(name) && digest(bytes) == *name && bytes.len() <= MAX_BLOB)?;
        if create {
            row.put(name, bytes, true, false)?;
        }
        ensure(row.read(name, bytes.len(), true)? == *bytes)?;
    }
    ensure(row.names()? == package.files.keys().cloned().collect())
}
fn separated(a: &Path, b: &Path) -> Result<()> {
    let first = io(a.canonicalize())?;
    let second = io(b.canonicalize())?;
    ensure(
        first.is_absolute()
            && second.is_absolute()
            && !first.starts_with(&second)
            && !second.starts_with(first),
    )
}
fn unpack(
    source: &Path,
    key_file: &Path,
    target: &Path,
    request: &ImportRequest,
) -> Result<Resume> {
    request.validate()?;
    separated(source, target)?;
    separated(key_file, target)?;
    let raw = files::read_private(key_file, 32)?;
    ensure(raw.len() == 32 && raw.iter().any(|v| *v != 0))?;
    request.ticket.authenticate(&raw)?;
    let pair = read_resume(source, key_file, &request.ticket.entry)?;
    request.ticket.check_case(&pair.inventory)?;
    Ok(pair)
}
/// Install from local media only. The storage root is private and reserved for
/// exactly this copy. A lost response is recovered by an independently checked
/// retry, without adding any rows, minting new identifiers or renewing a lease.
pub async fn import_package(
    url: &str,
    package: &Path,
    key_file: &Path,
    target: &Path,
    request: &ImportRequest,
) -> Result<RestoreReceipt> {
    let pair = unpack(package, key_file, target, request)?;
    let dir = Dir::open(target, true)?;
    let identity = dir.identity()?;
    ensure(identity != request.ticket.source_store)?;
    let mut db = connect(url, "bpim_importer").await?;
    let mut tx = db.begin().await?;
    let dest = install_lock(&mut tx, true).await?;
    ensure(dest == request.destination.installation && dest != request.ticket.installation)?;
    let c = request.ticket.id();
    let current = view(&mut tx, &c).await?;
    if current["count"] == 0 {
        ensure(current["installed"].is_null() && current["case"].is_null())?;
        sqlx::query("SELECT bpim.import_case($1,$2,$3,$4,$5)")
            .bind(&pair.inventory)
            .bind(json!(request.ticket))
            .bind(&request.destination.origin)
            .bind(dest.to_string())
            .bind(&identity)
            .execute(&mut *tx)
            .await?;
        request.audit(&view(&mut tx, &c).await?, &pair.inventory, &identity)?;
        materialize(&dir, &pair, request, true)?;
    } else {
        request.audit(&current, &pair.inventory, &identity)?;
        materialize(&dir, &pair, request, false)?;
    }
    tx.commit().await?;
    Ok(request.receipt())
}

pub(super) fn verify_evidence(proof: &Value, key: &[u8]) -> Result<()> {
    let mut unsigned = proof.clone();
    let tag = unsigned
        .as_object_mut()
        .and_then(|obj| obj.remove("attestation"))
        .ok_or(Error::Invalid)?;
    let expected = sign(&secretless(&unsigned)?, key);
    ensure(bool::from(
        expected.as_bytes().ct_eq(string(&tag)?.as_bytes()),
    ))
}

/// This process has no application or installation authority. It authenticates
/// the exact pair anew, compares both stores and takes locks in source-first order.
pub async fn verify_restore(
    source_url: &str,
    destination_url: &str,
    source_root: &Path,
    key_file: &Path,
    target: &Path,
    request: &ImportRequest,
) -> Result<Value> {
    request.validate()?;
    separated(source_root, target)?;
    separated(key_file, target)?;
    let ticket = &request.ticket;
    let c = ticket.id();
    let mut source = connect(source_url, "bpim_verifier").await?;
    let mut src = source.begin().await?;
    ensure(install_lock(&mut src, false).await? == ticket.installation)?;
    sqlx::query("SELECT bpim.lock_case($1)")
        .bind(&c)
        .execute(&mut *src)
        .await?;
    let src_live = view(&mut src, &c).await?;
    ensure(
        src_live["integrity"] == json!(ticket)
            && src_live["entry"] == json!(ticket.entry)
            && src_live["cut"] == json!(ticket.entry.cut)
            && src_live["installed"].is_null(),
    )?;
    let storage = Storage::open(source_root, key_file)?;
    ticket.authenticate(&storage.key)?;
    ensure(storage.root.identity()? == ticket.source_store)?;
    let directory = source_root
        .join("bundles")
        .join(locator(&ticket.entry.handle));
    let mut dest = connect(destination_url, "bpim_verifier").await?;
    let mut dst = dest.begin().await?;
    ensure(install_lock(&mut dst, false).await? == request.destination.installation)?;
    sqlx::query("SELECT bpim.lock_case($1)")
        .bind(&c)
        .execute(&mut *dst)
        .await?;
    let pair = unpack(&directory, key_file, target, request)?;
    ensure(src_live["case"] == pair.inventory)?;
    let dir = Dir::open(target, true)?;
    let label = dir.identity()?;
    ensure(label != ticket.source_store)?;
    request.audit(&view(&mut dst, &c).await?, &pair.inventory, &label)?;
    materialize(&dir, &pair, request, false)?;
    for info in &pair.manifest.blobs {
        ensure(
            storage.verify_blob(&ticket.scope_id.to_string(), &info.digest, info.length)?
                == pair.files[&info.digest],
        )?;
    }
    let mut proof = json!({"format":"bpim.restore-proof/1","ticket":ticket,"destination":request.destination.installation,"target":request.destination.origin,"store":label});
    proof["attestation"] = json!(sign(&secretless(&proof)?, &storage.key));
    sqlx::query("SELECT bpim.prove_copy($1,$2,$3)")
        .bind(&c)
        .bind(json!(ticket))
        .bind(&proof)
        .execute(&mut *src)
        .await?;
    ensure(view(&mut src, &c).await?["proof"] == proof)?;
    // Do not optimize the destination read-only transaction away. A queued
    // activation must still be blocked when the proof becomes visible at source.
    src.commit().await?;
    dst.commit().await?;
    Ok(
        json!({"activation_permit":permit(&proof,&storage.key)?,"state":"restore-verified","case_id":ticket.case_id,"scope_id":ticket.scope_id,"cut":ticket.entry.cut.seq,"destination":request.destination.installation,"private_digest":ticket.entry.private_digest}),
    )
}

pub(super) fn permit(proof: &Value, key: &[u8]) -> Result<String> {
    Ok(digest(
        sign(
            &secretless(&json!(["bpim.managed-activation/1", proof]))?,
            key,
        )
        .as_bytes(),
    ))
}

/// Reopen against live installation constraints before accepting traffic. The
/// caller must also attach the recorded storage identity on this installation.
pub(crate) struct Provenance {
    sealed_history: Option<Value>,
    pub ticket: Ticket,
    pub store: Value,
}
pub(crate) async fn reopen(
    db: &mut PgConnection,
    base: &str,
    creds: &[(String, [u8; 32])],
    humans: &HashSet<String>,
) -> Result<Option<Provenance>> {
    let installed: Vec<Value> = sqlx::query_scalar("SELECT to_jsonb(r) FROM bpim.restored r")
        .fetch_all(&mut *db)
        .await?;
    if installed.is_empty() {
        return Ok(None);
    }
    ensure(installed.len() == 1)?;
    let row = &installed[0];
    let ticket: Ticket = decode(&row["ticket"])?;
    let identity: String = sqlx::query_scalar("SELECT identity FROM bpim.installation")
        .fetch_one(&mut *db)
        .await?;
    let mut tx = db.begin().await?;
    sqlx::query("SELECT bpim.lock_case($1)")
        .bind(ticket.id())
        .execute(&mut *tx)
        .await?;
    let mut history = inventory(&mut tx, &ticket.id()).await?;
    let case = history["case"].clone();
    let storage = row["store"].clone();
    ensure(
        row["destination"] == identity
            && row["destination"] != json!(ticket.installation)
            && row["target"] == base
            && ticket.origin != base
            && origin(&ticket.origin)? == ticket.origin
            && row["case_id"] == ticket.id()
            && case["scope"] == ticket.scope_id.to_string()
            && case["address"] == ticket.address(base)
            && case["owner_id"] == ticket.authority.owner
            && ticket.generation == 1,
    )?;
    let cut = sealed_cut(&mut tx, &ticket.id()).await?;
    ensure(cut == ticket.entry.cut)?;
    ticket.authority.configured(creds, humans)?;
    if row["activation"].is_null() {
        ensure(
            case["generation"] == ticket.generation
                && case["state"] == "replay-only"
                && list(&history["leases"])?.is_empty(),
        )?;
        history["case"]["address"] = json!(ticket.address(&ticket.origin));
        history["case"]["state"] = json!("sealed");
        history["leases"] = sqlx::query_scalar("SELECT bpim.inert_history($1)")
            .bind(ticket.id())
            .fetch_one(&mut *tx)
            .await?;
        ticket.check_case(&history)?;
        let extra: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM bpim.cases WHERE id<>$1)")
            .bind(ticket.id())
            .fetch_one(&mut *tx)
            .await?;
        ensure(!extra)?;
        ensure(Authority::historical(&history)? == ticket.authority)?;
    } else {
        let a = &row["activation"];
        ensure(
            case["generation"] == ticket.generation + 1
                && a["result"]["generation"] == case["generation"]
                && a["result"]["case_id"] == case["id"]
                && a["args"]["private_digest"] == ticket.entry.private_digest
                && a["args"]["cut"] == ticket.entry.cut.seq
                && a["args"]["scope_id"] == case["scope"]
                && case["state"] != "replay-only",
        )?;
    }
    tx.commit().await?;
    Ok(Some(Provenance {
        ticket,
        store: storage,
        sealed_history: row["activation"].is_null().then_some(history),
    }))
}
impl Provenance {
    pub(super) fn attach(&self, storage: &Storage) -> Result<()> {
        ensure(self.store == storage.root.identity()?)?;
        self.ticket.authenticate(&storage.key)?;
        if let Some(history) = &self.sealed_history {
            let snapshot = storage.snapshot(history)?;
            ensure(
                snapshot.cut == self.ticket.entry.cut
                    && digest(&snapshot.public) == self.ticket.entry.public_digest,
            )?;
        }
        Ok(())
    }
}
impl Session {
    /// This check happens with the destination case locked. The verifier issues
    /// the compact permit only after committing the signed record at origin.
    pub(crate) async fn managed_activation(
        &self,
        mut tx: Tx<'_>,
        request: &GuardedCommand,
        key: &str,
        context: Value,
    ) -> Result<CommittedCall> {
        let case = &request.case;
        let (live, scope, owner, _) = self.descriptor(&mut tx, &case.id).await?;
        if !owner {
            return Err(Error::Refused("owner-required"));
        }
        let (managed, collision) = self.fence(&mut tx, case, "activate", key).await?;
        ensure(managed && !collision && live.address == case.address)?;
        let mut args = request.normalize("activate")?;
        let id = case.id.0.to_string();
        let row: Value =
            sqlx::query_scalar("SELECT to_jsonb(r) FROM bpim.restored r WHERE case_id=$1")
                .bind(&id)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(Error::Guard("not-restored"))?;
        let ticket: Ticket = decode(&row["ticket"])?;
        let store = self.storage()?;
        ticket.authenticate(&store.key)?;
        let root = store.root.identity()?;
        let mut proof = json!({"format":"bpim.restore-proof/1","ticket":ticket,"destination":row["destination"],"target":row["target"],"store":root});
        proof["attestation"] = json!(sign(&secretless(&proof)?, &store.key));
        let expected = permit(&proof, &store.key)?;
        ensure(
            ticket.case_id == case.id.0
                && ticket.generation == case.generation
                && ticket.scope_id.to_string() == scope
                && ticket.address(&self.provider.0.origin) == case.address
                && row["store"] == root
                && row["target"] == self.provider.0.origin
                && ticket.origin != row["target"]
                && row["destination"] != json!(ticket.installation)
                && args["cut"] == ticket.entry.cut.seq
                && args["private_digest"] == ticket.entry.private_digest
                && bool::from(
                    expected
                        .as_bytes()
                        .ct_eq(string(&args["permit"])?.as_bytes()),
                ),
        )?;
        args["scope_id"] = json!(scope);
        args["context"] = context.clone();
        if let Some(original) = row["activation"].as_object() {
            if original["key"] != key || original["args"]["context"] != context {
                return Err(Error::Conflict);
            }
            args["receipt"] = original["args"]["receipt"].clone();
        } else {
            ensure(live.state == "replay-only" && live.generation == ticket.generation)?;
            let history = self
                .provider
                .0
                .provenance
                .as_ref()
                .and_then(|p| p.sealed_history.as_ref())
                .ok_or(Error::Installation)?;
            ensure(!list(&history["receipts"])?.iter().any(|r| r["key"] == key))?;
            let call = Uuid::new_v4();
            let cause = context["cause"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| call.to_string());
            args["receipt"] = json!({"callId":call,"cause":cause,"transaction":Uuid::new_v4()});
            let request = ImportRequest {
                ticket: ticket.clone(),
                destination: Destination {
                    installation: decode(&row["destination"])?,
                    origin: string(&row["target"])?.into(),
                    authority: ticket.authority.clone(),
                },
            };
            request.validate()?;
            let snapshot = store.snapshot(history)?;
            ensure(
                snapshot.cut == ticket.entry.cut
                    && digest(&snapshot.public) == ticket.entry.public_digest,
            )?;
            let mut current = inventory(&mut tx, &id).await?;
            ensure(
                current["case"]["state"] == "replay-only" && list(&current["leases"])?.is_empty(),
            )?;
            current["case"]["state"] = json!("sealed");
            current["case"]["address"] = json!(ticket.address(&ticket.origin));
            current["leases"] = sqlx::query_scalar("SELECT bpim.inert_history($1)")
                .bind(&id)
                .fetch_one(&mut *tx)
                .await?;
            ensure(current == *history)?;
        }
        let result: Value = sqlx::query_scalar("SELECT bpim.activate($1,$2,$3,$4,$5)")
            .bind(&id)
            .bind(case.generation)
            .bind(&self.principal)
            .bind(key)
            .bind(&args)
            .fetch_one(&mut *tx)
            .await?;
        let mut reply = args["receipt"].clone();
        reply["value"] = result;
        let ack = decode(&reply)?;
        tx.commit().await?;
        Ok(ack)
    }

    pub(crate) async fn restore_action(
        &self,
        mut tx: Tx<'_>,
        case: &Case,
        operation: &str,
        key: &str,
        args: Value,
    ) -> Result<Value> {
        let (live, scope, owner, _) = self.descriptor(&mut tx, &case.id).await?;
        if !owner {
            return Err(Error::Refused("owner-required"));
        }
        let id = case.id.0.to_string();
        flag(args["scope_id"] == scope)?;
        let target: Option<Value> =
            sqlx::query_scalar("SELECT ticket FROM bpim.restored WHERE case_id=$1")
                .bind(&id)
                .fetch_optional(&mut *tx)
                .await?;
        let result = if operation == "restore-status" {
            fields(&args, "scope_id")?;
            ensure(live.generation == case.generation)?;
            if matches!(live.state.as_str(), "retiring" | "retired") {
                sqlx::query_scalar("SELECT jsonb_build_object('state',$2::text,'cut',arguments->'cut','private_digest',arguments->'private_digest','destination',evidence->'destination','cleanup_completed',cleaned) FROM bpim.retirements WHERE case_id=$1")
                    .bind(&id).bind(&live.state).fetch_one(&mut *tx).await?
            } else if let Some(t) = target {
                let proof: Ticket = decode(&t)?;
                json!({"state":live.state,"case_id":live.id.0,"scope_id":scope,"generation":live.generation,"cut":proof.entry.cut.seq,"source_address":proof.address(&proof.origin),"address":live.address,"source_generation":proof.generation,"private_digest":proof.entry.private_digest})
            } else {
                let source:Value=sqlx::query_scalar("SELECT jsonb_build_object('state',CASE WHEN p.case_id IS NOT NULL THEN 'restore-verified' WHEN i.case_id IS NOT NULL THEN 'integrity-verified' ELSE 'not-verified' END,'cut',b.seq,'private_digest',a.entry->>'private_digest','destination',p.proof->'destination') FROM bpim.cuts b LEFT JOIN bpim.integrity i USING(case_id) LEFT JOIN bpim.catalog a USING(case_id) LEFT JOIN bpim.restore_proofs p USING(case_id) WHERE b.case_id=$1").bind(&id).fetch_optional(&mut *tx).await?.ok_or(Error::Missing)?;
                source
            }
        } else {
            fields(&args, "scope_id cut private_digest")?;
            let t: Ticket = decode(&target.ok_or(Error::Guard("not-restored"))?)?;
            ensure(
                t.generation == case.generation
                    && t.entry.private_digest == args["private_digest"]
                    && t.entry.cut.seq == args["cut"],
            )?;
            let storage = self.storage()?;
            t.authenticate(&storage.key)?;
            sqlx::query_scalar("SELECT bpim.activate($1,$2,$3,$4,$5)")
                .bind(&id)
                .bind(case.generation)
                .bind(&self.principal)
                .bind(key)
                .bind(&args)
                .fetch_one(&mut *tx)
                .await?
        };
        tx.commit().await?;
        Ok(result)
    }
}
macro_rules! restore_operations {($who:ty)=>{impl $who{
 pub async fn restore_status(&self,case:&Case)->Result<Value>{self.workflow(case,"restore-status","restore-status",json!({"scope_id":scope_of(case)?})).await}
 pub async fn activate(&self,case:&Case,key:&str,cut:i64,private_digest:&str)->Result<Value>{self.workflow(case,"activate",key,json!({"scope_id":scope_of(case)?,"cut":cut,"private_digest":private_digest})).await}
}}}
restore_operations!(Session);
restore_operations!(Client);
