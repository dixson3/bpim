//! Native archive v1. All ingress goes through the authenticated case lock.
//! Storage repair and offline inspection use separate entry points.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use sqlx::Postgres;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
mod closure;
mod managed;
// Validate managed links independently from the portable profile index.
mod admission;
pub(crate) use managed::{ARCHIVE_WRITES, validate_operation};
mod files;
mod projection;
mod repair;
pub mod restore;
mod resume;
mod retire;
use files::Dir;
pub use projection::{Alias, Frame, Manifest, Revision, inspect};
use projection::{encode, project};
pub use repair::Repair;
pub use resume::{Resume, read_resume};

pub const MAX_BLOB: usize = 4 * 1024 * 1024;
pub const MAX_PROFILE: usize = 64 * 1024 * 1024;
const ENVELOPE: usize = 28;
type Tx<'a> = sqlx::Transaction<'a, Postgres>;
fn guard(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::Guard("archive-integrity"))
    }
}
fn flag(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Invalid) }
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn is_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
}
fn string(v: &Value) -> Result<&str> {
    v.as_str().ok_or(Error::Invalid)
}
fn list(v: &Value) -> Result<&Vec<Value>> {
    v.as_array().ok_or(Error::Invalid)
}
fn fields(v: &Value, names: &str) -> Result<()> {
    flag(v.as_object().is_some_and(|m| {
        m.len() == names.split_whitespace().count()
            && names.split_whitespace().all(|k| m.contains_key(k))
    }))
}
fn random_id() -> String {
    Uuid::new_v4().to_string()
}
fn io<T, E>(res: std::result::Result<T, E>) -> Result<T> {
    res.map_err(|_| Error::Unavailable)
}

/// Separate private storage root and externally managed 32-byte encryption key.
/// Keep both outside the database and outside the inspection directory.
pub struct Storage {
    root: Dir,
    key: [u8; 32],
    key_file: std::path::PathBuf,
    retirement_observer: fn(&str),
}
impl Storage {
    pub fn open(root: &Path, key_file: &Path) -> Result<Self> {
        let root = Dir::open(root, true)?;
        let key = files::read_private(key_file, 32)?
            .try_into()
            .map_err(|_| Error::Invalid)?;
        flag(key != [0u8; 32])?;
        Ok(Self {
            root,
            key,
            key_file: key_file.into(),
            retirement_observer: |_| {},
        })
    }
    /// Observe durable retirement boundaries on this storage instance only.
    pub fn observe_retirement(&mut self, callback: fn(&str)) {
        self.retirement_observer = callback;
    }
    fn blobs(&self, scope: &str, create: bool) -> Result<Dir> {
        flag(Uuid::parse_str(scope).is_ok())?;
        self.root
            .child("blobs", create, true)?
            .child(scope, create, true)
    }
    fn verify_blob(&self, scope: &str, id: &str, len: usize) -> Result<Vec<u8>> {
        guard(is_digest(id) && len <= MAX_BLOB)?;
        let bytes = self.blobs(scope, false)?.read(id, len, true)?;
        guard(bytes.len() == len && digest(&bytes) == id)?;
        Ok(bytes)
    }
}
impl Provider {
    pub fn enable_archive(&self, storage: Storage) -> Result<()> {
        if let Some(p) = &self.0.provenance {
            p.attach(&storage)?;
        }
        self.0.archive.set(storage).map_err(|_| Error::Invalid)
    }
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct Blob {
    pub digest: String,
    pub length: usize,
}
impl Blob {
    pub fn of(data: &[u8]) -> Self {
        Self {
            digest: digest(data),
            length: data.len(),
        }
    }
    pub fn reference(&self) -> Value {
        json!({"$blob":self})
    }
    fn decode(args: &mut Value) -> Result<(Self, Vec<u8>)> {
        fields(args, "digest length base64")?;
        let raw = args
            .as_object_mut()
            .ok_or(Error::Invalid)?
            .remove("base64")
            .ok_or(Error::Invalid)?;
        let encoded = string(&raw)?;
        flag(encoded.len() <= MAX_BLOB.div_ceil(3) * 4)?;
        let bytes = STANDARD.decode(encoded).map_err(|_| Error::Invalid)?;
        let info = Self::of(&bytes);
        flag(bytes.len() <= MAX_BLOB && json!(info) == *args)?;
        Ok((info, bytes))
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Cut {
    pub seq: i64,
    pub digest: String,
    pub public_bound: i64,
    pub private_bound: i64,
    pub source_digest: String,
}
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub handle: String,
    pub locator: String,
    pub cut: Cut,
    pub public_digest: String,
    pub private_digest: String,
    pub public_bytes: usize,
    pub private_bytes: usize,
}

pub(crate) fn handles(name: &str) -> bool {
    matches!(
        name,
        "close"
            | "seal"
            | "tombstone"
            | "register-blob"
            | "export"
            | "status"
            | "verify"
            | "retire"
    )
}

async fn inventory(tx: &mut Tx<'_>, id: &str) -> Result<Value> {
    Ok(sqlx::query_scalar("SELECT bpim.history($1)")
        .bind(id)
        .fetch_one(&mut **tx)
        .await?)
}
async fn sealed_cut(tx: &mut Tx<'_>, id: &str) -> Result<Cut> {
    let row=sqlx::query("SELECT seq,digest,public_bound,private_bound,source_digest FROM bpim.cuts WHERE case_id=$1").bind(id).fetch_optional(&mut **tx).await?.ok_or(Error::Guard("case-not-sealed"))?;
    Ok(Cut {
        seq: row.get("seq"),
        digest: row.get("digest"),
        public_bound: row.get("public_bound"),
        private_bound: row.get("private_bound"),
        source_digest: row.get("source_digest"),
    })
}
async fn finalize(tx: &mut Tx<'_>, id: &str, cut: &Cut, metadata: Option<Value>) -> Result<()> {
    sqlx::query("SELECT bpim.finalize($1,$2,$3,$4,$5,$6,$7)")
        .bind(id)
        .bind(cut.seq)
        .bind(&cut.digest)
        .bind(cut.public_bound)
        .bind(cut.private_bound)
        .bind(&cut.source_digest)
        .bind(metadata)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
impl Session {
    fn storage(&self) -> Result<&Storage> {
        self.provider.0.archive.get().ok_or(Error::Unavailable)
    }
    pub(crate) async fn archive_operation(
        &self,
        mut tx: Tx<'_>,
        case: &Case,
        op: &str,
        key: &str,
        mut args: Value,
        binding: Option<Value>,
    ) -> Result<Value> {
        let (current, scope, owner, _) = self.descriptor(&mut tx, &case.id).await?;
        if !owner {
            return Err(Error::Refused("owner-required"));
        }
        if current.generation != case.generation {
            return Err(Error::Guard("stale-generation"));
        }
        let id = case.id.0.to_string();
        if op == "retire" {
            // Each durable retirement phase reacquires the case lock and verifies
            // the original authority. Release the dispatch transaction first.
            tx.commit().await?;
            return self.retirement(case, key, args, binding).await;
        }
        if op == "status" && matches!(current.state.as_str(), "retiring" | "retired") {
            fields(&args, "scope_id cut")?;
            let row: Value = sqlx::query_scalar("SELECT arguments || jsonb_build_object('state',$2::text,'cleanup_completed',cleaned) FROM bpim.retirements WHERE case_id=$1")
                .bind(&id).bind(&current.state).fetch_one(&mut *tx).await?;
            guard(args["scope_id"] == scope && args["cut"] == row["cut"])?;
            tx.commit().await?;
            return Ok(row);
        }
        if matches!(op, "export" | "status" | "verify") {
            fields(&args, "scope_id cut")?;
            guard(args["scope_id"] == scope && current.state == "sealed")?;
            let cut = sealed_cut(&mut tx, &id).await?;
            guard(args["cut"] == cut.seq)?;
            let entry = self.publish(&mut tx, &id, cut, op).await?;
            if let Some(proof) = binding {
                let response = self
                    .confirm_publication(&mut tx, case, args, proof, entry)
                    .await?;
                tx.commit().await?;
                return Ok(response);
            }
            tx.commit().await?;
            return Ok(entry);
        }
        let upload = if op == "register-blob" {
            Some(Blob::decode(&mut args)?)
        } else {
            None
        };
        if matches!(op, "close" | "seal") {
            fields(
                &args,
                if op == "close" {
                    "scope_id decision"
                } else {
                    "scope_id"
                },
            )?;
            if args["scope_id"] != scope {
                return Err(Error::Guard("wrong-scope"));
            }
            if op == "close" {
                flag(valid(string(&args["decision"])?, 1000))?;
            }
        }
        if op == "tombstone" {
            fields(&args, "id expected_head")?;
            flag(valid(string(&args["id"])?, 200) && valid(string(&args["expected_head"])?, 200))?;
        }
        if let Some(row) = sqlx::query("SELECT args,result FROM bpim.receipt($1,$2,$3,$4,$5,NULL)")
            .bind(&id)
            .bind(case.generation)
            .bind(&self.principal)
            .bind(op)
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?
        {
            let mut saved = row.get::<Value, _>("args");
            let original = saved
                .as_object_mut()
                .ok_or(Error::Installation)?
                .remove("_casefile");
            if saved != args
                || original.as_ref().map(|m| &m["identity"])
                    != binding.as_ref().map(|m| &m["identity"])
            {
                return Err(Error::Conflict);
            }
            if let Some(previous) = original {
                if let Some((item, _)) = &upload {
                    self.storage()?
                        .verify_blob(&scope, &item.digest, item.length)?;
                }
                let result = row.get("result");
                if op == "seal" {
                    let snapshot = self.snapshot(&inventory(&mut tx, &id).await?)?;
                    guard(snapshot.cut == sealed_cut(&mut tx, &id).await?)?;
                }
                tx.commit().await?;
                return Ok(managed::reply(&previous, result));
            }
            if upload.is_some() && current.state == "sealed" {
                return Err(Error::Guard("case-immutable"));
            }
            let result = row.get("result");
            tx.commit().await?;
            return Ok(result);
        }
        if !matches!(
            (op, current.state.as_str()),
            ("close" | "tombstone", "active")
                | ("seal", "closed")
                | ("register-blob", "active" | "closed")
        ) {
            return Err(Error::Guard("case-immutable"));
        }
        let seq: i64 =
            sqlx::query_scalar("SELECT coalesce(max(seq),0) FROM bpim.journal WHERE case_id=$1")
                .bind(&id)
                .fetch_one(&mut *tx)
                .await?;
        // A new case starts with a logical checkpoint on its first mutation.
        let next = seq.max(1) + 1;
        let result = match op {
            "close" => {
                json!({"state":"closed","decision":args["decision"],"scope_id":scope,"generation":current.generation,"sequence":next})
            }
            "seal" => {
                json!({"state":"sealed","scope_id":scope,"generation":current.generation,"cut":next})
            }
            "tombstone" => {
                let head=sqlx::query_scalar::<_,String>("SELECT rev FROM bpim.current_resource JOIN bpim.revisions USING(scope,id,rev) WHERE scope=$1 AND id=$2 AND kind='bpim/input'").bind(&scope).bind(string(&args["id"])?).fetch_optional(&mut *tx).await?.ok_or(Error::Guard("not-disposable"))?;
                if head != args["expected_head"] {
                    return Err(Error::Guard("stale-head"));
                }
                json!({"id":args["id"],"rev":random_id(),"body":{"state":"retired","previous":{"id":args["id"],"rev":head}}})
            }
            "register-blob" => {
                let (info, bytes) = upload.ok_or(Error::Invalid)?;
                let storage = self.storage()?;
                let directory = storage.blobs(&scope, true)?;
                if sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT FROM bpim.blobs WHERE scope=$1 AND digest=$2)",
                )
                .bind(&scope)
                .bind(&info.digest)
                .fetch_one(&mut *tx)
                .await?
                {
                    storage.verify_blob(&scope, &info.digest, info.length)?;
                } else {
                    directory.put(&info.digest, &bytes, true, false)?;
                }
                info.reference()
            }
            _ => return Err(Error::Invalid),
        };
        if let Some(meta) = &binding {
            args["_casefile"] = meta.clone();
        }
        sqlx::query("SELECT bpim.commit_work($1,$2,$3,$4,$5,$6,$7,'[]'::jsonb)")
            .bind(&id)
            .bind(case.generation)
            .bind(&self.principal)
            .bind(op)
            .bind(key)
            .bind(args)
            .bind(&result)
            .execute(&mut *tx)
            .await?;
        if op == "seal" {
            let data = inventory(&mut tx, &id).await?;
            let snapshot = self.snapshot(&data)?;
            guard(snapshot.cut.seq == next)?;
            finalize(&mut tx, &id, &snapshot.cut, None).await?;
        }
        tx.commit().await?;
        Ok(if let Some(meta) = binding {
            managed::reply(&meta, result)
        } else {
            result
        })
    }
}

macro_rules! operations {
 ($target:ty)=>{impl $target {
 pub async fn close_case(&self,case:&Case,key:&str,decision:&str)->Result<Value>{self.workflow(case,"close",key,json!({"scope_id":scope_of(case)?,"decision":decision})).await}
 pub async fn seal(&self,case:&Case,key:&str)->Result<Value>{self.workflow(case,"seal",key,json!({"scope_id":scope_of(case)?})).await}
 pub async fn tombstone(&self,case:&Case,key:&str,expected:&Pin)->Result<Value>{self.workflow(case,"tombstone",key,json!({"id":expected.id,"expected_head":expected.rev})).await}
 pub async fn register_blob(&self,case:&Case,key:&str,data:&[u8])->Result<Blob>{
 flag(data.len()<=MAX_BLOB)?;let info=Blob::of(data);let mut args=json!(info);args["base64"]=json!(STANDARD.encode(data));
 guard(self.workflow(case,"register-blob",key,args).await?==info.reference())?;Ok(info)}
 pub async fn export(&self,case:&Case,cut:i64)->Result<Value>{self.workflow(case,"export","export",scope_cut(case,cut)?).await}
 pub async fn archive_status(&self,case:&Case,cut:i64)->Result<Value>{self.workflow(case,"status","status",scope_cut(case,cut)?).await}
 pub async fn retire_case(&self,case:&Case,entry:&Entry,key:&str)->Result<Value>{
 self.workflow(case,"retire",key,entry.retirement_subject(scope_of(case)?)).await}
 pub async fn verify_archive(&self,case:&Case,cut:i64)->Result<Value>{self.workflow(case,"verify","verify",scope_cut(case,cut)?).await}
 }}
}
impl Entry {
    // Both transports and the SQL phase guard bind this exact descriptor.
    fn retirement_subject(&self, scope: &str) -> Value {
        json!({
            "scope_id":scope,
            "cut":self.cut.seq,
            "handle":self.handle,
            "locator":self.locator,
            "inspection_digest":self.public_digest,
            "private_digest":self.private_digest
        })
    }
}
fn scope_of(case: &Case) -> Result<&str> {
    case.address
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .ok_or(Error::Invalid)
}
fn scope_cut(case: &Case, n: i64) -> Result<Value> {
    Ok(json!({"scope_id":scope_of(case)?,"cut":n}))
}
operations!(Session);
operations!(Client);

struct Snapshot {
    cut: Cut,
    manifest: Manifest,
    public: Vec<u8>,
    private: Vec<u8>,
    released: BTreeMap<String, Vec<u8>>,
}
fn locator(handle: &str) -> String {
    digest(format!("bpim.native/1:{handle}").as_bytes())
}
fn encoded_len(bound: usize, additional: usize) -> Result<usize> {
    let size = bound.checked_add(additional).ok_or(Error::Invalid)?;
    if size > MAX_PROFILE {
        return Err(Error::Guard("package-limit"));
    }
    Ok(size)
}
impl Session {
    fn snapshot(&self, history: &Value) -> Result<Snapshot> {
        self.storage()?.snapshot(history)
    }
}
impl Storage {
    fn snapshot(&self, history: &Value) -> Result<Snapshot> {
        let scope = string(&history["case"]["scope"])?;
        let tail = list(&history["journal"])?.last().ok_or(Error::Invalid)?;
        let hash = string(&tail["digest"])?;
        let handle = digest(&encode(&json!([
            "bpim.cut/1",
            history["case"]["id"],
            scope,
            history["case"]["generation"],
            hash
        ]))?);
        let (manifest, aliases) = project(history, &handle)?;
        let public = encode(&manifest)?;
        let mut public_bound = encoded_len(0, public.len())?;
        let payload = encode(
            &json!({"format":"bpim.resume/1","history":history,"aliases":aliases,"manifest":digest(&public)}),
        )?;
        let mut private_bound = encoded_len(ENVELOPE + 8, payload.len())?;
        for info in &manifest.blobs {
            private_bound = encoded_len(private_bound, info.length)?;
        }
        for info in &manifest.released {
            public_bound = encoded_len(public_bound, info.length)?;
        }
        let mut private = Vec::with_capacity(private_bound);
        private.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        private.extend_from_slice(&payload);
        let mut released = BTreeMap::new();
        for item in &manifest.blobs {
            let bytes = self.verify_blob(scope, &item.digest, item.length)?;
            private.extend_from_slice(&bytes);
            if manifest.released.contains(item) {
                released.insert(item.digest.clone(), bytes);
            }
        }
        let cut = Cut {
            seq: manifest.cut,
            digest: hash.into(),
            public_bound: public_bound as i64,
            private_bound: private_bound as i64,
            source_digest: digest(&private),
        };
        Ok(Snapshot {
            cut,
            manifest,
            public,
            private,
            released,
        })
    }
}
impl Session {
    async fn publish(&self, tx: &mut Tx<'_>, id: &str, cut: Cut, op: &str) -> Result<Value> {
        let stored: Option<Value> =
            sqlx::query_scalar("SELECT entry FROM bpim.catalog WHERE case_id=$1")
                .bind(id)
                .fetch_optional(&mut **tx)
                .await?;
        if stored.is_none() && op != "export" {
            if op == "status" {
                return Ok(json!({"state":"sealed-unexported","cut":cut.seq}));
            }
            return Err(Error::Missing);
        }
        let data = inventory(tx, id).await?;
        let snapshot = self.snapshot(&data)?;
        guard(snapshot.cut == cut)?;
        projection::screen(
            &snapshot.manifest,
            &data,
            &self.provider,
            &snapshot.released,
        )?;
        let storage = self.storage()?;
        let parent = storage.root.child("bundles", stored.is_none(), true)?;
        let name = locator(&snapshot.manifest.handle);
        if stored.is_none() && !parent.exists(&name)? {
            storage.stage(&parent, &name, &snapshot)?;
        }
        // Even the first publication is admitted only via a fresh descriptor-based read.
        let entry = storage.reopen(&parent, &name, &snapshot)?;
        let value = json!(entry);
        if let Some(original) = stored {
            guard(original == value)?;
        } else {
            finalize(tx, id, &cut, Some(value.clone())).await?;
        }
        let mut result = value;
        if op == "verify" && data["case"]["generation"] == 1 {
            result["ticket"] = restore::pin(self, tx, &data, &entry).await?;
        }
        // Catalog routing stays private. The holder receives a portable integrity pin.
        result
            .as_object_mut()
            .ok_or(Error::Invalid)?
            .remove("locator");
        result["state"] = json!(if op == "export" {
            "exported"
        } else {
            "integrity-verified"
        });
        Ok(result)
    }
}

fn associated(snapshot: &Snapshot) -> Result<Vec<u8>> {
    encode(&json!([
        "bpim.resume/1",
        snapshot.manifest.handle,
        snapshot.cut,
        digest(&snapshot.public)
    ]))
}
impl Storage {
    fn cipher(&self) -> Result<aead::LessSafeKey> {
        let actual = files::read_private(&self.key_file, 32)?;
        guard(bool::from(self.key.as_slice().ct_eq(&actual)))?;
        Ok(aead::LessSafeKey::new(io(aead::UnboundKey::new(
            &aead::CHACHA20_POLY1305,
            &self.key,
        ))?))
    }
    fn encrypt(&self, snapshot: &Snapshot) -> Result<Vec<u8>> {
        let mut nonce = [0; 12];
        io(SystemRandom::new().fill(&mut nonce))?;
        let mut bytes = snapshot.private.clone();
        self.cipher()?
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(associated(snapshot)?),
                &mut bytes,
            )
            .map_err(|_| Error::Unavailable)?;
        bytes.extend_from_slice(&nonce);
        Ok(bytes)
    }
    fn decrypt(&self, bytes: &mut [u8], snapshot: &Snapshot) -> Result<()> {
        guard(bytes.len() == snapshot.private.len() + ENVELOPE)?;
        let (ciphertext, nonce) = bytes.split_at_mut(bytes.len() - 12);
        let plaintext = self
            .cipher()?
            .open_in_place(
                aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| Error::Invalid)?,
                aead::Aad::from(associated(snapshot)?),
                ciphertext,
            )
            .map_err(|_| Error::Guard("authentication-failed"))?;
        // Exact comparison with an independently validated, reprojected inventory also
        // rejects authenticated non-canonical or foreign payloads and trailing members.
        guard(plaintext == snapshot.private)
    }
    fn stage(&self, parent: &Dir, name: &str, snap: &Snapshot) -> Result<()> {
        let temporary = format!(".stage-{name}");
        if parent.exists(&temporary)? {
            parent.discard_stage(&temporary)?;
        }
        let stage = parent.child(&temporary, true, true)?;
        let inspection = stage.child("inspection", true, false)?;
        for blob in &snap.manifest.released {
            inspection.put(
                &projection::member_name(blob),
                &snap.released[&blob.digest],
                false,
                false,
            )?;
        }
        inspection.put("manifest.json", &snap.public, false, false)?;
        let private = stage.child("private", true, true)?;
        private.put("resume.bin", &self.encrypt(snap)?, true, false)?;
        self.reopen(parent, &temporary, snap)?;
        parent.rename(&temporary, name, false)
    }
    fn reopen(&self, parent: &Dir, name: &str, snap: &Snapshot) -> Result<Entry> {
        let dir = parent.child(name, false, true)?;
        guard(dir.names()? == BTreeSet::from(["inspection".into(), "private".into()]))?;
        let public_digest = digest(&snap.public);
        let public = dir.child("inspection", false, false)?;
        guard(projection::open_manifest(&public, Some(&public_digest))? == snap.manifest)?;
        let private = dir.child("private", false, true)?;
        guard(private.names()? == BTreeSet::from(["resume.bin".into()]))?;
        let mut sealed = private.read("resume.bin", MAX_PROFILE, true)?;
        let private_digest = digest(&sealed);
        self.decrypt(&mut sealed, snap)?;
        Ok(Entry {
            handle: snap.manifest.handle.clone(),
            locator: locator(&snap.manifest.handle),
            cut: snap.cut.clone(),
            public_digest,
            private_digest,
            public_bytes: snap.cut.public_bound as usize,
            private_bytes: sealed.len(),
        })
    }
}
