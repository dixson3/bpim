//! Public, immutable evidence. Trust comes from the separately retained live anchor.
use super::*;
use crate::{casefile::*, wire, wire_ops::fingerprint};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature::{self, Ed25519KeyPair};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;
#[cfg(test)]
mod contracts;

pub const FORMAT: &str = "bpim.case-evidence/1";
fn valid_data(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error::Invalid)
    }
}
fn bytes(v: &Value) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| Error::Invalid)
}
fn sha(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn decode(value: &Value) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(value.as_str().ok_or(Error::Invalid)?)
        .map_err(|_| Error::Invalid)
}

/// Authenticated out-of-band information. Keep this independently of the exported file.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    pub issuer: String,
    pub digest: String,
    pub store: String,
    pub case: CaseId,
    pub generation: i32,
    pub cursor: i64,
    pub discovery_digest: String,
}
/// Deliberately independent of Session, Client, SQL and filesystem handles.
#[derive(Clone, Debug)]
pub struct Reader {
    document: Value,
}
impl Reader {
    pub fn open(path: &Path, anchor: &Anchor) -> Result<Self> {
        let meta = std::fs::symlink_metadata(path).map_err(|_| Error::Missing)?;
        valid_data(meta.is_file())?;
        Self::verify(
            &std::fs::read(path).map_err(|_| Error::Unavailable)?,
            anchor,
        )
    }
    pub fn verify(raw: &[u8], anchor: &Anchor) -> Result<Self> {
        valid_data(anchor.digest == sha(raw))?;
        let outer: Value = serde_json::from_slice(raw).map_err(|_| Error::Invalid)?;
        valid_data(bytes(&outer)? == raw && outer.as_object().is_some_and(|m| m.len() == 2))?;
        let doc = &outer["document"];
        let message = bytes(doc)?;
        let public = decode(&json!(anchor.issuer))?;
        signature::UnparsedPublicKey::new(&signature::ED25519, public)
            .verify(&message, &decode(&outer["signature"])?)
            .map_err(|_| Error::Invalid)?;
        let case: Case = serde_json::from_value(doc["case"].clone()).map_err(|_| Error::Invalid)?;
        valid_data(
            doc["format"] == FORMAT
                && doc["store"] == case.address
                && case.address == anchor.store
                && case.id == anchor.case
                && case.generation == anchor.generation
                && doc["cursor"] == anchor.cursor
                && anchor.cursor > 0
                && doc["issuer"] == anchor.issuer,
        )?;
        let discovery = &doc["discovery"];
        let origin = discovery["origin"].as_str().ok_or(Error::Invalid)?;
        valid_data(
            discovery == &snapshot(origin, &case)?
                && discovery["store"] == anchor.store
                && sha(&bytes(discovery)?) == anchor.discovery_digest,
        )?;
        let records = doc["resources"].as_object().ok_or(Error::Invalid)?;
        let heads = doc["heads"].as_object().ok_or(Error::Invalid)?;
        let history = doc["history"].as_object().ok_or(Error::Invalid)?;
        let timeline = doc["events"].as_array().ok_or(Error::Invalid)?;
        valid_data(
            !records.is_empty()
                && heads.len() == history.len()
                && timeline
                    .last()
                    .is_some_and(|v| v["sequence"] == anchor.cursor),
        )?;
        let mut count = 0;
        let mut seen = std::collections::BTreeSet::new();
        let mut kinds = std::collections::BTreeMap::<String, usize>::new();
        let mut inventory = json!({});
        let mut cursor = 0;
        for event in timeline {
            let n = event["sequence"].as_i64().ok_or(Error::Invalid)?;
            valid_data(n > cursor && event["digest"].as_str().is_some_and(|h| h.len() == 64))?;
            cursor = n;
        }
        for (id, revisions) in history {
            let trail = revisions.as_array().ok_or(Error::Invalid)?;
            valid_data(!trail.is_empty() && trail.last() == heads.get(id))?;
            for key in trail {
                let pin: Pin = serde_json::from_value(key.clone()).map_err(|_| Error::Invalid)?;
                let row = &records[&pin.rev.to_string()];
                valid_data(
                    pin.id == *id
                        && row["id"] == *key
                        && row["type"]
                            .as_str()
                            .is_some_and(|kind| kind.starts_with("bpim/")),
                )?;
                valid_data(seen.insert(pin.rev))?;
                let resource: Resource =
                    serde_json::from_value(row.clone()).map_err(|_| Error::Invalid)?;
                collect_artifacts(&mut inventory, &resource)?;
                *kinds.entry(resource.kind).or_default() += 1;
                count += 1;
            }
        }
        valid_data(
            count == records.len()
                && doc["counts"]["revisions"] == count
                && doc["counts"]["heads"] == heads.len()
                && doc["counts"]["events"] == timeline.len(),
        )?;
        valid_data(
            inventory == doc["artifacts"]
                && doc["counts"]["artifacts"] == inventory.as_object().ok_or(Error::Invalid)?.len()
                && doc["counts"]["kinds"] == json!(kinds),
        )?;
        for item in doc["artifacts"].as_object().ok_or(Error::Invalid)?.values() {
            let payload = decode(&item["bytes"])?;
            valid_data(item["sha256"] == sha(&payload) && item["length"] == payload.len())?;
        }
        let view = Self {
            document: doc.clone(),
        };
        // Check each cycle at its last guard revision in the cut. Intermediate
        // observer grants are historical, not the authority for the final run.
        for (id, trail) in history
            .iter()
            .filter(|(id, _)| id.starts_with("workflow/guard/"))
        {
            let mut cycles = std::collections::BTreeSet::new();
            for key in trail.as_array().ok_or(Error::Invalid)?.iter().rev() {
                let row = view
                    .resolve(&serde_json::from_value(key.clone()).map_err(|_| Error::Invalid)?)?;
                if row.body.get("consumer_subject").is_none() {
                    continue;
                }
                valid_data(row.id.id == *id && row.kind == "bpim/owner-guard")?;
                if cycles.insert(row.body["cycle"].as_u64().ok_or(Error::Invalid)?) {
                    for hook in ["review", "approval"] {
                        let run = view
                            .current(row.body[hook]["run"]["id"].as_str().ok_or(Error::Invalid)?)?;
                        workflow::generations::proof::verify(&row.body, hook, &run, |p| {
                            view.resolve(
                                &serde_json::from_value(p.clone()).map_err(|_| Error::Invalid)?,
                            )
                        })?;
                    }
                }
            }
        }
        Ok(view)
    }
    pub fn document(&self) -> &Value {
        &self.document
    }
    pub fn resolve(&self, pin: &Pin) -> Result<Resource> {
        let row = &self.document["resources"][pin.rev.to_string()];
        if row["id"] != json!(pin) {
            return Err(Error::Missing);
        }
        serde_json::from_value(row.clone()).map_err(|_| Error::Invalid)
    }
    pub fn current(&self, id: &str) -> Result<Resource> {
        let head = serde_json::from_value(self.document["heads"][id].clone())
            .map_err(|_| Error::Missing)?;
        self.resolve(&head)
    }
    pub fn owner_status(&self, owner: &str) -> Result<Value> {
        let row = self.current(&workflow::generations::guard_id(owner))?;
        let active = self.document["heads"].get("workflow/active-plan");
        workflow::generations::read::status(
            &row,
            active,
            |id| self.current(id),
            |key| self.resolve(&serde_json::from_value(key.clone()).map_err(|_| Error::Invalid)?),
        )
    }
    pub fn history(&self, id: &str) -> Result<Vec<Resource>> {
        let keys = self.document["history"][id]
            .as_array()
            .ok_or(Error::Missing)?;
        keys.iter()
            .map(|key| {
                self.resolve(&serde_json::from_value(key.clone()).map_err(|_| Error::Invalid)?)
            })
            .collect()
    }
    /// Explicit write refusal for consumers dispatching the same calls against a cut.
    pub fn guarded(
        &self,
        _member: &str,
        _key: &str,
        _command: &GuardedCommand,
    ) -> Result<CommittedCall> {
        Err(Error::Refused("read-only-evidence"))
    }
    pub fn artifact(&self, relative: &str) -> Result<Vec<u8>> {
        let entry = self.document["artifacts"]
            .get(relative)
            .ok_or(Error::Missing)?;
        decode(&entry["bytes"])
    }
}
#[derive(Debug)]
pub struct Export {
    data: Vec<u8>,
    anchor: Anchor,
    reader: Reader,
}
impl Export {
    pub fn bytes(&self) -> &[u8] {
        &self.data
    }
    pub fn anchor(&self) -> &Anchor {
        &self.anchor
    }
    pub fn view(&self) -> &Reader {
        &self.reader
    }
    pub(crate) fn receive(value: Value, issuer: &str, case: &Case, origin: &str) -> Result<Self> {
        let doc = &value["document"];
        let data = bytes(&value)?;
        let anchor = Anchor {
            issuer: issuer.to_owned(),
            digest: sha(&data),
            store: case.address.clone(),
            case: case.id.clone(),
            generation: case.generation,
            cursor: doc["cursor"].as_i64().ok_or(Error::Invalid)?,
            discovery_digest: sha(&bytes(&snapshot(origin, case)?)?),
        };
        let reader = Reader::verify(&data, &anchor)?;
        valid_data(reader.document()["case"] == json!(case))?;
        Ok(Self {
            data,
            anchor,
            reader,
        })
    }
}

pub(crate) fn snapshot(origin: &str, case: &Case) -> Result<Value> {
    let base = format!("{origin}/casefile/");
    let prefix = format!("{origin}/scopes/");
    let scope = case
        .address
        .strip_prefix(&prefix)
        .and_then(|tail| tail.strip_suffix('/'))
        .ok_or(Error::Invalid)?;
    let id: Uuid = scope.parse().map_err(|_| Error::Invalid)?;
    valid_data(crate::origin(origin)? == origin && !id.is_nil() && id.to_string() == scope)?;
    let mut members = json!({});
    let mut digests = json!({});
    for member in MEMBERS {
        let value = representation(&path(member)).ok_or(Error::Installation)?;
        let mut hashes = json!({});
        for key in ["parameters", "success", "failure"] {
            let field = value["body"]["signature"]
                .get(key)
                .ok_or(Error::Installation)?;
            hashes[key] = json!(sha(&bytes(field)?));
        }
        digests[*member] = hashes;
        members[*member] = value;
    }
    let profile = representation(CATALOG).ok_or(Error::Installation)?;
    let protocol = json!({"origin":origin,"store":case.address,"service":wire::discovery(&base),"capabilities":wire::capabilities(&base,None),"service_link":wire::CASEFILE_LINK,"catalog_link":wire::catalog_link(),"catalog":profile,"members":members,"schemas":digests,"case_discovery":wire::discovery(&case.address),"definitions":process_profile(&json!(case.address)),"package":PACKAGE,"version":VERSION,"protocol":wire::VERSION,"binding":fingerprint(&catalog_body())});
    Ok(protocol)
}

pub(crate) fn key() -> Result<Ed25519KeyPair> {
    let rng = ring::rand::SystemRandom::new();
    let bytes = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| Error::Installation)?;
    Ed25519KeyPair::from_pkcs8(bytes.as_ref()).map_err(|_| Error::Installation)
}
pub(crate) fn collect_artifacts(items: &mut Value, resource: &Resource) -> Result<()> {
    let key = resource.id.rev;
    let body = &resource.body;
    match resource.kind.as_str() {
        "bpim/workflow-definition" => {
            let raw = body["source"].as_str().ok_or(Error::Invalid)?.as_bytes();
            valid_data(body["digest"] == sha(raw))?;
            items[format!("editions/{key}")] = artifact(raw);
        }
        "bpim/plan" if body.get("mounted_plan").is_some() => {
            items[format!("plans/{key}")] = artifact(
                body["mounted_plan"]["source"]
                    .as_str()
                    .ok_or(Error::Invalid)?
                    .as_bytes(),
            );
        }
        "bpim/submission" => {
            items[format!("results/{key}")] = artifact(&bytes(&body["submission"])?);
        }
        _ => {}
    }
    Ok(())
}
fn artifact(data: &[u8]) -> Value {
    json!({"length":data.len(),"sha256":sha(data),"bytes":URL_SAFE_NO_PAD.encode(data)})
}
pub(crate) fn sign(provider: &Provider, mut doc: Value) -> Result<Value> {
    doc["issuer"] = json!(provider.evidence_authority());
    let serialized = bytes(&doc)?;
    if provider.0.release_filter.is_match(&serialized) {
        return Err(Error::Refused("private-material"));
    }
    let stamp = provider.0.evidence_signer.sign(&serialized);
    Ok(json!({"document":doc,"signature":URL_SAFE_NO_PAD.encode(stamp.as_ref())}))
}
