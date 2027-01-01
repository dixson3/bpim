//! The distributable profile has no paths, SQL names, credentials or raw user identifiers.
//! Resource aliases are one-based ordinals in the sorted revision inventory.
use super::*;
use std::collections::BTreeSet;

pub(super) fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| Error::Invalid)
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct Alias {
    pub id: u32,
    pub rev: u32,
}
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Revision {
    pub pin: Alias,
    pub kind: String,
    pub head: bool,
    pub length: usize,
    pub digest: String,
    pub links: BTreeSet<Alias>,
    pub attachments: BTreeSet<Blob>,
    pub inspection: Option<Value>,
}
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    pub seq: i64,
    pub previous: String,
    pub digest: String,
    pub operation: String,
    pub changes: Vec<Alias>,
}
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub index_digest: String,
    pub format: String,
    pub handle: String,
    pub generation: i32,
    pub cut: i64,
    pub revisions: Vec<Revision>,
    pub frames: Vec<Frame>,
    pub blobs: BTreeSet<Blob>,
    pub released: BTreeSet<Blob>,
}
fn blob(v: &Value) -> Result<Blob> {
    fields(v, "$blob")?;
    let item: Blob = serde_json::from_value(v["$blob"].clone()).map_err(|_| Error::Invalid)?;
    guard(is_digest(&item.digest) && item.length <= MAX_BLOB)?;
    Ok(item)
}
fn references(v: &Value, refs: &mut BTreeSet<Blob>) -> Result<()> {
    match v {
        Value::Object(m) if m.contains_key("$blob") => {
            refs.insert(blob(v)?);
        }
        Value::Object(m) => {
            for value in m.values() {
                references(value, refs)?
            }
        }
        Value::Array(items) => {
            for item in items {
                references(item, refs)?
            }
        }
        _ => {}
    }
    Ok(())
}
fn policy(v: &Value) -> Result<BTreeSet<Blob>> {
    let mut refs = BTreeSet::new();
    let m = v.as_object().ok_or(Error::Invalid)?;
    flag(m.keys().all(|k| matches!(k.as_str(), "data" | "blobs")))?;
    if let Some(blobs) = m.get("blobs") {
        for b in list(blobs)? {
            guard(refs.insert(blob(b)?))?;
        }
    }
    let mut nested = BTreeSet::new();
    references(&v["data"], &mut nested)?;
    guard(nested.is_subset(&refs))?;
    Ok(refs)
}
fn scan(bytes: &[u8], markers: &BTreeSet<String>) -> Result<()> {
    for marker in markers {
        if !marker.is_empty() && bytes.windows(marker.len()).any(|s| s == marker.as_bytes()) {
            return Err(Error::Guard("unsafe-inspection"));
        }
    }
    Ok(())
}
fn scan_values(
    value: &Value,
    markers: &BTreeSet<String>,
    filter: &aho_corasick::AhoCorasick,
) -> Result<()> {
    match value {
        Value::Object(m) => {
            for (k, v) in m {
                check_credentials(filter, k.as_bytes())?;
                scan(k.as_bytes(), markers)?;
                scan_values(v, markers, filter)?
            }
        }
        Value::Array(a) => {
            for v in a {
                scan_values(v, markers, filter)?
            }
        }
        Value::String(s) => {
            check_credentials(filter, s.as_bytes())?;
            scan(s.as_bytes(), markers)?
        }
        _ => {}
    }
    Ok(())
}
// Only provider-owned structures define relationships. An opaque evidence or input
// field that happens to have an id and rev is not a scoped reference.
fn links(
    v: &Value,
    aliases: &BTreeMap<(String, String), Alias>,
    heads: &BTreeMap<String, String>,
    out: &mut BTreeSet<Alias>,
) -> Result<()> {
    match v {
        Value::Array(a) => {
            for x in a {
                links(x, aliases, heads, out)?
            }
        }
        Value::Object(m) => {
            if let (Some(id), Some(rev)) = (v["id"].as_str(), v["rev"].as_str()) {
                out.insert(
                    aliases
                        .get(&(id.into(), rev.into()))
                        .ok_or(Error::Guard("dangling-pin"))?
                        .clone(),
                );
                return Ok(());
            }
            for (k, x) in m {
                if matches!(
                    k.as_str(),
                    "data"
                        | "inspection"
                        | "source"
                        | "bindings"
                        | "step"
                        | "graph"
                        | "provenance"
                        | "metadata"
                        | "locator"
                ) {
                    continue;
                }
                if let Some(id) = x.as_str()
                    && matches!(
                        k.as_str(),
                        "dependent"
                            | "prerequisite"
                            | "proposal_id"
                            | "invocation"
                            | "run"
                            | "fix"
                            | "occurrence_id"
                    )
                {
                    let allocation = format!("workflow/run/{id}");
                    let id = if k == "run" && !heads.contains_key(id) && Uuid::parse_str(id).is_ok()
                    {
                        &allocation
                    } else {
                        id
                    };
                    let rev = heads.get(id).ok_or(Error::Guard("dangling-id"))?;
                    out.insert(
                        aliases
                            .get(&(id.into(), rev.clone()))
                            .ok_or(Error::Invalid)?
                            .clone(),
                    );
                } else {
                    links(x, aliases, heads, out)?
                }
            }
        }
        _ => {}
    }
    Ok(())
}
fn record_links(
    kind: &str,
    body: &Value,
    aliases: &BTreeMap<(String, String), Alias>,
    heads: &BTreeMap<String, String>,
) -> Result<BTreeSet<Alias>> {
    let mut out = BTreeSet::new();
    match kind {
        "bpim/input" | "bpim/guidance" | "bpim/workflow-definition" | "bpim/casefile" => {}
        "bpim/plan" => links(&body["formula_pins"], aliases, heads, &mut out)?,
        _ => links(body, aliases, heads, &mut out)?,
    }
    Ok(out)
}

pub(super) fn project(history: &Value, handle: &str) -> Result<(Manifest, Value)> {
    let case = &history["case"];
    let case_id = string(&case["id"])?;
    let scope = string(&case["scope"])?;
    guard(case["state"] == "sealed" && history["request"]["case_id"] == case_id)?;
    let mut aliases = BTreeMap::new();
    let mut heads = BTreeMap::new();
    let mut mapping = vec![];
    let mut last = None;
    let mut id = 0;
    let mut rev = 0;
    for r in list(&history["revisions"])? {
        guard(r["scope"] == scope)?;
        let name = string(&r["id"])?;
        let version = string(&r["rev"])?;
        if last != Some(name) {
            last = Some(name);
            id += 1;
            rev = 0
        }
        rev += 1;
        let pin = Alias { id, rev };
        guard(
            aliases
                .insert((name.into(), version.into()), pin.clone())
                .is_none(),
        )?;
        mapping.push(json!({"pin":pin,"id":name,"rev":version}));
    }
    for h in list(&history["heads"])? {
        let key = (string(&h["id"])?.to_owned(), string(&h["rev"])?.to_owned());
        guard(
            h["scope"] == scope
                && aliases.contains_key(&key)
                && heads.insert(key.0, key.1).is_none(),
        )?;
    }
    let mut revisions = vec![];
    let mut released = BTreeSet::new();
    for r in list(&history["revisions"])? {
        let kind = string(&r["kind"])?;
        let body = &r["body"];
        let bytes = encode(body)?;
        let id = string(&r["id"])?;
        let rev = string(&r["rev"])?;
        let mut attachments = BTreeSet::new();
        references(body, &mut attachments)?;
        let inspection = body
            .get("inspection")
            .or_else(|| {
                if kind == "bpim/evidence" {
                    body["data"].get("inspection")
                } else {
                    None
                }
            })
            .cloned();
        if let Some(policy_value) = &inspection {
            released.extend(policy(policy_value)?);
        }
        let pin = aliases[&(id.into(), rev.into())].clone();
        let head = heads.get(id).is_some_and(|r| r == rev);
        revisions.push(Revision {
            pin,
            head,
            kind: kind.into(),
            digest: digest(&bytes),
            length: bytes.len(),
            links: record_links(kind, body, &aliases, &heads)?,
            attachments,
            inspection,
        });
    }
    let mut frames = vec![];
    let mut seen = BTreeSet::new();
    let mut previous = "0".repeat(64);
    for row in list(&history["journal"])? {
        let frame = &row["frame"];
        let raw = string(&row["source"])?;
        guard(
            row["case_id"] == case_id
                && frame["case"] == case_id
                && frame["seq"] == row["seq"]
                && frame["previous"] == previous
                && row["previous"] == previous
                && row["digest"] == digest(raw.as_bytes())
                && serde_json::from_str::<Value>(raw).ok().as_ref() == Some(frame),
        )?;
        previous = string(&row["digest"])?.into();
        let mut changes = vec![];
        for pin in list(&frame["changes"])? {
            changes.push(
                aliases
                    .get(&(string(&pin["id"])?.into(), string(&pin["rev"])?.into()))
                    .ok_or(Error::Guard("unmapped-change"))?
                    .clone(),
            );
        }
        let op = string(&frame["operation"])?;
        if op != "checkpoint" {
            let key = (
                &frame["generation"],
                &frame["principal"],
                &frame["operation"],
                &frame["key"],
            );
            let rec = list(&history["receipts"])?
                .iter()
                .find(|r| {
                    (
                        &r["generation"],
                        &r["principal"],
                        &r["operation"],
                        &r["key"],
                    ) == key
                })
                .ok_or(Error::Guard("missing-receipt"))?;
            guard(rec["case_id"] == case_id && seen.insert(encode(&key)?))?;
            if op == "tombstone" {
                changes.push(
                    aliases
                        .get(&(
                            string(&rec["args"]["id"])?.into(),
                            string(&rec["result"]["rev"])?.into(),
                        ))
                        .ok_or(Error::Invalid)?
                        .clone(),
                );
            }
        }
        frames.push(Frame {
            seq: frames.len() as i64 + 1,
            previous: row["previous"].as_str().ok_or(Error::Invalid)?.into(),
            digest: previous.clone(),
            operation: op.into(),
            changes,
        });
    }
    let mut blobs = BTreeSet::new();
    for row in list(&history["blobs"])? {
        guard(row["scope"] == scope)?;
        guard(blobs.insert(Blob {
            digest: string(&row["digest"])?.into(),
            length: row["length"].as_u64().ok_or(Error::Invalid)? as usize,
        }))?;
    }
    let mut refs = BTreeSet::new();
    references(history, &mut refs)?;
    guard(refs.is_subset(&blobs))?;
    let mut manifest = Manifest {
        index_digest: String::new(),
        format: "bpim.inspection/1".into(),
        handle: handle.into(),
        generation: case["generation"].as_i64().ok_or(Error::Invalid)? as i32,
        cut: frames.len() as i64,
        revisions,
        frames,
        blobs,
        released,
    };
    manifest.index_digest = index_digest(&manifest)?;
    validate(&manifest)?;
    Ok((manifest, json!(mapping)))
}

// Commit the complete alias/relationship projection as a second structural check.
// Authenticity still comes from the independently transported manifest digest.
fn index_digest(m: &Manifest) -> Result<String> {
    Ok(digest(&encode(&(
        &m.format,
        &m.handle,
        m.generation,
        m.cut,
        &m.revisions,
        &m.frames,
        &m.blobs,
        &m.released,
    ))?))
}
fn validate(m: &Manifest) -> Result<()> {
    guard(is_digest(&m.index_digest) && m.index_digest == index_digest(m)?)?;
    guard(
        m.format == "bpim.inspection/1"
            && is_digest(&m.handle)
            && m.generation > 0
            && m.cut == m.frames.len() as i64
            && m.cut >= 3,
    )?;
    let mut ids = BTreeSet::new();
    let mut heads = BTreeSet::new();
    let mut pins = BTreeMap::new();
    let mut last = Alias { id: 0, rev: 0 };
    let mut released = BTreeSet::new();
    for r in &m.revisions {
        guard(matches!(
            r.kind.as_str(),
            "bpim/casefile"
                | "bpim/input"
                | "bpim/plan"
                | "bpim/guidance"
                | "bpim/occurrence"
                | "bpim/dependency"
                | "bpim/attempt"
                | "bpim/outcome"
                | "bpim/evidence"
                | "bpim/active-plan"
                | "bpim/policy"
                | "bpim/proposal"
                | "bpim/decision"
                | "bpim/workflow-definition"
                | "bpim/invocation"
                | "bpim/process-definition"
                | "bpim/process-run"
                | "bpim/tombstone"
                | "bpim/run"
                | "bpim/ownership"
                | "bpim/submission"
                | "bpim/audit"
                | "bpim/fence"
                | "bpim/reservation"
                | "bpim/child-start"
                | "bpim/child-continuation"
                | "bpim/human-answer"
                | "bpim/owner-guard"
                | "bpim/closure"
                | "bpim/human-request"
                | "bpim/observer-grant"
        ))?;
        let pin = &r.pin;
        guard(
            (pin.id == last.id + 1 && pin.rev == 1)
                || (pin.id == last.id && pin.id > 0 && pin.rev == last.rev + 1),
        )?;
        last = pin.clone();
        ids.insert(pin.id);
        guard(
            pins.insert(pin.clone(), r).is_none()
                && is_digest(&r.digest)
                && r.length <= MAX_PROFILE,
        )?;
        if r.head {
            guard(heads.insert(pin.id))?;
        }
        if r.kind == "bpim/tombstone" {
            guard(
                r.head
                    && r.links.len() == 1
                    && r.links
                        .iter()
                        .all(|p| p.id == pin.id && p.rev.checked_add(1) == Some(pin.rev)),
            )?;
        }
        guard(r.attachments.is_subset(&m.blobs))?;
        if let Some(v) = &r.inspection {
            let set = policy(v)?;
            guard(set.is_subset(&r.attachments))?;
            released.extend(set)
        }
    }
    guard(
        !ids.is_empty() && heads == ids && released == m.released && m.released.is_subset(&m.blobs),
    )?;
    let mut unique = BTreeSet::new();
    for b in &m.blobs {
        guard(is_digest(&b.digest) && b.length <= MAX_BLOB && unique.insert(&b.digest))?;
    }
    for r in &m.revisions {
        for target in &r.links {
            guard(pins.contains_key(target))?;
        }
        let needs: &[&str] = match r.kind.as_str() {
            "bpim/occurrence" => &["bpim/plan"],
            "bpim/attempt" => &["bpim/occurrence", "bpim/plan"],
            "bpim/evidence" => &["bpim/attempt"],
            "bpim/outcome"
                if r.links
                    .iter()
                    .any(|p| pins[p].kind == "bpim/observer-grant") =>
            {
                &[
                    "bpim/observer-grant",
                    "bpim/human-answer",
                    "bpim/submission",
                ]
            }
            "bpim/outcome" => &["bpim/attempt", "bpim/evidence"],
            "bpim/tombstone" => &["bpim/input"],
            "bpim/decision" => &["bpim/proposal"],
            "bpim/invocation" => &["bpim/workflow-definition", "bpim/occurrence"],
            "bpim/process-run" => &["bpim/process-definition", "bpim/occurrence"],
            "bpim/process-definition" => &["bpim/workflow-definition"],
            _ => &[],
        };
        for kind in needs {
            guard(r.links.iter().any(|p| pins[p].kind == *kind))?;
        }
        if r.kind == "bpim/dependency" {
            guard(
                r.links
                    .iter()
                    .filter(|p| pins[*p].kind == "bpim/occurrence")
                    .count()
                    == 2,
            )?;
        }
    }
    let mut previous = "0".repeat(64);
    let mut changes = BTreeMap::new();
    let mut closed = false;
    let mut emitted = BTreeSet::new();
    for (i, frame) in m.frames.iter().enumerate() {
        guard(frame.seq == i as i64 + 1 && frame.previous == previous && is_digest(&frame.digest))?;
        guard(
            (i == 0) == (frame.operation == "checkpoint")
                && (i + 1 == m.frames.len()) == (frame.operation == "seal"),
        )?;
        match frame.operation.as_str() {
            "close" => {
                guard(!closed)?;
                closed = true
            }
            "seal" => guard(closed)?,
            "complete" | "register-blob" | "put-revision" => {}
            "start-child" | "enable-guard" | "seal-guard" | "answer-request" | "claim-observer"
            | "submit-observer" | "close-occurrence" | "reopen-occurrence" | "authorize-run"
            | "revoke-run" | "handoff" | "redeem" | "cancel-handoff" | "expire" | "checkpoint"
            | "enroll" | "grant-worker" | "claim" | "heartbeat" | "release" | "tombstone"
            | "create-occurrence" | "add-dependency" | "configure-policy" | "propose-plan"
            | "decide-plan" | "publish-definition" | "invoke-definition" => guard(!closed)?,
            _ => return Err(Error::Invalid),
        }
        previous = frame.digest.clone();
        for pin in &frame.changes {
            guard(pins.contains_key(pin) && emitted.insert(pin))?;
            changes.insert(pin.id, pin);
        }
    }
    guard(
        emitted.len() == pins.len()
            && changes.len() == ids.len()
            && changes.values().all(|p| pins[*p].head),
    )?;
    Ok(())
}

fn check_credentials(filter: &aho_corasick::AhoCorasick, bytes: &[u8]) -> Result<()> {
    if filter.is_match(bytes) {
        return Err(Error::Guard("unsafe-inspection"));
    }
    Ok(())
}
pub(super) fn screen(
    manifest: &Manifest,
    inventory: &Value,
    provider: &Provider,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    let credentials = &provider.0.credentials;
    let filter = &provider.0.release_filter;
    let mut secrets = BTreeSet::new();
    for r in list(&inventory["receipts"])? {
        for v in [&r["args"]["token"], &r["result"]["token"]] {
            if let Some(t) = v.as_str() {
                secrets.insert(t.to_owned());
            }
        }
    }
    let mut private = secrets.clone();
    for key in ["scope", "id", "owner_id", "address"] {
        private.insert(string(&inventory["case"][key])?.to_owned());
    }
    for (name, _) in credentials {
        private.insert(name.clone());
    }
    for row in list(&inventory["revisions"])? {
        for k in ["id", "rev"] {
            private.insert(string(&row[k])?.to_owned());
        }
    }
    for r in list(&inventory["receipts"])? {
        private.insert(string(&r["key"])?.to_owned());
        private.insert(string(&r["principal"])?.to_owned());
    }
    for r in &manifest.revisions {
        if let Some(v) = &r.inspection {
            scan_values(v, &private, filter)?;
            check_credentials(filter, &encode(v)?)?;
            scan(&encode(v)?, &private)?;
        }
    }
    for bytes in files.values() {
        check_credentials(filter, bytes)?;
        scan(bytes, &private)?;
    }
    scan(&encode(manifest)?, &secrets)
}

pub(super) fn open_manifest(dir: &Dir, expected: Option<&str>) -> Result<Manifest> {
    if let Some(value) = expected {
        flag(is_digest(value))?;
    }
    let bytes = dir.read("manifest.json", MAX_PROFILE, false)?;
    guard(expected.is_none_or(|value| value == digest(&bytes)))?;
    let manifest: Manifest = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
    // Exact canonical spelling also rejects duplicate fields/keys and trailing bytes.
    guard(bytes == encode(&manifest)?)?;
    validate(&manifest)?;
    let mut total = bytes.len();
    let mut names = BTreeSet::from(["manifest.json".to_owned()]);
    for item in &manifest.released {
        total += item.length;
        guard(total <= MAX_PROFILE)?;
        let name = member_name(item);
        let data = dir.read(&name, item.length, false)?;
        guard(data.len() == item.length && digest(&data) == item.digest)?;
        names.insert(name);
    }
    guard(dir.names()? == names)?;
    Ok(manifest)
}
pub(super) fn member_name(item: &Blob) -> String {
    format!("blob-{}.bin", item.digest)
}
/// Validate a standalone, copied inspection directory. No live service, key or database is involved.
pub fn inspect(path: &Path, expected_digest: Option<&str>) -> Result<Manifest> {
    open_manifest(&Dir::open(path, false)?, expected_digest)
}
