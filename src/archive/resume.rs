//! Offline authenticated reader shared with the importer. No runtime principal
//! or live SQL state is available here. The caller supplies trusted catalog pins.
use super::*;

pub struct Resume {
    pub inventory: Value,
    pub aliases: Value,
    pub files: BTreeMap<String, Vec<u8>>,
    pub manifest: Manifest,
}
/// Authenticate a restricted package independently of the publishing database.
/// The directory contains both inspection and private subdirectories. A locator
/// is never taken from metadata and joined to a filesystem path.
pub fn read_resume(directory: &Path, key_file: &Path, entry: &Entry) -> Result<Resume> {
    read_pair(Dir::open(directory, true)?, key_file, entry)
}

pub(super) fn read_pair(root: Dir, key_file: &Path, entry: &Entry) -> Result<Resume> {
    guard(
        entry.locator == locator(&entry.handle)
            && is_digest(&entry.handle)
            && is_digest(&entry.private_digest)
            && is_digest(&entry.public_digest),
    )?;
    guard(root.names()? == BTreeSet::from(["inspection".into(), "private".into()]))?;
    let open = root.child("inspection", false, false)?;
    let public = projection::open_manifest(&open, Some(&entry.public_digest))?;
    guard(public.handle == entry.handle && public.cut == entry.cut.seq)?;
    let private = root.child("private", false, true)?;
    guard(private.names()? == BTreeSet::from(["resume.bin".into()]))?;
    let mut sealed = private.read("resume.bin", MAX_PROFILE, true)?;
    guard(
        sealed.len() == entry.private_bytes
            && digest(&sealed) == entry.private_digest
            && sealed.len() >= ENVELOPE + 8,
    )?;
    let key = files::read_private(key_file, 32)?
        .try_into()
        .map_err(|_| Error::Invalid)?;
    let storage = Storage {
        root,
        key,
        key_file: key_file.into(),
        retirement_observer: |_| {},
    };
    let end = sealed.len() - 12;
    let (ciphertext, nonce) = sealed.split_at_mut(end);
    let aad = encode(&json!([
        "bpim.resume/1",
        entry.handle,
        entry.cut,
        entry.public_digest
    ]))?;
    let plaintext = storage
        .cipher()?
        .open_in_place(
            aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| Error::Invalid)?,
            aead::Aad::from(aad),
            ciphertext,
        )
        .map_err(|_| Error::Guard("authentication-failed"))?;
    guard(digest(plaintext) == entry.cut.source_digest)?;
    let (size, body) = plaintext.split_at(8);
    let length = usize::try_from(u64::from_be_bytes(
        size.try_into().map_err(|_| Error::Invalid)?,
    ))
    .map_err(|_| Error::Invalid)?;
    guard(length <= body.len())?;
    let (header, mut raw) = body.split_at(length);
    let payload: Value = serde_json::from_slice(header).map_err(|_| Error::Invalid)?;
    fields(&payload, "format history aliases manifest")?;
    guard(
        encode(&payload)? == header
            && payload["format"] == "bpim.resume/1"
            && payload["manifest"] == entry.public_digest,
    )?;
    let history = &payload["history"];
    let scope = string(&history["case"]["scope"])?;
    let tail = list(&history["journal"])?.last().ok_or(Error::Invalid)?;
    guard(tail["digest"] == entry.cut.digest && tail["seq"] == entry.cut.seq)?;
    let handle = digest(&encode(&json!([
        "bpim.cut/1",
        history["case"]["id"],
        scope,
        history["case"]["generation"],
        entry.cut.digest
    ]))?);
    let (manifest, aliases) = project(history, &handle)?;
    guard(public == manifest && aliases == payload["aliases"])?;
    let mut total = encode(&public)?.len();
    let mut files = BTreeMap::new();
    for info in &manifest.blobs {
        guard(info.length <= raw.len())?;
        let (data, rest) = raw.split_at(info.length);
        raw = rest;
        guard(digest(data) == info.digest)?;
        if public.released.contains(info) {
            total = encoded_len(total, info.length)?;
        }
        files.insert(info.digest.clone(), data.to_vec());
    }
    guard(
        raw.is_empty()
            && total == entry.public_bytes
            && entry.cut.public_bound == total as i64
            && entry.cut.private_bound == entry.private_bytes as i64,
    )?;
    Ok(Resume {
        inventory: history.clone(),
        aliases,
        files,
        manifest,
    })
}
