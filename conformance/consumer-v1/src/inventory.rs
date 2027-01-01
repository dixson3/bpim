//! Opt-in verification of a separately supplied contract. Only commitments ship.
use super::*;
use std::collections::BTreeMap;

fn walk(root: &Path, here: &Path, files: &mut BTreeMap<String, String>) -> R<()> {
    for item in fs::read_dir(here).map_err(|_| "inventory")? {
        let entry = item.map_err(|_| "inventory")?;
        let path = entry.path();
        let kind = entry.file_type().map_err(|_| "inventory")?;
        let name = entry.file_name();
        let name = name.to_str().ok_or("inventory")?;
        if kind.is_dir() {
            if name != "__pycache__" && !name.starts_with('.') {
                walk(root, &path, files)?;
            }
        } else {
            check(kind.is_file(), "not_regular")?;
            let relative = path
                .strip_prefix(root)
                .map_err(|_| "inventory")?
                .to_str()
                .ok_or("inventory")?;
            let data = fs::read(&path).map_err(|_| "missing_input")?;
            files.insert(relative.into(), sha(&data));
        }
    }
    Ok(())
}
fn listing(files: &BTreeMap<String, String>) -> String {
    let mut bytes = String::new();
    for (name, hash) in files {
        bytes.push_str(&format!("{hash}  {name}\n"));
    }
    sha(bytes.as_bytes())
}
pub fn verify(path: &Path) -> R<()> {
    let pins: V = serde_json::from_str(include_str!("../local-pins.json")).map_err(|_| "pins")?;
    let here = env::current_dir().map_err(|_| "workspace")?;
    let parent = here.parent().ok_or("workspace")?;
    let root = path.canonicalize().map_err(|_| "missing_root")?;
    check(path == root && root.is_dir(), "wrong_root")?;
    let relative = root.strip_prefix(parent).map_err(|_| "wrong_root")?;
    let address = format!("../{}", relative.to_str().ok_or("wrong_root")?);
    check(sha(address.as_bytes()) == pins["location"], "wrong_root")?;
    let mut all = BTreeMap::new();
    walk(&root, &root, &mut all)?;
    check(
        all.len() == 25
            && listing(&all) == pins["tree"]
            && all
                .get("manifest.json")
                .is_some_and(|v| v == &pins["manifest"]),
        "wrong_tree",
    )?;
    let raw = fs::read(root.join("manifest.json")).map_err(|_| "missing_manifest")?;
    check(sha(&raw) == pins["manifest"], "wrong_manifest")?;
    let manifest: V = serde_json::from_slice(&raw).map_err(|_| "invalid_manifest")?;
    let mut selected = BTreeMap::new();
    for (path, row) in manifest["inputs"].as_object().ok_or("inventory")? {
        let actual = all.get(path).ok_or("missing_member")?;
        check(row["sha256"] == *actual, "wrong_member")?;
        selected.insert(path.clone(), actual.clone());
    }
    check(
        selected.len() == 13 && listing(&selected) == pins["members"],
        "wrong_set",
    )
}
