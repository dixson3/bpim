use super::*;
use bpim::case_evidence::{Anchor, Reader};

fn cut(view: &Reader) -> R {
    let doc = view.document();
    let mut inventory = json!({});
    for name in doc["artifacts"].as_object().ok_or("inventory")?.keys() {
        let bytes = view.artifact(name).map_err(refusal)?;
        inventory[name] = json!({"size":bytes.len(),"sha256":sha(&bytes)});
    }
    Ok(json!({"document":doc,"inventory":inventory}))
}

impl Live {
    pub async fn capture(&self, op: &str, args: &V) -> R {
        let case = self.case.as_ref().ok_or("not_open")?;
        let api = self.http.casefile().await.map_err(refusal)?;
        let export = api.case_evidence(case).await.map_err(refusal)?;
        let doc = export.view().document();
        if env::var("CASEFILE_PUBLIC_MEMBERS").as_deref() == Ok("1") {
            Self::installed_decisions(&api, case, doc).await?;
        }
        if op == "inspect" {
            return Ok(
                json!({"store":case.id,"generation":case.generation,"heads":doc["heads"],"cursor":export.anchor().cursor}),
            );
        }
        if op == "evidence" {
            return cut(export.view());
        }
        let file = PathBuf::from(word(&args["path"])?);
        let anchor = PathBuf::from(word(&args["anchor"])?);
        check(
            file.is_absolute() && anchor.is_absolute() && file != anchor,
            "invalid_locator",
        )?;
        let mut output = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&file)
            .map_err(|_| "archive_exists")?;
        let saved = output
            .write_all(export.bytes())
            .and_then(|_| output.sync_all())
            .map_err(|_| "archive_write")
            .and_then(|_| private(&anchor, &json!(export.anchor())));
        if let Err(reason) = saved {
            let _ = fs::remove_file(file);
            return Err(reason);
        }
        Ok(
            json!({"store":case.id,"cut":export.anchor().cursor,"sha256":sha(export.bytes()),"anchor_sha256":sha(&json!(export.anchor()).to_string().into_bytes())}),
        )
    }
}

pub struct Offline {
    archive: PathBuf,
    admitted: Option<Anchor>,
    opened: bool,
}
impl Offline {
    pub fn new(archive: PathBuf) -> Self {
        Self {
            archive,
            admitted: None,
            opened: false,
        }
    }
    fn verified(&self) -> R<(Anchor, Reader)> {
        let path = PathBuf::from(env::var_os("STORY_ANCHOR").ok_or("missing_anchor")?);
        check(
            path.is_absolute() && self.archive.is_absolute() && path != self.archive,
            "invalid_locator",
        )?;
        let meta = fs::symlink_metadata(&path).map_err(|_| "missing_anchor")?;
        check(
            meta.is_file() && meta.permissions().mode() & 0o077 == 0,
            "invalid_anchor",
        )?;
        let raw = fs::read(path).map_err(|_| "missing_anchor")?;
        check(
            env::var("STORY_ANCHOR_SHA256").is_ok_and(|pin| pin == sha(&raw)),
            "untrusted_anchor",
        )?;
        let anchor: Anchor = serde_json::from_slice(&raw).map_err(|_| "invalid_anchor")?;
        let meta = fs::symlink_metadata(&self.archive).map_err(|_| "invalid_evidence")?;
        check(meta.is_file(), "invalid_evidence")?;
        let bytes = fs::read(&self.archive).map_err(|_| "invalid_evidence")?;
        check(sha(&bytes) == anchor.digest, "invalid_evidence")?;
        // Require a complete revision inventory before the reader dereferences
        // historical pins. Verify the very same bytes through the published API.
        let outer: V = serde_json::from_slice(&bytes).map_err(|_| "invalid_evidence")?;
        let document = &outer["document"];
        let history = document["history"].as_object().ok_or("invalid_evidence")?;
        let resources = document["resources"]
            .as_object()
            .ok_or("invalid_evidence")?;
        for trail in history.values() {
            for entry in trail.as_array().ok_or("invalid_evidence")? {
                let rev = entry["rev"].as_str().ok_or("invalid_evidence")?;
                check(resources.contains_key(rev), "invalid_evidence")?;
            }
        }
        drop(outer);
        let view = Reader::verify(&bytes, &anchor).map_err(|_| "invalid_evidence")?;
        let doc = view.document();
        check(
            portable::supports_casefile(
                &doc["discovery"]["definitions"]["casefile"],
                &anchor.store,
            ),
            "incompatible",
        )?;
        Ok((anchor, view))
    }
    pub fn dispatch(&mut self, op: &str, a: &V) -> R {
        if op == "close" {
            self.admitted = None;
            self.opened = false;
            return Ok(json!({}));
        }
        if op == "probe" {
            self.admitted = None;
            self.opened = false;
            check(a == &json!({}), "invalid_args")?;
            let (anchor, view) = self.verified()?;
            let info = &view.document()["discovery"];
            let reply = json!({"provider":info["package"],"driver_version":env!("CARGO_PKG_VERSION"),"backend_version":info["version"],"source_revision":info["binding"],"recorded":info,"read_only":true,"store":anchor.case,"cut":anchor.cursor});
            self.admitted = Some(anchor);
            return Ok(reply);
        }
        let pin = self.admitted.as_ref().ok_or("incompatible")?;
        let (current, view) = self.verified()?;
        check(pin == &current, "changed_anchor")?;
        let doc = view.document();
        if op == "open" {
            check(!self.opened, "already_open")?;
            check(
                a["mode"] == "offline" && a["read_only"] == true,
                "read_only",
            )?;
            check(
                Path::new(word(&a["locator"])?) == self.archive && a["store"] == json!(pin.case),
                "wrong_store",
            )?;
            self.opened = true;
            return Ok(
                json!({"store":pin.case,"generation":pin.generation,"cut":pin.cursor,"read_only":true,"profile":doc["discovery"]["definitions"]["casefile"]}),
            );
        }
        check(self.opened, "not_open")?;
        match op {
            "evidence" => cut(&view),
            "inspect" => Ok(
                json!({"store":pin.case,"generation":pin.generation,"heads":doc["heads"],"cursor":pin.cursor}),
            ),
            "resource" => Ok(json!(
                view.resolve(&serde_json::from_value(a["pin"].clone()).map_err(|_| "bad_pin")?)
                    .map_err(refusal)?
            )),
            "owner" => view.owner_status(word(&a["owner"])?).map_err(refusal),
            "artifact" => Ok(json!({"bytes":view.artifact(word(&a["path"])?).map_err(refusal)?})),
            _ => Err("read_only"),
        }
    }
}
