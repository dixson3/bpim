//! Owner-side HTTP cuts. Archive admission reuses these exact live histories.
use super::*;
use bpim::archive::{Blob, Entry, Storage, inspect, read_resume};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

pub(super) struct ArchiveRoot {
    directory: tempfile::TempDir,
}
impl ArchiveRoot {
    pub(super) fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let key = directory.path().join("operator");
        fs::write(&key, [11u8; 32]).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        Self { directory }
    }
    pub(super) fn root(&self) -> &Path {
        self.directory.path()
    }
    pub(super) fn install(&self, s: &Setup) {
        s.provider
            .enable_archive(Storage::open(self.root(), &self.root().join("operator")).unwrap())
            .unwrap();
    }
    pub(super) fn bundle(&self) -> PathBuf {
        fs::read_dir(self.root().join("bundles"))
            .unwrap()
            .map(|item| item.unwrap().path())
            .find(|p| !p.file_name().unwrap().as_encoded_bytes().starts_with(b"."))
            .unwrap()
    }
}

pub(super) async fn published(s: &Setup, store: &ArchiveRoot) -> (i64, Value) {
    let owner = s.http.casefile().await.unwrap();
    let c = &s.case;
    let worker = s.agent.casefile().await.unwrap();
    assert!(
        worker
            .close_case(c, "deny-close", "delivered")
            .await
            .is_err()
    );
    if owner.open(&c.id).await.unwrap().state == "active" {
        assert!(owner.seal(c, "early-seal").await.is_err());
    }
    let ack = owner.close_case(c, "drain", "delivered").await.unwrap();
    assert!(worker.seal(c, "deny-seal").await.is_err());
    assert!(
        owner
            .guarded(
                "grant-worker",
                "no-new-work",
                &cmd(c, json!({"assigned":false}), json!({"worker":"reviewer"}))
            )
            .await
            .is_err()
    );
    assert_eq!(
        ack,
        owner.close_case(c, "drain", "delivered").await.unwrap()
    );
    assert!(owner.close_case(c, "drain", "changed").await.is_err());
    let sealed = owner.seal(c, "frozen").await.unwrap();
    let cut = sealed.value["cut"].as_i64().unwrap();
    assert_eq!(sealed, owner.seal(c, "frozen").await.unwrap());
    assert_eq!(
        owner.archive_status(c, cut).await.unwrap()["state"],
        "sealed-unexported"
    );
    assert!(worker.export(c, "unauthorized", cut).await.is_err());
    assert!(worker.archive_status(c, cut).await.is_err());
    assert!(worker.verify_archive(c, "review", cut).await.is_err());
    assert!(owner.verify_archive(c, "unpublished", cut).await.is_err());
    assert!(owner.export(c, "wrong-cut", cut + 1).await.is_err());
    let issued = owner.export(c, "issue", cut).await.unwrap();
    assert!(owner.verify_archive(c, "issue", cut).await.is_err());
    assert!(owner.export(c, "issue", cut + 1).await.is_err());
    assert_eq!(issued, owner.export(c, "issue", cut).await.unwrap());
    let checked = owner.verify_archive(c, "validate", cut).await.unwrap();
    assert_eq!(
        checked,
        owner.verify_archive(c, "validate", cut).await.unwrap()
    );
    assert_eq!(issued.value["cut"], checked.value["cut"]);
    assert_eq!(checked.value["cut"]["seq"], cut);
    assert_eq!(
        checked.value["public_digest"],
        issued.value["public_digest"]
    );
    assert_eq!(
        checked.value["private_digest"],
        issued.value["private_digest"]
    );
    assert!(checked.value.get("locator").is_none());
    let public = store.bundle().join("inspection");
    use sqlx::Connection as _;
    let mut db = sqlx::PgConnection::connect(&s.app).await.unwrap();
    let trusted: Value = sqlx::query_scalar("SELECT entry FROM bpim.catalog WHERE case_id=$1")
        .bind(c.id.0.to_string())
        .fetch_one(&mut db)
        .await
        .unwrap();
    let entry: Entry = serde_json::from_value(trusted).unwrap();
    let resumed = read_resume(&store.bundle(), &store.root().join("operator"), &entry).unwrap();
    assert_eq!(resumed.inventory["case"]["id"], json!(c.id));
    let profile = fs::read_to_string(public.join("manifest.json")).unwrap();
    for needle in [
        &c.id.0.to_string(),
        &s.scope.0.to_string(),
        "owner-key",
        "worker-key",
        "other-key",
        "private-marker",
        "_casefile",
        "private-result",
    ] {
        assert!(!profile.contains(needle));
    }
    let offline = std::process::Command::new(env!("CARGO_BIN_EXE_bpim"))
        .env_clear()
        .arg("inspect")
        .arg(&public)
        .arg("--expected-digest")
        .arg(&entry.public_digest)
        .output()
        .unwrap();
    assert!(offline.status.success());
    let mut inconsistent = entry.clone();
    inconsistent.private_digest = "0".repeat(64);
    assert!(
        read_resume(
            &store.bundle(),
            &store.root().join("operator"),
            &inconsistent
        )
        .is_err()
    );
    let manifest = inspect(&public, checked.value["public_digest"].as_str()).unwrap();
    let mut counted = std::collections::BTreeMap::new();
    for frame in &manifest.frames {
        *counted.entry(frame.operation.as_str()).or_insert(0usize) += 1;
    }
    for op in ["close", "seal"] {
        assert_eq!(counted.get(op), Some(&1));
    }
    for op in ["export", "verify", "status"] {
        assert!(!counted.contains_key(op));
    }
    let receipts = resumed.inventory["receipts"].as_array().unwrap();
    assert_eq!(manifest.frames.len(), receipts.len() + 1);
    for operation in [
        "start-child",
        "complete",
        "claim",
        "submit-observer",
        "decide-plan",
        "handoff",
        "redeem",
    ] {
        assert_eq!(
            counted.get(operation).copied().unwrap_or(0),
            receipts
                .iter()
                .filter(|r| r["operation"] == operation)
                .count()
        );
    }
    assert_eq!(manifest, resumed.manifest);
    assert_eq!(
        manifest.revisions.len(),
        resumed.inventory["revisions"].as_array().unwrap().len()
    );
    assert_eq!(manifest.frames.last().unwrap().seq, cut);
    (cut, checked.value)
}

#[tokio::test]
async fn owner_lifecycle() {
    let mut s = Setup::start().await;
    let store = ArchiveRoot::new();
    let client = s.http.casefile().await.unwrap();
    client
        .guarded(
            "enroll",
            "enroll",
            &cmd(
                &s.case,
                client.guard_state(&s.case).await.unwrap(),
                json!({}),
            ),
        )
        .await
        .unwrap();
    assert!(
        client
            .register_blob(&s.case, "content", b"local evidence")
            .await
            .is_err()
    );
    store.install(&s);
    let blob = Blob::of(b"local evidence");
    let receipt = client
        .register_blob(&s.case, "content", b"local evidence")
        .await
        .unwrap();
    assert_eq!(receipt.value, blob.reference());
    let input = client
        .guarded(
            "put-revision",
            "pin",
            &cmd(
                &s.case,
                json!({"document":null}),
                json!({"id":"document","kind":"input","body":{"attachment":blob.reference()}}),
            ),
        )
        .await
        .unwrap()
        .value;
    let pin: Pin = serde_json::from_value(input).unwrap();
    assert!(
        client
            .tombstone(
                &s.case,
                "stale-input",
                &Pin {
                    id: pin.id.clone(),
                    rev: Uuid::new_v4()
                }
            )
            .await
            .is_err()
    );
    assert!(
        s.agent
            .casefile()
            .await
            .unwrap()
            .tombstone(&s.case, "worker-input", &pin)
            .await
            .is_err()
    );
    let retired = client
        .tombstone(&s.case, "retire-input", &pin)
        .await
        .unwrap();
    assert_eq!(
        retired,
        client
            .tombstone(&s.case, "retire-input", &pin)
            .await
            .unwrap()
    );
    let other = s
        .session
        .provision(Provision {
            key: "neighbor".into(),
            title: "Neighbor".into(),
        })
        .await
        .unwrap();
    client
        .guarded(
            "enroll",
            "enroll",
            &cmd(&other, client.guard_state(&other).await.unwrap(), json!({})),
        )
        .await
        .unwrap();
    client
        .register_blob(&other, "content", b"local evidence")
        .await
        .unwrap();
    let neighbor = store
        .root()
        .join("blobs")
        .join(
            other
                .address
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap(),
        )
        .join(&blob.digest);
    let copy = fs::read(&neighbor).unwrap();
    let target = store
        .root()
        .join("blobs")
        .join(s.scope.0.to_string())
        .join(&blob.digest);
    fs::remove_file(&target).unwrap();
    let close = client
        .close_case(&s.case, "drain", "delivered")
        .await
        .unwrap();
    assert!(client.seal(&s.case, "frozen").await.is_err());
    assert!(
        client
            .register_blob(&s.case, "content", b"local evidence")
            .await
            .is_err()
    );
    assert!(
        client
            .register_blob(&s.case, "content", b"changed")
            .await
            .is_err()
    );
    assert_eq!(copy, fs::read(&neighbor).unwrap());
    let cut = sqlx::query_scalar::<_, i64>("SELECT max(seq) FROM bpim.journal WHERE case_id=$1")
        .bind(s.case.id.0.to_string())
        .fetch_one(&mut s.admin)
        .await
        .unwrap();
    let job = bpim::archive::Repair {
        case_id: s.case.id.0,
        scope_id: s.scope.0,
        cut,
        blob: blob.clone(),
    };
    let backup = store.root().join("backup");
    let request = store.root().join("request");
    fs::write(&backup, b"local evidence").unwrap();
    fs::write(&request, serde_json::to_vec(&job).unwrap()).unwrap();
    for file in [&backup, &request] {
        fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(
        job.restore_blob(&s.app, store.root(), &backup)
            .await
            .is_err()
    );
    let restricted = s.app.replace("bpim_app", "bpim_storage");
    let fixed = std::process::Command::new(env!("CARGO_BIN_EXE_bpim"))
        .env_clear()
        .env("BPIM_DATABASE_URL", &restricted)
        .env("BPIM_ARCHIVE_ROOT", store.root())
        .arg("repair-blob")
        .arg("--request")
        .arg(&request)
        .arg("--backup")
        .arg(&backup)
        .output()
        .unwrap();
    assert!(fixed.status.success());
    assert_eq!(fs::read(&target).unwrap(), copy);
    assert_eq!(fs::read(&neighbor).unwrap(), copy);
    let config = Setup::config(&s.app, &s.base);
    s.restart_with(config).await;
    store.install(&s);
    let reopened = s.http.casefile().await.unwrap();
    assert_eq!(
        close,
        reopened
            .close_case(&s.case, "drain", "delivered")
            .await
            .unwrap()
    );
    assert_eq!(
        retired,
        reopened
            .tombstone(&s.case, "retire-input", &pin)
            .await
            .unwrap()
    );
    assert_eq!(
        receipt,
        reopened
            .register_blob(&s.case, "content", b"local evidence")
            .await
            .unwrap()
    );
    let stored = reopened.seal(&s.case, "frozen").await.unwrap();
    let at = stored.value["cut"].as_i64().unwrap();
    let fault = "CREATE FUNCTION public.fail_catalog() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'catalog fault'; END $$;CREATE TRIGGER fail_catalog BEFORE INSERT ON bpim.catalog FOR EACH ROW EXECUTE FUNCTION public.fail_catalog()";
    sqlx::raw_sql(fault).execute(&mut s.admin).await.unwrap();
    assert!(reopened.export(&s.case, "issue", at).await.is_err());
    let surviving = store.bundle();
    let envelope = fs::read(surviving.join("private/resume.bin")).unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM bpim.catalog")
            .fetch_one(&mut s.admin)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM bpim.publication_calls")
            .fetch_one(&mut s.admin)
            .await
            .unwrap(),
        0
    );
    sqlx::raw_sql("DROP TRIGGER fail_catalog ON bpim.catalog; DROP FUNCTION public.fail_catalog()")
        .execute(&mut s.admin)
        .await
        .unwrap();
    let config = Setup::config(&s.app, &s.base);
    s.restart_with(config).await;
    store.install(&s);
    let reopened = s.http.casefile().await.unwrap();
    assert_eq!(stored, reopened.seal(&s.case, "frozen").await.unwrap());
    let (sequence, _) = published(&s, &store).await;
    assert_eq!(
        envelope,
        fs::read(surviving.join("private/resume.bin")).unwrap()
    );
    assert_eq!(sequence, cut + 1);
    let proof = reopened
        .verify_archive(&s.case, "validate", sequence)
        .await
        .unwrap();
    fs::write(&target, b"different").unwrap();
    assert!(reopened.export(&s.case, "issue", sequence).await.is_err());
    assert!(
        reopened
            .verify_archive(&s.case, "validate", sequence)
            .await
            .is_err()
    );
    assert!(reopened.archive_status(&s.case, sequence).await.is_err());
    let mut repair = job.clone();
    repair.cut = sequence;
    repair
        .restore_blob(&restricted, store.root(), &backup)
        .await
        .unwrap();
    assert_eq!(
        proof,
        reopened
            .verify_archive(&s.case, "validate", sequence)
            .await
            .unwrap()
    );
    let bundle = store.bundle();
    for file in [
        bundle.join("private/resume.bin"),
        bundle.join("inspection/manifest.json"),
    ] {
        let pristine = fs::read(&file).unwrap();
        let prior = store.root().join("prior");
        fs::rename(&file, &prior).unwrap();
        assert!(
            reopened
                .verify_archive(&s.case, "validate", sequence)
                .await
                .is_err()
        );
        let mut altered = pristine.clone();
        altered[1] ^= 1;
        fs::write(&file, altered).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            reopened
                .verify_archive(&s.case, "validate", sequence)
                .await
                .is_err()
        );
        assert!(reopened.export(&s.case, "issue", sequence).await.is_err());
        fs::remove_file(&file).unwrap();
        fs::rename(&prior, &file).unwrap();
        assert_eq!(
            proof,
            reopened
                .verify_archive(&s.case, "validate", sequence)
                .await
                .unwrap()
        );
    }
    let config = Setup::config(&s.app, &s.base);
    s.restart_with(config).await;
    store.install(&s);
    let again = s.http.casefile().await.unwrap();
    assert_eq!(
        proof,
        again
            .verify_archive(&s.case, "validate", sequence)
            .await
            .unwrap()
    );
    assert_eq!(
        sequence,
        again.seal(&s.case, "frozen").await.unwrap().value["cut"]
    );
    assert_eq!(copy, fs::read(&neighbor).unwrap());
    s.stop().await;
}

#[tokio::test]
async fn drain_with_delegation_and_handoff() {
    let s = Setup::start().await;
    let store = ArchiveRoot::new();
    store.install(&s);
    let base = activate(&s, true).await;
    let first = new_task(&s, &base, "admitted").await;
    let second = new_task(&s, &base, "transferred").await;
    let pending = new_task(&s, &base, "outstanding").await;
    let owner = s.http.casefile().await.unwrap();
    let worker = s.agent.casefile().await.unwrap();
    let other = Client::new(&s.base, "other-key".into()).unwrap();
    let delegate = other.casefile().await.unwrap();
    let (a, grant) = acquire(&s, &first).await;
    let (b, lease) = acquire(&s, &second).await;
    let next = Assignment::allow(&owner, &s.case, &second, "outsider", "worker").await;
    let shift = b.transfer(&lease, &lease["head"], &next);
    let pass = worker.guarded("handoff", "transfer", &shift).await.unwrap();
    let new_lease = delegate
        .guarded("redeem", "receive", &next.redeem(&pass.value))
        .await
        .unwrap();
    let (outstanding, _) = acquire(&s, &pending).await;
    let late = finish(&a, &grant, &base, "passed", Value::Null);
    let moved = finish(&next, &new_lease.value, &base, "passed", Value::Null);
    let ack = owner
        .close_case(&s.case, "drain", "delivered")
        .await
        .unwrap();
    assert_eq!(ack.value["state"], "closed");
    assert!(
        worker
            .guarded(
                "claim",
                "no-new-work",
                &outstanding.cmd(None, json!({"duration_seconds":60}))
            )
            .await
            .is_err()
    );
    assert!(
        worker
            .guarded(
                "complete",
                "former",
                &finish(&b, &lease, &base, "passed", Value::Null)
            )
            .await
            .is_err()
    );
    assert!(
        worker
            .guarded("complete", "worker-is-not-submitter", &late)
            .await
            .is_err()
    );
    let receipt = delegate
        .guarded("complete", "drained", &late)
        .await
        .unwrap();
    assert_eq!(
        receipt,
        delegate
            .guarded("complete", "drained", &late)
            .await
            .unwrap()
    );
    worker
        .guarded("complete", "after-handoff", &moved)
        .await
        .unwrap();
    published(&s, &store).await;
    s.stop().await;
}

#[tokio::test]
async fn sealed_retry() {
    let s = processes::retry_history().await;
    let store = ArchiveRoot::new();
    store.install(&s);
    published(&s, &store).await;
    s.stop().await;
}

#[tokio::test]
async fn sealed_observer() {
    let s = generations::projection_history(true, true).await.unwrap();
    let store = ArchiveRoot::new();
    store.install(&s);
    published(&s, &store).await;
    s.stop().await;
}

#[tokio::test]
async fn sealed_straight() {
    let s = Setup::start().await;
    let store = ArchiveRoot::new();
    store.install(&s);
    terminal(&s, &store, false).await;
    s.stop().await;
}

/// Publicly observed expected state plus the verified publication for a later offline importer.
pub(super) async fn terminal(s: &Setup, store: &ArchiveRoot, held: bool) -> (Value, Value) {
    let cut = continuation::history(s, held).await;
    let (_, proof) = published(s, store).await;
    (cut, proof)
}

#[tokio::test]
async fn sealed_delivery() {
    let s = Setup::start().await;
    let store = ArchiveRoot::new();
    store.install(&s);
    terminal(&s, &store, true).await;
    s.stop().await;
}
