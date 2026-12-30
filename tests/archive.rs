#[allow(dead_code)]
#[path = "support/workflow.rs"]
mod harness;
mod support;
use bpim::Provider;
use bpim::{archive::*, definitions::*};
use harness::*;
use serde_json::{Value, json};
use sqlx::Connection as _;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
};

struct Store {
    home: tempfile::TempDir,
}
impl Store {
    fn create() -> Self {
        let home = tempfile::tempdir().unwrap();
        let p = home.path();
        fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
        let key = p.join("key");
        fs::write(&key, [7u8; 32]).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        Self { home }
    }
    fn path(&self) -> &Path {
        self.home.path()
    }
    fn storage(&self) -> Storage {
        Storage::open(self.path(), &self.path().join("key")).unwrap()
    }
    fn install(&self, f: &Setup) {
        f.provider.enable_archive(self.storage()).unwrap()
    }
    fn blob(&self, f: &Setup, b: &Blob) -> PathBuf {
        self.path()
            .join("blobs")
            .join(f.scope.0.to_string())
            .join(&b.digest)
    }
    fn bundle(&self) -> PathBuf {
        fs::read_dir(self.path().join("bundles"))
            .unwrap()
            .map(|r| r.unwrap().path())
            .find(|p| !p.file_name().unwrap().as_encoded_bytes().starts_with(b"."))
            .unwrap()
    }
}
async fn seq(f: &Setup) -> i64 {
    sqlx::query_scalar("SELECT coalesce(max(seq),0) FROM bpim.journal WHERE case_id=$1")
        .bind(f.case.id.0.to_string())
        .fetch_one(&sqlx::PgPool::connect(&f.app).await.unwrap())
        .await
        .unwrap()
}
#[tokio::test]
async fn pending_attachment_drains_then_seals() {
    let f = Setup::start().await;
    let store = Store::create();
    store.install(&f);
    let bytes = b"pending bytes";
    let info = Blob::of(bytes);
    let pin=f.put("doc","input",json!({"data":info.reference(),"inspection":{"data":{"count":23},"blobs":[info.reference()]}})).await;
    assert!(f.worker.close_case(&f.case, "close", "done").await.is_err());
    let closed = f.http.close_case(&f.case, "close", "done").await.unwrap();
    let n = seq(&f).await;
    assert!(f.session.seal(&f.case, "seal").await.is_err());
    assert_eq!(seq(&f).await, n);
    assert_eq!(
        f.http
            .register_blob(&f.case, "register", bytes)
            .await
            .unwrap(),
        info
    );
    let path = store.blob(&f, &info);
    let n = seq(&f).await;
    fs::write(&path, b"different").unwrap();
    assert!(f.session.seal(&f.case, "seal").await.is_err());
    assert_eq!(seq(&f).await, n);
    fs::write(&path, bytes).unwrap();
    let sealed = f.session.seal(&f.case, "seal").await.unwrap();
    let cut = sealed["cut"].as_i64().unwrap();
    assert_eq!(cut, n + 1);
    assert_eq!(f.http.seal(&f.case, "seal").await.unwrap(), sealed);
    assert_eq!(
        f.session
            .close_case(&f.case, "close", "done")
            .await
            .unwrap(),
        closed
    );
    assert!(
        f.session
            .workflow(
                &f.case,
                "put-revision",
                "late",
                json!({"id":"doc","kind":"input","body":{}})
            )
            .await
            .is_err()
    );
    assert_eq!(f.read(&pin).await.body["data"], info.reference());
    let exported = f.http.export(&f.case, cut).await.unwrap();
    let dir = store.bundle();
    let public = dir.join("inspection");
    let manifest = inspect(&public, exported["public_digest"].as_str()).unwrap();
    assert_eq!(manifest.cut, cut);
    let private = dir.join("private/resume.bin");
    let ciphertext = fs::read(&private).unwrap();
    assert_eq!(f.session.export(&f.case, cut).await.unwrap(), exported);
    assert_eq!(fs::read(&private).unwrap(), ciphertext);
    f.http.verify_archive(&f.case, cut).await.unwrap();
    assert_eq!(seq(&f).await, cut);
    f.stop().await;
    assert_eq!(inspect(&public, None).unwrap(), manifest);
}

fn checks() -> Definition {
    Definition {
        name: "checks".into(),
        format: FORMATS[0].into(),
        source_id: "checks.toml".into(),
        source: include_str!("fixtures/definitions/checks.toml").into(),
    }
}
async fn two_runs(f: &Setup) -> (Value, Value) {
    let edition = f
        .http
        .publish_definition(&f.case, "publish", &checks())
        .await
        .unwrap();
    let pin = json!(edition);
    let plan = f
        .put("private-plan", "plan", json!({"formula_pins":[pin]}))
        .await;
    let args =
        json!({"definition":pin,"plan":plan,"target":"process","bindings":{"repo":"classified"}});
    let one = f.op("invoke-definition", args.clone()).await;
    let two = f.op("invoke-definition", args).await;
    assert_ne!(one["run"], two["run"]);
    assert_eq!(one["template"], two["template"]);
    let lint = &one["steps"]["lint"]["occurrence"];
    let grant = f.claim(lint).await;
    let mut pass = submission(lint, &grant, "passed");
    pass["submission"]["evidence"] =
        json!({"inspection":{"data":{"passed":true},"blobs":[]},"secret":"owner-key"});
    f.worker
        .workflow(&f.case, "complete", "first-finish", pass)
        .await
        .unwrap();
    let other = &two["steps"]["lint"]["occurrence"];
    let second = f.claim(other).await;
    f.complete(other, &second, "failed").await;
    let test = &one["steps"]["test"]["occurrence"];
    let pending = f.claim(test).await;
    (test.clone(), pending)
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_run_inventory_and_publication() {
    let mut f = Setup::start().await;
    let st = Store::create();
    st.install(&f);
    let (task, lease) = two_runs(&f).await;
    let head=f.put("private-note","input",json!({"inspection":{"data":{"signed":9007199254740993u64,"text":"雪 🦀 é"},"blobs":[]}})).await;
    let next = f
        .put(
            "private-note",
            "input",
            json!({"sensitive":"private-marker"}),
        )
        .await;
    assert!(
        f.session
            .workflow(
                &f.case,
                "tombstone",
                "bad",
                json!({"id":"private-note","expected_head":head["rev"]})
            )
            .await
            .is_err()
    );
    f.session
        .tombstone(
            &f.case,
            "remove",
            &serde_json::from_value(next.clone()).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        f.read(&head).await.body["inspection"]["data"]["signed"],
        9007199254740993u64
    );
    assert!(
        f.session
            .workflow(
                &f.case,
                "put-revision",
                "reuse",
                json!({"id":"private-note","kind":"input","body":{}})
            )
            .await
            .is_err()
    );
    f.session.close_case(&f.case, "drain", "end").await.unwrap();
    let done = submission(&task, &lease, "passed");
    let result = f
        .worker
        .workflow(&f.case, "complete", "finish", done.clone())
        .await
        .unwrap();
    assert_eq!(
        f.agent
            .workflow(&f.case, "complete", "finish", done.clone())
            .await
            .unwrap(),
        result
    );
    let sealed = f.session.seal(&f.case, "seal").await.unwrap();
    let cut = sealed["cut"].as_i64().unwrap();
    assert!(
        f.worker
            .workflow(&f.case, "complete", "finish", done)
            .await
            .is_err()
    );
    let inventory: Value = sqlx::query_scalar("SELECT bpim.history($1)")
        .bind(f.case.id.0.to_string())
        .fetch_one(&mut f.admin)
        .await
        .unwrap();
    let exports = tokio::join!(f.http.export(&f.case, cut), f.session.export(&f.case, cut));
    let entry = exports.0.unwrap();
    assert_eq!(exports.1.unwrap(), entry);
    let dir = st.bundle().join("inspection");
    let m = inspect(&dir, entry["public_digest"].as_str()).unwrap();
    let bytes = fs::read(dir.join("manifest.json")).unwrap();
    let raw = std::str::from_utf8(&bytes).unwrap();
    for secret in [
        "owner-key",
        "classified",
        "private-note",
        "private-marker",
        &f.case.id.0.to_string(),
        lease["token"].as_str().unwrap(),
    ] {
        assert!(!raw.contains(secret))
    }
    assert!(raw.contains("9007199254740993") && raw.contains("雪 🦀 é"));
    assert_eq!(
        m.revisions.len(),
        inventory["revisions"].as_array().unwrap().len()
    );
    assert_eq!(
        m.revisions
            .iter()
            .filter(|r| r.head && r.kind == "bpim/process-run")
            .count(),
        2
    );
    assert!(
        m.revisions
            .iter()
            .any(|r| r.kind == "bpim/evidence" && r.inspection.is_some())
    );
    f.session.verify_archive(&f.case, cut).await.unwrap();
    f.stop().await;
    let cmd = std::process::Command::new(env!("CARGO_BIN_EXE_bpim"))
        .arg("inspect")
        .arg(&dir)
        .arg("--expected-digest")
        .arg(entry["public_digest"].as_str().unwrap())
        .env_remove("BPIM_TOKEN")
        .env_remove("BPIM_DATABASE_URL")
        .output()
        .unwrap();
    assert!(cmd.status.success(), "{:?}", cmd.status);
    assert_eq!(
        serde_json::from_slice::<Value>(&cmd.stdout).unwrap(),
        json!(m)
    );
}

fn secure_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn physical_repair_before_and_after_seal_and_wrong_cut() {
    let mut f = Setup::start().await;
    let store = Store::create();
    store.install(&f);
    let data = b"controlled backup";
    let blob = f
        .session
        .register_blob(&f.case, "register", data)
        .await
        .unwrap();
    let path = store.blob(&f, &blob);
    let backup = store.path().join("backup");
    secure_file(&backup, data);
    let db = f.app.replace("bpim_app", "bpim_storage");
    let mut repair = Repair {
        case_id: f.case.id.0,
        scope_id: f.scope.0,
        cut: seq(&f).await,
        blob: blob.clone(),
    };
    let before = f.counts().await;
    fs::remove_file(&path).unwrap();
    assert!(
        repair
            .restore_blob(&f.app, store.path(), &backup)
            .await
            .is_err()
    );
    let mut wrong = repair.clone();
    wrong.scope_id = uuid::Uuid::new_v4();
    assert!(
        wrong
            .restore_blob(&db, store.path(), &backup)
            .await
            .is_err()
    );
    let wrong_path = store.path().join("wrong");
    secure_file(&wrong_path, b"other");
    assert!(
        repair
            .restore_blob(&db, store.path(), &wrong_path)
            .await
            .is_err()
    );
    let link = store.path().join("link");
    symlink(&backup, &link).unwrap();
    assert!(repair.restore_blob(&db, store.path(), &link).await.is_err());
    fs::set_permissions(&backup, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(
        repair
            .restore_blob(&db, store.path(), &backup)
            .await
            .is_err()
    );
    fs::set_permissions(&backup, fs::Permissions::from_mode(0o600)).unwrap();
    repair
        .restore_blob(&db, store.path(), &backup)
        .await
        .unwrap();
    assert_eq!(fs::read(&path).unwrap(), data);
    assert_eq!(f.counts().await, before);
    f.session
        .close_case(&f.case, "close", "complete")
        .await
        .unwrap();
    let s = f.session.seal(&f.case, "seal").await.unwrap();
    let n = s["cut"].as_i64().unwrap();
    let original = f.session.export(&f.case, n).await.unwrap();
    let after = f.counts().await;
    fs::write(&path, b"wrong").unwrap();
    assert!(f.session.verify_archive(&f.case, n).await.is_err());
    assert!(
        repair
            .restore_blob(&db, store.path(), &backup)
            .await
            .is_err()
    );
    assert_eq!(fs::read(&path).unwrap(), b"wrong");
    repair.cut = n;
    fs::remove_file(&path).unwrap();
    symlink(&backup, &path).unwrap();
    assert!(
        repair
            .restore_blob(&db, store.path(), &backup)
            .await
            .is_err()
    );
    assert!(path.is_symlink());
    fs::remove_file(&path).unwrap();
    repair
        .restore_blob(&db, store.path(), &backup)
        .await
        .unwrap();
    assert_eq!(f.http.export(&f.case, n).await.unwrap(), original);
    assert_eq!(f.counts().await, after);
    let audit: Vec<String> =
        sqlx::query_scalar("SELECT outcome FROM bpim.repairs WHERE case_id=$1 ORDER BY recorded")
            .bind(f.case.id.0.to_string())
            .fetch_all(&mut f.admin)
            .await
            .unwrap();
    assert_eq!(audit.iter().filter(|v| *v == "restored").count(), 2);
    assert!(audit.iter().any(|v| v == "refused"));
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authorized_inventory_recovery_after_publish_before_catalog() {
    let mut f = Setup::start().await;
    let st = Store::create();
    st.install(&f);
    let bytes = b"ok
";
    let blob = f
        .http
        .register_blob(&f.case, "binary", bytes)
        .await
        .unwrap();
    f.put(
        "release-note",
        "input",
        json!({"inspection":{"data":{"ok":true},"blobs":[blob.reference()]}}),
    )
    .await;
    f.session
        .close_case(&f.case, "close", "finished")
        .await
        .unwrap();
    let s = f.session.seal(&f.case, "seal").await.unwrap();
    let n = s["cut"].as_i64().unwrap();
    assert!(f.session.export(&f.case, n + 1).await.is_err());
    assert!(f.worker.export(&f.case, n).await.is_err());
    let fault = "CREATE FUNCTION public.fail_catalog() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'catalog fault'; END $$;CREATE TRIGGER fail_catalog BEFORE INSERT ON bpim.catalog FOR EACH ROW EXECUTE FUNCTION public.fail_catalog()";
    sqlx::raw_sql(fault).execute(&mut f.admin).await.unwrap();
    assert!(f.http.export(&f.case, n).await.is_err());
    let bundle = st.bundle();
    let private = bundle.join("private/resume.bin");
    let original = fs::read(&private).unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM bpim.catalog")
            .fetch_one(&mut f.admin)
            .await
            .unwrap(),
        0
    );
    sqlx::query("DROP TRIGGER fail_catalog ON bpim.catalog")
        .execute(&mut f.admin)
        .await
        .unwrap();
    let provider = Provider::connect(Setup::config(&f.app, &f.base))
        .await
        .unwrap();
    provider.enable_archive(st.storage()).unwrap();
    let owner = provider.authenticate("owner-key").unwrap();
    let (a, b) = tokio::join!(owner.export(&f.case, n), f.http.export(&f.case, n));
    let value = a.unwrap();
    assert_eq!(b.unwrap(), value);
    assert_eq!(fs::read(&private).unwrap(), original);
    let (check, again) = tokio::join!(
        owner.verify_archive(&f.case, n),
        f.http.verify_archive(&f.case, n)
    );
    assert_eq!(check.unwrap(), again.unwrap());
    let mut changed = original.clone();
    changed[0] ^= 1;
    fs::write(&private, &changed).unwrap();
    assert!(owner.export(&f.case, n).await.is_err());
    assert_eq!(fs::read(&private).unwrap(), changed);
    fs::write(&private, &original).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(owner.verify_archive(&f.case, n).await.is_err());
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
    let key = st.path().join("key");
    secure_file(&key, &[9u8; 32]);
    let other = Provider::connect(Setup::config(&f.app, &f.base))
        .await
        .unwrap();
    other.enable_archive(st.storage()).unwrap();
    assert!(
        other
            .authenticate("owner-key")
            .unwrap()
            .verify_archive(&f.case, n)
            .await
            .is_err()
    );
    other.close().await;
    sqlx::query("UPDATE bpim.catalog SET entry=jsonb_set(entry,'{public_bytes}','5')")
        .execute(&mut f.admin)
        .await
        .unwrap();
    assert!(owner.verify_archive(&f.case, n).await.is_err());
    assert!(owner.export(&f.case, n).await.is_err());
    assert_eq!(fs::read(&private).unwrap(), original);
    assert_eq!(seq(&f).await, n);
    let dir = bundle.join("inspection");
    let expected = value["public_digest"].as_str();
    provider.close().await;
    f.stop().await;
    let m = inspect(&dir, expected).unwrap();
    assert_eq!(m.cut, n);
    let member = dir.join(format!("blob-{}.bin", blob.digest));
    let manifest = dir.join("manifest.json");
    let raw = fs::read(&manifest).unwrap();
    for d in ["X", &"0".repeat(64), &"A".repeat(64)] {
        assert!(inspect(&dir, Some(d)).is_err())
    }
    let extra = dir.join("undeclared");
    fs::write(&extra, []).unwrap();
    assert!(inspect(&dir, None).is_err());
    fs::remove_file(&extra).unwrap();
    fs::remove_file(&member).unwrap();
    assert!(inspect(&dir, None).is_err());
    symlink(&manifest, &member).unwrap();
    assert!(inspect(&dir, None).is_err());
    fs::remove_file(&member).unwrap();
    fs::write(
        &member, b"no
",
    )
    .unwrap();
    assert!(inspect(&dir, None).is_err());
    fs::write(&member, bytes).unwrap();
    let alias = st.path().join("alias");
    symlink(&dir, &alias).unwrap();
    assert!(inspect(&alias, None).is_err());
    for invalid in [
        b"{}".to_vec(),
        b"{\"cut\":1,\"cut\":2}".to_vec(),
        [raw.clone(), vec![10]].concat(),
    ] {
        fs::write(&manifest, invalid).unwrap();
        assert!(inspect(&dir, None).is_err());
    }
    let original: Value = serde_json::from_slice(&raw).unwrap();
    for (ptr, change) in [
        ("/revisions/0/pin/id", json!(0)),
        ("/revisions/0/head", json!(false)),
        ("/frames/0/changes/0/rev", json!(999)),
        ("/frames/1/previous", json!("0".repeat(64))),
        ("/released/0/digest", json!("../key")),
        ("/revisions/0/links", json!([{"id":99,"rev":1}])),
    ] {
        let mut invalid = original.clone();
        *invalid.pointer_mut(ptr).unwrap() = change;
        let bytes = serde_json::to_vec(&invalid).unwrap();
        fs::write(&manifest, bytes).unwrap();
        assert!(inspect(&dir, None).is_err(), "{ptr}");
    }
    fs::write(&manifest, &raw).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&manifest)
        .unwrap()
        .set_len((MAX_PROFILE + 1) as u64)
        .unwrap();
    assert!(inspect(&dir, None).is_err());
}

async fn wait_on_case(db: &mut sqlx::PgConnection) {
    tokio::time::timeout(std::time::Duration::from_secs(6),async{
 loop{let wait:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%lock_case%' AND cardinality(pg_blocking_pids(pid))>0)").fetch_one(&mut *db).await.unwrap();
 if wait {return}tokio::task::yield_now().await;}
 }).await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_append_and_seal_both_orders_rollback_and_sql_fences() {
    let mut f = Setup::start().await;
    let st = Store::create();
    st.install(&f);
    let plan = f.put("private-plan", "plan", json!({})).await;
    let occurrence = f.create("work", &plan).await;
    let candidate = f.claim(&occurrence).await;
    let mut stale = f.case.clone();
    stale.generation += 1;
    assert!(
        f.session
            .close_case(&stale, "bad-gen", "failed")
            .await
            .is_err()
    );
    assert!(
        f.session
            .workflow(
                &f.case,
                "close",
                "wrong-scope",
                json!({"scope_id":uuid::Uuid::new_v4(),"decision":"finished"})
            )
            .await
            .is_err()
    );
    let pin = f.put("disposable", "input", json!({"old":true})).await;
    let close = f
        .session
        .close_case(&f.case, "close", "finished")
        .await
        .unwrap();
    assert!(
        f.session
            .close_case(&f.case, "close", "changed")
            .await
            .is_err()
    );
    assert!(f.worker.candidates().await.unwrap().is_empty());
    let args = json!({"id":"disposable","kind":"input","body":{"new":true}});
    let mut app = sqlx::PgConnection::connect(&f.app).await.unwrap();
    for cmd in [
        "UPDATE bpim.cases SET state='active'",
        "DELETE FROM bpim.journal",
        "DELETE FROM bpim.leases",
        "DELETE FROM bpim.blobs",
        "UPDATE bpim.current_resource SET rev=rev",
        "INSERT INTO bpim.journal DEFAULT VALUES",
        "SELECT * FROM bpim.receipts",
        "SELECT bpim.append_frame('x','{}')",
        "SELECT bpim.apply_work('x',1,'x','x','x','{}','{}','[]')",
        "UPDATE bpim.revisions SET body='{}'",
        "DELETE FROM bpim.cuts",
        "DELETE FROM bpim.catalog",
        "DELETE FROM bpim.repairs",
    ] {
        assert!(sqlx::query(cmd).execute(&mut app).await.is_err(), "{cmd}");
    }
    let n = seq(&f).await;
    let trigger = "CREATE FUNCTION public.pause_cut() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN PERFORM pg_advisory_xact_lock(44556);RETURN NEW;END$$;CREATE TRIGGER hold BEFORE INSERT ON bpim.cuts FOR EACH ROW EXECUTE FUNCTION public.pause_cut()";
    sqlx::raw_sql(trigger).execute(&mut f.admin).await.unwrap();
    let mut holder = sqlx::PgConnection::connect(&f.app).await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(44556)")
        .execute(&mut holder)
        .await
        .unwrap();
    let (published, late, ()) = tokio::join!(
        f.session.seal(&f.case, "seal"),
        async {
            tokio::time::timeout(std::time::Duration::from_secs(5),async{loop{if sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE wait_event='advisory' AND query LIKE '%finalize%')").fetch_one(&mut f.admin).await.unwrap(){break}tokio::task::yield_now().await;}}).await.unwrap();
            f.http
                .workflow(&f.case, "put-revision", "late", args.clone())
                .await
        },
        async {
            let mut db = sqlx::PgConnection::connect(&f.app).await.unwrap();
            wait_on_case(&mut db).await;
            sqlx::query("SELECT pg_advisory_unlock(44556)")
                .execute(&mut holder)
                .await
                .unwrap();
        }
    );
    let s = published.unwrap();
    assert_eq!(s["cut"], n + 1);
    assert!(late.is_err());
    assert_eq!(f.head("disposable").await.id.rev.to_string(), pin["rev"]);
    assert!(
        f.worker
            .workflow(
                &f.case,
                "complete",
                "uncommitted",
                submission(&occurrence, &candidate, "passed")
            )
            .await
            .is_err()
    );
    assert_eq!(
        f.http
            .close_case(&f.case, "close", "finished")
            .await
            .unwrap(),
        close
    );
    let mut owner = sqlx::PgConnection::connect(&f.app).await.unwrap();
    for op in [
        "put-revision",
        "direct-revision",
        "complete",
        "grant-worker",
        "register-blob",
        "claim",
        "seal",
    ] {
        assert!(
            sqlx::query("SELECT bpim.commit_work($1,1,'owner',$2,'arbitrary','{}','{}','[]')")
                .bind(f.case.id.0.to_string())
                .bind(op)
                .execute(&mut owner)
                .await
                .is_err()
        );
    }
    assert_eq!(seq(&f).await, n + 1);
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drain_writers_before_seal_and_fault_roll_back() {
    let mut f = Setup::start().await;
    let store = Store::create();
    store.install(&f);
    let plan = f.put("plan", "plan", json!({})).await;
    let task = f.create("unit", &plan).await;
    let grant = f.claim(&task).await;
    let done = submission(&task, &grant, "passed");
    f.http
        .close_case(&f.case, "close", "finished")
        .await
        .unwrap();
    let n = seq(&f).await;
    let trigger = "CREATE FUNCTION public.pause_input() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.kind='bpim/input' THEN PERFORM pg_advisory_xact_lock(44557); END IF; RETURN NEW;END$$;CREATE TRIGGER hold_input BEFORE INSERT ON bpim.revisions FOR EACH ROW EXECUTE FUNCTION public.pause_input()";
    sqlx::raw_sql(trigger).execute(&mut f.admin).await.unwrap();
    let mut holder = sqlx::PgConnection::connect(&f.app).await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(44557)")
        .execute(&mut holder)
        .await
        .unwrap();
    let input = json!({"id":"late-data","kind":"input","body":{"value":"last"}});
    let (writer, sealer, ()) = tokio::join!(
        f.session.workflow(&f.case, "put-revision", "last", input),
        async {
            tokio::time::timeout(std::time::Duration::from_secs(6),async{loop{if sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE wait_event='advisory' AND query LIKE '%commit_work%')").fetch_one(&mut f.admin).await.unwrap(){break}tokio::task::yield_now().await;}}).await.unwrap();
            f.http.seal(&f.case, "seal").await
        },
        async {
            let mut db = sqlx::PgConnection::connect(&f.app).await.unwrap();
            wait_on_case(&mut db).await;
            sqlx::query("SELECT pg_advisory_unlock(44557)")
                .execute(&mut holder)
                .await
                .unwrap();
        }
    );
    let pin = writer.unwrap();
    assert_eq!(sealer.unwrap()["cut"], n + 2);
    assert_eq!(f.read(&pin).await.body["value"], "last");
    assert!(
        f.worker
            .workflow(&f.case, "complete", "late", done)
            .await
            .is_err()
    );
    f.stop().await;
}

async fn seal_ready(f: &Setup) -> i64 {
    f.session
        .close_case(&f.case, "close", "complete")
        .await
        .unwrap();
    f.session.seal(&f.case, "seal").await.unwrap()["cut"]
        .as_i64()
        .unwrap()
}
async fn row_for(f: &mut Setup) -> Entry {
    let v: Value = sqlx::query_scalar("SELECT entry FROM bpim.catalog WHERE case_id=$1")
        .bind(f.case.id.0.to_string())
        .fetch_one(&mut f.admin)
        .await
        .unwrap();
    serde_json::from_value(v).unwrap()
}
#[tokio::test]
async fn resume_and_independent_same_digest_under_shutdown() {
    let mut f = Setup::start().await;
    let store = Store::create();
    store.install(&f);
    let other = f
        .session
        .provision(bpim::Provision {
            key: "independent".into(),
            title: "second generation".into(),
        })
        .await
        .unwrap();
    let _ = two_runs(&f).await;
    let payload = b"private attachment";
    let info = Blob::of(payload);
    let marker = info.reference();
    f.put("local", "input", json!({"proof":marker})).await;
    f.session
        .register_blob(&other, "same", payload)
        .await
        .unwrap();
    f.session
        .close_case(&f.case, "close", "done")
        .await
        .unwrap();
    let before = seq(&f).await;
    assert!(f.http.seal(&f.case, "missing").await.is_err());
    assert_eq!(seq(&f).await, before);
    f.http
        .register_blob(&f.case, "late", payload)
        .await
        .unwrap();
    let sealed = f.session.seal(&f.case, "seal").await.unwrap();
    let n = sealed["cut"].as_i64().unwrap();
    let (export_a, seal_b) = tokio::join!(f.http.export(&f.case, n), async {
        f.session.close_case(&other, "close", "done").await.unwrap();
        f.session.seal(&other, "seal").await.unwrap()
    });
    let exported = export_a.unwrap();
    let second = f
        .session
        .export(&other, seal_b["cut"].as_i64().unwrap())
        .await
        .unwrap();
    assert_ne!(exported["handle"], second["handle"]);
    let entry = row_for(&mut f).await;
    let source: Value = sqlx::query_scalar("SELECT bpim.history($1)")
        .bind(f.case.id.0.to_string())
        .fetch_one(&mut f.admin)
        .await
        .unwrap();
    let key = store.path().join("key");
    let bundle = store.path().join("bundles").join(&entry.locator);
    let other_bundle = store
        .path()
        .join("bundles")
        .read_dir()
        .unwrap()
        .find_map(|m| {
            let p = m.unwrap().path();
            (p != bundle).then_some(p)
        })
        .unwrap();
    let scope = other
        .address
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap();
    let duplicate = store.path().join("blobs").join(scope).join(&info.digest);
    fs::remove_file(&duplicate).unwrap();
    f.http.verify_archive(&f.case, n).await.unwrap();
    assert!(
        f.session
            .verify_archive(&other, seal_b["cut"].as_i64().unwrap())
            .await
            .is_err()
    );
    f.stop().await;
    let independent = read_resume(&bundle, &key, &entry).unwrap();
    assert_eq!(independent.inventory, source);
    assert_eq!(independent.files[&info.digest], payload);
    assert_eq!(independent.manifest.released.len(), 0);
    assert!(read_resume(&other_bundle, &key, &entry).is_err());
    let mut altered = entry.clone();
    altered.cut.seq += 1;
    assert!(read_resume(&bundle, &key, &altered).is_err());
    let wrong = store.path().join("wrong");
    secure_file(&wrong, &[4; 32]);
    assert!(read_resume(&bundle, &wrong, &entry).is_err());
    let file = bundle.join("private/resume.bin");
    // The storage authority can construct authenticated bytes. Re-encrypt a
    // deliberately invalid alias map with valid framing, a fresh nonce and
    // matching catalog pins to exercise semantic validation after decryption.
    {
        use ring::aead;
        use sha2::{Digest, Sha256};
        let original = fs::read(&file).unwrap();
        let mut copy = original.clone();
        let aad = serde_json::to_vec(&json!([
            "bpim.resume/1",
            entry.handle,
            entry.cut,
            entry.public_digest
        ]))
        .unwrap();
        let aead = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &fs::read(&key).unwrap()).unwrap(),
        );
        let end = copy.len() - 12;
        let (cipher, nonce) = copy.split_at_mut(end);
        let plaintext = aead
            .open_in_place(
                aead::Nonce::try_assume_unique_for_key(nonce).unwrap(),
                aead::Aad::from(&aad),
                cipher,
            )
            .unwrap();
        let size = u64::from_be_bytes(plaintext[0..8].try_into().unwrap()) as usize;
        let mut metadata: Value = serde_json::from_slice(&plaintext[8..8 + size]).unwrap();
        let orig = metadata["aliases"][0].clone();
        metadata["aliases"][1] = orig;
        let encoded = serde_json::to_vec(&metadata).unwrap();
        let mut malformed = (encoded.len() as u64).to_be_bytes().to_vec();
        malformed.extend_from_slice(&encoded);
        malformed.extend_from_slice(&plaintext[8 + size..]);
        let mut forged = entry.clone();
        forged.cut.source_digest = format!("{:x}", Sha256::digest(&malformed));
        let nonce = [13; 12];
        let aad = serde_json::to_vec(&json!([
            "bpim.resume/1",
            forged.handle,
            forged.cut,
            forged.public_digest
        ]))
        .unwrap();
        aead.seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(&aad),
            &mut malformed,
        )
        .unwrap();
        malformed.extend_from_slice(&nonce);
        forged.private_digest = format!("{:x}", Sha256::digest(&malformed));
        forged.private_bytes = malformed.len();
        fs::write(&file, malformed).unwrap();
        assert!(read_resume(&bundle, &key, &forged).is_err());
        fs::write(&file, original).unwrap();
        assert_eq!(
            read_resume(&bundle, &key, &entry).unwrap().inventory,
            independent.inventory
        );
    }
    let mut bytes = fs::read(&file).unwrap();
    bytes[1] ^= 1;
    fs::write(&file, &bytes).unwrap();
    altered = entry.clone();
    use sha2::{Digest, Sha256};
    altered.private_digest = format!("{:x}", Sha256::digest(&bytes));
    assert!(read_resume(&bundle, &key, &altered).is_err());
    assert!(inspect(&bundle.join("inspection"), None).is_ok());
}

#[tokio::test]
async fn scope_length_strict_ingress_and_profile_bounds() {
    let mut f = Setup::start().await;
    let st = Store::create();
    st.install(&f);
    let data = b"pending";
    let info = Blob::of(data);
    let mut pin = info.reference();
    pin["$blob"]["length"] = json!(info.length + 1);
    f.put("pending-proof", "input", json!({"data":pin})).await;
    let n = seq(&f).await;
    for (i, change) in [
        json!({"length":true}),
        json!({"length":0}),
        json!({"base64":"!!"}),
        json!({"digest":info.digest.to_uppercase()}),
        json!({"base64":"aA==\n"}),
        json!({"extra":1}),
        json!({"digest":"../other"}),
        json!({"digest":"0".repeat(64)}),
    ]
    .iter()
    .enumerate()
    {
        use base64::Engine;
        let mut args = json!({"length":info.length,"digest":info.digest,"base64":base64::engine::general_purpose::STANDARD.encode(data)});
        args.as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        assert!(
            f.http
                .workflow(&f.case, "register-blob", &format!("bad-{i}"), args)
                .await
                .is_err()
        );
    }
    assert_eq!(seq(&f).await, n);
    assert!(!st.blob(&f, &info).exists());
    assert!(
        f.worker
            .register_blob(&f.case, "denied", data)
            .await
            .is_err()
    );
    f.http
        .register_blob(&f.case, "pending", data)
        .await
        .unwrap();
    assert!(
        f.session
            .register_blob(&f.case, "pending", b"changed")
            .await
            .is_err()
    );
    let wire = format!(
        "{}/bpim/v1/casefiles/{}/workflow/register-blob",
        f.base, f.case.id.0
    );
    let err = reqwest::Client::new()
        .post(wire)
        .bearer_auth("owner-key")
        .body(vec![b' '; 6 * 1024 * 1024 + 1])
        .send()
        .await
        .unwrap();
    assert_eq!(err.status(), 413);
    assert!(
        f.session
            .register_blob(&f.case, "big", &vec![1; MAX_BLOB + 1])
            .await
            .is_err()
    );
    f.http
        .register_blob(&f.case, "max", &vec![3; MAX_BLOB])
        .await
        .unwrap();
    f.session
        .close_case(&f.case, "close", "done")
        .await
        .unwrap();
    let before = f.counts().await;
    let n = seq(&f).await;
    assert!(f.session.seal(&f.case, "seal").await.is_err());
    assert_eq!(f.counts().await, before);
    assert_eq!(seq(&f).await, n);
    f.stop().await;
}

#[tokio::test]
async fn failed_registration_or_profile_limit_does_not_change_cut() {
    let mut f = Setup::start().await;
    let st = Store::create();
    st.install(&f);
    let bytes = b"insert aborted";
    let info = Blob::of(bytes);
    let pin = info.reference();
    f.put("pending", "input", json!({"proof":pin})).await;
    sqlx::raw_sql("CREATE FUNCTION public.abort_registration() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'reject';END$$;CREATE TRIGGER abort_register BEFORE INSERT ON bpim.blobs FOR EACH ROW EXECUTE FUNCTION public.abort_registration()").execute(&mut f.admin).await.unwrap();
    let num = seq(&f).await;
    assert!(
        f.session
            .register_blob(&f.case, "register", bytes)
            .await
            .is_err()
    );
    assert_eq!(seq(&f).await, num);
    assert_eq!(fs::read(st.blob(&f, &info)).unwrap(), bytes);
    sqlx::query("DROP TRIGGER abort_register ON bpim.blobs")
        .execute(&mut f.admin)
        .await
        .unwrap();
    f.session
        .close_case(&f.case, "close", "done")
        .await
        .unwrap();
    assert!(f.session.seal(&f.case, "seal").await.is_err());
    let (a, b) = tokio::join!(
        f.session.register_blob(&f.case, "register", bytes),
        f.http.register_blob(&f.case, "register", bytes)
    );
    assert_eq!(a.unwrap(), b.unwrap());
    assert_eq!(seq(&f).await, num + 2);
    for i in 0..16 {
        f.session
            .register_blob(&f.case, &format!("part-{i}"), &vec![i; MAX_BLOB])
            .await
            .unwrap();
    }
    let count = seq(&f).await;
    assert!(matches!(
        f.session.seal(&f.case, "seal").await,
        Err(bpim::Error::Guard("package-limit"))
    ));
    assert_eq!(seq(&f).await, count);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM bpim.cuts")
            .fetch_one(&mut f.admin)
            .await
            .unwrap(),
        0
    );
    f.stop().await;
}

#[tokio::test]
async fn explicit_release_rejects_secrets_in_keys_values_and_binary_members() {
    let f = Setup::start().await;
    let store = Store::create();
    store.install(&f);
    let secret = b"file prefix owner-key end";
    let blob = f
        .session
        .register_blob(&f.case, "member", secret)
        .await
        .unwrap();
    f.put(
        "publishable",
        "input",
        json!({"inspection":{"data":{"ok":true},"blobs":[blob.reference()]}}),
    )
    .await;
    let n = seal_ready(&f).await;
    assert!(f.session.export(&f.case, n).await.is_err());
    assert!(!store.path().join("bundles").exists());
    let other = f
        .session
        .provision(bpim::Provision {
            key: "other".into(),
            title: "second".into(),
        })
        .await
        .unwrap();
    f.session.workflow(&other,"put-revision","unsafe",json!({"id":"sensitive","kind":"input","body":{"inspection":{"data":{"owner-key":"private"},"blobs":[]}}})).await.unwrap();
    f.session.close_case(&other, "close", "done").await.unwrap();
    let sealed = f.session.seal(&other, "seal").await.unwrap();
    assert!(
        f.session
            .export(&other, sealed["cut"].as_i64().unwrap())
            .await
            .is_err()
    );
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn draining_preserves_pins_and_honors_only_admitted_completions() {
    let mut f = Setup::start().await;
    let store = Store::create();
    store.install(&f);
    let plan = f.put("root-plan", "plan", json!({})).await;
    let occ = f.create("finding", &plan).await;
    let grant = f.claim(&occ).await;
    let claim_key: String =
        sqlx::query_scalar("SELECT key FROM bpim.receipts WHERE case_id=$1 AND operation='claim'")
            .bind(f.case.id.0.to_string())
            .fetch_one(&mut f.admin)
            .await
            .unwrap();
    let close = f
        .session
        .close_case(&f.case, "close-owner", "resolved")
        .await
        .unwrap();
    let mut request = submission(&occ, &grant, "passed");
    request["submission"]["amendment"] = json!({"title":"extra"});
    let before = seq(&f).await;
    assert!(
        f.worker
            .workflow(&f.case, "complete", "changed", request)
            .await
            .is_err()
    );
    assert!(
        f.worker
            .workflow(&f.case, "release", "release", lease(&occ, &grant))
            .await
            .is_err()
    );
    assert!(
        f.session
            .workflow(
                &f.case,
                "grant-worker",
                "extra",
                json!({"worker":"reviewer"})
            )
            .await
            .is_err()
    );
    assert!(
        f.session
            .workflow(
                &f.case,
                "create-occurrence",
                "extra",
                json!({"id":"new-item","plan":plan,"inputs":[],"guidance":[]})
            )
            .await
            .is_err()
    );
    assert_eq!(seq(&f).await, before);
    let answer = submission(&occ, &grant, "passed");
    let first = f
        .agent
        .workflow(&f.case, "complete", "final", answer.clone())
        .await
        .unwrap();
    assert_eq!(
        f.worker
            .workflow(&f.case, "complete", "final", answer.clone())
            .await
            .unwrap(),
        first
    );
    let n = seq(&f).await;
    let fail = "CREATE FUNCTION public.drop_seal() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'forced';END$$;CREATE TRIGGER reject_cut BEFORE INSERT ON bpim.cuts FOR EACH ROW EXECUTE FUNCTION public.drop_seal()";
    sqlx::raw_sql(fail).execute(&mut f.admin).await.unwrap();
    let stats = f.counts().await;
    assert!(f.session.seal(&f.case, "cut").await.is_err());
    assert_eq!(seq(&f).await, n);
    assert_eq!(f.counts().await, stats);
    assert_eq!(f.session.open(&f.case.id).await.unwrap().state, "closed");
    sqlx::query("DROP TRIGGER reject_cut ON bpim.cuts")
        .execute(&mut f.admin)
        .await
        .unwrap();
    let (a, b) = tokio::join!(f.http.seal(&f.case, "cut"), f.session.seal(&f.case, "cut"));
    let cut = a.unwrap();
    assert_eq!(cut, b.unwrap());
    assert_eq!(cut["cut"], n + 1);
    assert_eq!(
        f.http
            .close_case(&f.case, "close-owner", "resolved")
            .await
            .unwrap(),
        close
    );
    assert!(
        f.worker
            .workflow(&f.case, "complete", "final", answer)
            .await
            .is_err()
    );
    assert!(
        f.worker
            .workflow(
                &f.case,
                "claim",
                &claim_key,
                json!({"occurrence":occ,"duration_seconds":60})
            )
            .await
            .is_err()
    );
    let mut app = sqlx::PgConnection::connect(&f.app).await.unwrap();
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM bpim.receipt($1,1,'worker','claim',$2,NULL)")
            .bind(f.case.id.0.to_string())
            .bind(&claim_key)
            .fetch_one(&mut app)
            .await
            .unwrap();
    assert_eq!(rows, 0);
    assert_eq!(seq(&f).await, n + 1);
    f.http.export(&f.case, n + 1).await.unwrap();
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn seal_is_a_fresh_snapshot_after_blob_commit_and_registration_after_cut_is_fenced() {
    let mut f = Setup::start().await;
    let store = Store::create();
    store.install(&f);
    let data = b"reader must wait on owner";
    let info = Blob::of(data);
    f.put("ref", "input", json!({"pending":info.reference()}))
        .await;
    let other = f
        .session
        .provision(bpim::Provision {
            key: "separate".into(),
            title: "separate".into(),
        })
        .await
        .unwrap();
    f.session
        .close_case(&f.case, "finish", "done")
        .await
        .unwrap();
    let c = seq(&f).await;
    let trigger = "CREATE FUNCTION public.hold_bytes() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN PERFORM pg_advisory_xact_lock(44131); RETURN NEW; END$$;CREATE TRIGGER hold_install BEFORE INSERT ON bpim.blobs FOR EACH ROW EXECUTE FUNCTION public.hold_bytes()";
    sqlx::raw_sql(trigger).execute(&mut f.admin).await.unwrap();
    let mut holder = sqlx::PgConnection::connect(&f.app).await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(44131)")
        .execute(&mut holder)
        .await
        .unwrap();
    let mut observer = sqlx::PgConnection::connect(&f.app).await.unwrap();
    let mut watch = sqlx::PgConnection::connect(&f.app).await.unwrap();
    let (registered, seal, ()) = tokio::join!(
        f.http.register_blob(&f.case, "install", data),
        async {
            tokio::time::timeout(std::time::Duration::from_secs(6),async{loop{if sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE wait_event='advisory' AND query LIKE '%commit_work%')").fetch_one(&mut watch).await.unwrap(){break}tokio::task::yield_now().await;}}).await.unwrap();
            assert_eq!(fs::read(store.blob(&f, &info)).unwrap(), data);
            assert_eq!(
                sqlx::query_scalar::<_, i64>("SELECT count(*) FROM bpim.blobs")
                    .fetch_one(&mut watch)
                    .await
                    .unwrap(),
                0
            );
            f.session.seal(&f.case, "cut").await
        },
        async {
            wait_on_case(&mut observer).await;
            let unrelated = f.session.workflow(
                &other,
                "put-revision",
                "different",
                json!({"kind":"input","id":"companion","body":{"ok":true}}),
            );
            tokio::time::timeout(std::time::Duration::from_secs(2), unrelated)
                .await
                .unwrap()
                .unwrap();
            sqlx::query("SELECT pg_advisory_unlock(44131)")
                .execute(&mut holder)
                .await
                .unwrap();
        }
    );
    assert_eq!(registered.unwrap(), info);
    assert_eq!(seal.unwrap()["cut"], c + 2);
    let late = Blob::of(b"late");
    assert!(
        f.http
            .register_blob(&f.case, "late", b"late")
            .await
            .is_err()
    );
    assert!(!store.blob(&f, &late).exists());
    assert_eq!(seq(&f).await, c + 2);
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unfinished_stage_serializes_verification_and_checks_live_inventory() {
    use sha2::{Digest, Sha256};
    let mut f = Setup::start().await;
    let store = Store::create();
    store.install(&f);
    let raw = r#"{"tiny":0.000000000000000000004321987654321,"large":90071992547409938888888888,"name":"résumé 🐋"}"#;
    let value: Value = serde_json::from_str(raw).unwrap();
    f.put(
        "eligible-content",
        "input",
        json!({"inspection":{"data":value,"blobs":[]}}),
    )
    .await;
    let n = seal_ready(&f).await;
    let cut: String = sqlx::query_scalar("SELECT digest FROM bpim.cuts WHERE case_id=$1")
        .bind(f.case.id.0.to_string())
        .fetch_one(&mut f.admin)
        .await
        .unwrap();
    let id = format!(
        "{:x}",
        Sha256::digest(
            serde_json::to_vec(&json!([
                "bpim.cut/1",
                f.case.id.0,
                f.scope.0,
                f.case.generation,
                cut
            ]))
            .unwrap()
        )
    );
    let name = format!(
        "{:x}",
        Sha256::digest(format!("bpim.native/1:{id}").as_bytes())
    );
    let parent = store.path().join("bundles");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    let pending = parent.join(format!(".stage-{name}"));
    let final_path = parent.join(&name);
    let key = store.path().join("key");
    let original = fs::read(&key).unwrap();
    symlink(store.path(), &pending).unwrap();
    assert!(f.http.export(&f.case, n).await.is_err());
    assert!(pending.is_symlink());
    assert_eq!(fs::read(&key).unwrap(), original);
    fs::remove_file(&pending).unwrap();
    fs::create_dir(&pending).unwrap();
    fs::set_permissions(&pending, fs::Permissions::from_mode(0o700)).unwrap();
    let secret = pending.join("private");
    fs::create_dir(&secret).unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o700)).unwrap();
    secure_file(&secret.join("unfinished"), b"unfinished");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(f.session.export(&f.case, n).await.is_err());
    assert!(!final_path.exists());
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let other = f
        .session
        .provision(bpim::Provision {
            key: "separate-instance".into(),
            title: "work proceeds".into(),
        })
        .await
        .unwrap();
    let committed = seq(&f).await;
    for (text, changed) in [("changed 🐋", true), ("résumé 🐋", false)] {
        sqlx::query("UPDATE bpim.revisions SET body=jsonb_set(body,'{inspection,data,name}',to_jsonb($2::text)) WHERE scope=$1 AND id='eligible-content'").bind(f.scope.0.to_string()).bind(text).execute(&mut f.admin).await.unwrap();
        if changed {
            assert!(f.session.export(&f.case, n).await.is_err());
            assert!(!final_path.exists());
        }
    }
    let trigger = "CREATE FUNCTION public.pause_registration() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN PERFORM pg_advisory_xact_lock(44558); RETURN NEW;END$$;CREATE TRIGGER pause_commit BEFORE INSERT ON bpim.catalog FOR EACH ROW EXECUTE FUNCTION public.pause_registration()";
    sqlx::raw_sql(trigger).execute(&mut f.admin).await.unwrap();
    let mut lock = sqlx::PgConnection::connect(&f.app).await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(44558)")
        .execute(&mut lock)
        .await
        .unwrap();
    let mut observer = sqlx::PgConnection::connect(&f.app).await.unwrap();
    let (ready, check, ()) = tokio::join!(
        f.session.export(&f.case, n),
        async {
            tokio::time::timeout(std::time::Duration::from_secs(6),async{loop{if sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE wait_event='advisory' AND query LIKE '%finalize%')").fetch_one(&mut f.admin).await.unwrap(){break}tokio::task::yield_now().await;}}).await.unwrap();
            assert!(final_path.exists());
            assert!(!pending.exists());
            assert_eq!(
                sqlx::query_scalar::<_, i64>("SELECT count(*) FROM bpim.catalog")
                    .fetch_one(&mut f.admin)
                    .await
                    .unwrap(),
                0
            );
            f.http.verify_archive(&f.case, n).await
        },
        async {
            wait_on_case(&mut observer).await;
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                f.session.close_case(&other, "close", "independent"),
            )
            .await
            .unwrap()
            .unwrap();
            sqlx::query("SELECT pg_advisory_unlock(44558)")
                .execute(&mut lock)
                .await
                .unwrap();
        }
    );
    let ready = ready.unwrap();
    assert_eq!(ready["handle"], id);
    assert_eq!(ready["private_digest"], check.unwrap()["private_digest"]);
    let bytes = fs::read(final_path.join("inspection/manifest.json")).unwrap();
    let display = String::from_utf8(bytes).unwrap();
    assert!(display.contains("90071992547409938888888888"));
    assert!(display.contains("4321987654321"));
    assert!(display.contains("résumé 🐋"));
    assert_eq!(seq(&f).await, committed);
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn completion_and_cut_serialize_on_the_case_in_both_orders() {
    for writer_first in [true, false] {
        let mut f = Setup::start().await;
        let st = Store::create();
        st.install(&f);
        let plan = f.put("base-plan", "plan", json!({})).await;
        let work = f.create("drainable", &plan).await;
        let grant = f.claim(&work).await;
        let submission = submission(&work, &grant, "passed");
        f.session
            .close_case(&f.case, "drain", "finish or pause")
            .await
            .unwrap();
        let before = seq(&f).await;
        let table = if writer_first { "revisions" } else { "cuts" };
        let trigger = format!(
            "CREATE FUNCTION public.hold_winner() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN PERFORM pg_advisory_xact_lock(44570);RETURN NEW;END$$; CREATE TRIGGER wait_winner BEFORE INSERT ON bpim.{table} FOR EACH ROW EXECUTE FUNCTION public.hold_winner()"
        );
        sqlx::raw_sql(&trigger).execute(&mut f.admin).await.unwrap();
        let mut holder = sqlx::PgConnection::connect(&f.app).await.unwrap();
        sqlx::query("SELECT pg_advisory_lock(44570)")
            .execute(&mut holder)
            .await
            .unwrap();
        let mut obs = sqlx::PgConnection::connect(&f.app).await.unwrap();
        let finish = || {
            f.worker
                .workflow(&f.case, "complete", "logged", submission.clone())
        };
        let seal = || f.http.seal(&f.case, "seal");
        let (a, b, ()) = tokio::join!(
            async {
                if writer_first {
                    finish().await
                } else {
                    seal().await
                }
            },
            async {
                tokio::time::timeout(std::time::Duration::from_secs(6),async{loop{
 let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE wait_event='advisory' AND cardinality(pg_blocking_pids(pid))>0)").fetch_one(&mut f.admin).await.unwrap();
 if waiting{break}tokio::task::yield_now().await;}}).await.unwrap();
                if writer_first {
                    seal().await
                } else {
                    finish().await
                }
            },
            async {
                wait_on_case(&mut obs).await;
                sqlx::query("SELECT pg_advisory_unlock(44570)")
                    .execute(&mut holder)
                    .await
                    .unwrap();
            }
        );
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM bpim.receipts WHERE case_id=$1 AND operation=$2",
        )
        .bind(f.case.id.0.to_string())
        .bind("complete")
        .fetch_one(&mut f.admin)
        .await
        .unwrap();
        let expected = if writer_first {
            a.unwrap();
            assert_eq!(count, 1);
            assert_eq!(b.unwrap()["cut"], before + 2);
            before + 2
        } else {
            assert!(b.is_err());
            assert_eq!(count, 0);
            assert_eq!(a.unwrap()["cut"], before + 1);
            before + 1
        };
        assert!(finish().await.is_err());
        assert_eq!(seq(&f).await, expected);
        let sealed_lease =
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM bpim.leases WHERE case_id=$1")
                .bind(f.case.id.0.to_string())
                .fetch_one(&mut f.admin)
                .await
                .unwrap();
        assert_eq!(sealed_lease, i64::from(!writer_first));
        f.http.export(&f.case, expected).await.unwrap();
        let entry = row_for(&mut f).await;
        let snapshot = read_resume(&st.bundle(), &st.path().join("key"), &entry).unwrap();
        assert_eq!(
            snapshot.inventory["leases"].as_array().unwrap().len(),
            sealed_lease as usize
        );
        assert!(
            snapshot.inventory["receipts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["result"]["token"] == grant["token"])
        );
        f.stop().await;
    }
}

#[tokio::test]
async fn stale_generations_cross_scope_requests_and_closed_admission() {
    let mut f = Setup::start().await;
    let st = Store::create();
    st.install(&f);
    let plan = f.put("confidential-plan", "plan", json!({})).await;
    let item = f.create("in-flight", &plan).await;
    let grant = f.claim(&item).await;
    let n = seq(&f).await;
    assert!(f.http.seal(&f.case, "bad-order").await.is_err());
    for decision in [
        Value::Null,
        json!(false),
        json!(""),
        json!("x".repeat(1001)),
        json!({"untyped":true}),
    ] {
        assert!(
            f.session
                .workflow(
                    &f.case,
                    "close",
                    "bad",
                    json!({"scope_id":f.scope.0,"decision":decision})
                )
                .await
                .is_err()
        );
    }
    assert!(
        f.reviewer
            .close_case(&f.case, "wrong", "done")
            .await
            .is_err()
    );
    assert_eq!(seq(&f).await, n);
    let close = f
        .http
        .close_case(&f.case, "decision", "owner decision")
        .await
        .unwrap();
    let after = seq(&f).await;
    assert!(
        f.http
            .close_case(&f.case, "another", "owner decision")
            .await
            .is_err()
    );
    let mut pulse = lease(&item, &grant);
    pulse["duration_seconds"] = json!(60);
    assert!(
        f.worker
            .workflow(&f.case, "heartbeat", "too-late", pulse)
            .await
            .is_err()
    );
    let mut forged = lease(&item, &grant);
    forged["token"] = json!("forged");
    assert!(
        f.worker
            .workflow(&f.case, "release", "forged", forged)
            .await
            .is_err()
    );
    assert_eq!(
        f.session
            .close_case(&f.case, "decision", "owner decision")
            .await
            .unwrap(),
        close
    );
    assert_eq!(seq(&f).await, after);
    let sealed = f.session.seal(&f.case, "final").await.unwrap();
    let n = sealed["cut"].as_i64().unwrap();
    let mut stale = f.case.clone();
    stale.generation += 1;
    assert!(f.session.archive_status(&stale, n).await.is_err());
    assert!(f.worker.archive_status(&f.case, n).await.is_err());
    assert!(
        f.session
            .workflow(
                &f.case,
                "verify",
                "wrong",
                json!({"scope_id":uuid::Uuid::new_v4(),"cut":n})
            )
            .await
            .is_err()
    );
    assert!(
        f.session
            .workflow(
                &f.case,
                "export",
                "unsafe",
                json!({"scope_id":f.scope.0,"cut":n,"locator":"../../"})
            )
            .await
            .is_err()
    );
    assert_eq!(
        f.session.archive_status(&f.case, n).await.unwrap()["state"],
        "sealed-unexported"
    );
    let v = f.session.export(&f.case, n).await.unwrap();
    assert!(v.get("locator").is_none());
    let before = f.counts().await;
    let package = st.bundle();
    let private = package.join("private");
    fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(f.session.verify_archive(&f.case, n).await.is_err());
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
    let root = st.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(f.session.verify_archive(&f.case, n).await.is_err());
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let key = root.join("key");
    let old = fs::read(&key).unwrap();
    secure_file(&key, &[2; 32]);
    assert!(f.session.verify_archive(&f.case, n).await.is_err());
    secure_file(&key, &old);
    assert_eq!(f.http.export(&f.case, n).await.unwrap(), v);
    assert_eq!(seq(&f).await, n);
    assert_eq!(f.counts().await, before);
    f.stop().await;
}
