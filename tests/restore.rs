#![allow(dead_code)]
#[path = "support/workflow.rs"]
mod harness;
mod support;
use bpim::definitions::*;
use bpim::{
    archive::{restore::*, *},
    *,
};
use harness::*;
fn checks() -> Definition {
    Definition {
        name: "checks".into(),
        format: FORMATS[0].into(),
        source_id: "checks.toml".into(),
        source: include_str!("fixtures/definitions/checks.toml").into(),
    }
}
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use support::Cluster;

#[path = "calls/protected.rs"]
mod protected;
use tempfile::TempDir;

fn directory() -> TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    root
}
fn secure(p: &Path, data: &[u8]) {
    fs::write(p, data).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
}
fn copy_protected(source: &Path, destination: &Path) {
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = destination.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            fs::create_dir(&target).unwrap();
            fs::set_permissions(&target, entry.metadata().unwrap().permissions()).unwrap();
            copy_protected(&entry.path(), &target);
        } else {
            assert!(kind.is_file());
            fs::copy(entry.path(), target).unwrap();
        }
    }
}
const BASE: &str = "http://localhost:49174";
const OWNER: &str = "owner-key";
struct Fixture {
    src: Setup,
    store: TempDir,
    key: PathBuf,
    bundle: PathBuf,
    ticket: Ticket,
    pin: Value,
    registered: Blob,
    claim: Value,
    replay: Value,
    grant: Value,
    plan: Value,
}
impl Fixture {
    async fn start() -> Self {
        let src = Setup::start().await;
        let store = directory();
        let key = store.path().join("archive.key");
        secure(&key, &[9; 32]);
        src.provider
            .enable_archive(Storage::open(store.path(), &key).unwrap())
            .unwrap();
        let registered = src
            .session
            .register_blob(&src.case, "blob", b"missing from source after shutdown")
            .await
            .unwrap();
        let pin = src
            .session
            .workflow(&src.case, "put-revision", "input-1", opaque(&registered))
            .await
            .unwrap();
        // Put two historical gate policies and a frozen human decision in the
        // package alongside an unresolved live claim and a completed attempt.
        let plan = src.put("plan", "plan", json!({"version":1})).await;
        let item = src.create("policy-check", &plan).await;
        let config = json!({"plan_gate":"review","legacy_base":plan,"gates":{"review":{"required":true,"approvers":["reviewer","second"]}}});
        let policy = src.op("configure-policy", config.clone()).await;
        let def = src
            .http
            .publish_definition(&src.case, "pre-recovery", &checks())
            .await
            .unwrap();
        let formula = json!(def);
        let next = src
            .put(
                "plan",
                "plan",
                json!({"formula_pins":[formula],"fixture_origin":src.case.address}),
            )
            .await;
        let revision = src.claim(&item).await;
        let mut args = submission(&item, &revision, "failed");
        args["submission"]["amendment"] = json!({"plan":next,"fix":"fix","retest":"retest"});
        args["submission"]["evidence"]["note"] = json!(src.case.address);
        let ack = src
            .worker
            .workflow(&src.case, "complete", "failure", args.clone())
            .await
            .unwrap();
        let decide =
            json!({"proposal":ack["proposal"],"base":policy["active"],"decision":"approve"});
        let reviewed = src
            .reviewer
            .workflow(&src.case, "decide-plan", "approve", decide.clone())
            .await
            .unwrap();
        let profile = json!({"plan_gate":"newgate","legacy_base":null,"gates":{"newgate":{"required":true,"approvers":["second"]}}});
        src.op("configure-policy", profile).await;
        let plan = next;
        let invoke = json!({"definition":formula,"plan":plan,"target":"process","bindings":{"repo":"media"}});
        let called = src
            .session
            .workflow(&src.case, "invoke-definition", "call-first", invoke.clone())
            .await
            .unwrap();
        let mut second = invoke.clone();
        second["bindings"]["repo"] = json!("mirror");
        let repeated = src
            .session
            .workflow(
                &src.case,
                "invoke-definition",
                "call-second",
                second.clone(),
            )
            .await
            .unwrap();
        assert_ne!(called["run"], repeated["run"]);
        assert_eq!(called["template"], repeated["template"]);
        let replay = json!({"second":second,"repeated":repeated,"approve":decide,"approval":reviewed,"complete":args,"result":ack,"call":invoke,"response":called,"formula":formula,"grant":revision});

        let task = src.create("assignment", &plan).await;
        let claim = json!({"occurrence":task,"duration_seconds":90});
        let grant = src
            .worker
            .workflow(&src.case, "claim", "prepare", claim.clone())
            .await
            .unwrap();
        src.session
            .close_case(&src.case, "close", "preserve")
            .await
            .unwrap();
        let cut = src.session.seal(&src.case, "seal").await.unwrap()["cut"]
            .as_i64()
            .unwrap();
        src.http.export(&src.case, cut).await.unwrap();
        let response = src.http.verify_archive(&src.case, cut).await.unwrap();
        let ticket: Ticket = serde_json::from_value(response["ticket"].clone())
            .expect("owner verification must pin the source identity");
        let bundle = store.path().join("bundles").join(&ticket.entry.locator);
        Self {
            src,
            store,
            key,
            bundle,
            ticket,
            pin,
            registered,
            replay,
            claim,
            grant,
            plan,
        }
    }
    async fn stop(self) {
        self.src.stop().await;
    }
}
fn opaque(data: &Blob) -> Value {
    json!({"id":"old-input","kind":"input","body":{"notice":"https://example.org/token","opaque":{"id":"not-a-pin","rev":"as-authored","scope":"https://never-redirect/"},"payload":data.reference()}})
}
struct Target {
    cluster: Cluster,
    app: String,
    operator: String,
    verifier: String,
    admin: PgConnection,
    home: TempDir,
    request: ImportRequest,
}
impl Target {
    async fn new(t: &Ticket) -> Self {
        let cluster = Cluster::start().await;
        let admin = cluster.url("postgres");
        bootstrap(&admin).await.unwrap();
        install(&cluster.url("bpim_installer")).await.unwrap();
        let operator = cluster.url("bpim_importer");
        let verifier = cluster.url("bpim_verifier");
        let app = cluster.url("bpim_app");
        let installation = installation_id(&operator).await.unwrap();
        let request = ImportRequest {
            ticket: t.clone(),
            destination: Destination {
                installation,
                origin: BASE.to_string(),
                authority: t.authority.clone(),
            },
        };
        Self {
            cluster,
            app,
            operator,
            verifier,
            admin: PgConnection::connect(&admin).await.unwrap(),
            home: directory(),
            request,
        }
    }
    async fn copy(&self, src: &Fixture) -> std::result::Result<RestoreReceipt, Error> {
        import_package(
            &self.operator,
            &src.bundle,
            &src.key,
            self.home.path(),
            &self.request,
        )
        .await
    }
    async fn verify(&self, src: &Fixture) -> std::result::Result<Value, Error> {
        verify_restore(
            &src.src.app.replace("bpim_app", "bpim_verifier"),
            &self.verifier,
            src.store.path(),
            &src.key,
            self.home.path(),
            &self.request,
        )
        .await
    }
    async fn reopen(&self, key: &Path) -> Provider {
        let p = Provider::connect(Setup::config(&self.app, BASE))
            .await
            .unwrap();
        p.enable_archive(Storage::open(self.home.path(), key).unwrap())
            .unwrap();
        p
    }
    async fn count(&mut self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM bpim.cases")
            .fetch_one(&mut self.admin)
            .await
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_admission_comparison_and_generation_fence() {
    let f = Fixture::start().await;
    let mut dst = Target::new(&f.ticket).await;
    let first = dst.copy(&f).await.unwrap();
    assert_eq!(first.state, "replay-only");
    assert_eq!(first, dst.copy(&f).await.unwrap());
    assert_eq!(dst.count().await, 1);
    let service = dst.reopen(&f.key).await;
    let owner = service.authenticate(OWNER).unwrap();
    let worker = service.authenticate("worker-key").unwrap();
    let opened = owner.open(&f.src.case.id).await.unwrap();
    assert_eq!(opened.state, "replay-only");
    assert_eq!(opened.generation, 1);
    assert_ne!(opened.address, f.src.case.address);
    assert_eq!(
        owner
            .provision(Provision {
                key: "setup".into(),
                title: "Workflow".into()
            })
            .await
            .unwrap(),
        opened
    );
    assert!(
        owner
            .provision(Provision {
                key: "fresh".into(),
                title: "another".into()
            })
            .await
            .is_err()
    );
    assert_eq!(
        owner
            .workflow(&opened, "put-revision", "input-1", opaque(&f.registered))
            .await
            .unwrap(),
        f.pin
    );
    assert_eq!(
        worker
            .workflow(&opened, "claim", "prepare", f.claim.clone())
            .await
            .unwrap(),
        f.grant
    );
    assert!(
        worker
            .workflow(&opened, "claim", "fresh", f.claim.clone())
            .await
            .is_err()
    );
    assert!(
        service
            .authenticate("other-key")
            .unwrap()
            .open(&opened.id)
            .await
            .is_err()
    );
    assert_eq!(
        owner
            .close_case(&opened, "close", "preserve")
            .await
            .unwrap()["state"],
        "closed"
    );
    let ticket = &f.ticket;
    let cut = ticket.entry.cut.seq;
    assert_eq!(owner.seal(&opened, "seal").await.unwrap()["cut"], cut);
    let status = owner.restore_status(&opened).await.unwrap();
    assert_eq!(status["private_digest"], ticket.entry.private_digest);
    let proof = dst.verify(&f).await.unwrap();
    assert_eq!(proof, dst.verify(&f).await.unwrap());
    assert_eq!(proof["state"], "restore-verified");
    assert_eq!(
        f.src.session.restore_status(&f.src.case).await.unwrap()["state"],
        "restore-verified"
    );
    let activation = owner
        .activate(&opened, "activate", cut, &ticket.entry.private_digest)
        .await
        .unwrap();
    assert_eq!(activation["generation"], 2);
    assert_eq!(
        owner
            .activate(&opened, "activate", cut, &ticket.entry.private_digest)
            .await
            .unwrap(),
        activation
    );
    let active = owner.open(&opened.id).await.unwrap();
    assert_eq!(active.state, "active");
    assert_eq!(active.generation, 2);
    assert!(
        worker
            .workflow(&active, "claim", "prepare", f.claim.clone())
            .await
            .is_err()
    );
    let grant = worker
        .workflow(&active, "claim", "new", f.claim.clone())
        .await
        .unwrap();
    assert_ne!(grant["token"], f.grant["token"]);
    assert!(dst.verify(&f).await.is_err());
    service.close().await;
    f.stop().await;
}

async fn db_inventory(db: &mut PgConnection, case: &Case) -> Value {
    sqlx::query_scalar("SELECT bpim.history($1)")
        .bind(case.id.0.to_string())
        .fetch_one(db)
        .await
        .unwrap()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receipt_matrix_rotates_credentials_and_stays_read_only_after_source_shutdown() {
    let f = Fixture::start().await;
    let mut dst = Target::new(&f.ticket).await;
    let case_id = f.src.case.id.clone();
    let source = f.src.case.address.clone();
    let claim = f.claim.clone();
    let ticket = f.ticket.clone();
    let receipt = f.replay.clone();
    let grant = f.grant.clone();
    let expected = f.pin.clone();
    let attachment = f.registered.clone();
    let Fixture {
        src,
        store,
        key: original_key,
        bundle: original_bundle,
        ..
    } = f;
    let transport = directory();
    let secrets = directory();
    let key = secrets.path().join("archive.key");
    secure(&key, &fs::read(original_key).unwrap());
    let bundle = transport.path();
    copy_protected(&original_bundle, bundle);
    src.stop().await;
    store.close().unwrap();
    assert!(!original_bundle.exists());
    import_package(&dst.operator, bundle, &key, dst.home.path(), &dst.request)
        .await
        .unwrap();
    let mut changed = Setup::config(&dst.app, BASE);
    changed.humans.remove("reviewer");
    assert!(Provider::connect(changed).await.is_err());
    let mut wrong = Setup::config(&dst.app, BASE);
    wrong.credentials.remove("worker");
    assert!(Provider::connect(wrong).await.is_err());
    assert!(
        Provider::connect(Setup::config(&dst.app, &ticket.origin))
            .await
            .is_err()
    );
    let mut cfg = Setup::config(&dst.app, BASE);
    for secret in cfg.credentials.values_mut() {
        *secret = format!("rotated-{secret}");
    }
    let service = Provider::connect(cfg).await.unwrap();
    assert!(service.authenticate(OWNER).is_err());
    service
        .enable_archive(Storage::open(dst.home.path(), &key).unwrap())
        .unwrap();
    let owner = service.authenticate("rotated-owner-key").unwrap();
    let worker = service.authenticate("rotated-worker-key").unwrap();
    let approver = service.authenticate("rotated-human-key").unwrap();
    let intruder = service.authenticate("rotated-other-key").unwrap();
    let visible = owner.open(&case_id).await.unwrap();
    assert_eq!(
        visible.address,
        format!("{BASE}/scopes/{}/", ticket.scope_id)
    );
    let before = db_inventory(&mut dst.admin, &visible).await;
    assert!(worker.candidates().await.unwrap().is_empty());
    assert!(worker.ready(&case_id).await.unwrap().ready.is_empty());
    assert!(intruder.open(&case_id).await.is_err());
    assert!(
        intruder
            .workflow(&visible, "claim", "prepare", claim.clone())
            .await
            .is_err()
    );
    assert!(
        approver
            .workflow(&visible, "claim", "prepare", claim.clone())
            .await
            .is_err()
    );
    assert!(
        owner
            .workflow(&visible, "claim", "prepare", claim.clone())
            .await
            .is_err()
    );
    assert_eq!(
        worker
            .workflow(&visible, "claim", "prepare", claim.clone())
            .await
            .unwrap(),
        grant
    );
    assert_eq!(
        worker
            .workflow(&visible, "complete", "failure", receipt["complete"].clone())
            .await
            .unwrap(),
        receipt["result"]
    );
    assert!(
        worker
            .workflow(
                &visible,
                "complete",
                "new-alias",
                receipt["complete"].clone()
            )
            .await
            .is_err()
    );
    assert!(
        owner
            .workflow(
                &visible,
                "decide-plan",
                "approve",
                receipt["approve"].clone()
            )
            .await
            .is_err()
    );
    let mut decision = receipt["approve"].clone();
    decision["proposal"]["scope"] = json!(source);
    decision["base"]["scope"] = json!(visible.address);
    assert_eq!(
        approver
            .workflow(&visible, "decide-plan", "approve", decision.clone())
            .await
            .unwrap(),
        receipt["approval"]
    );
    decision["decision"] = json!("reject");
    assert!(
        approver
            .workflow(&visible, "decide-plan", "approve", decision)
            .await
            .is_err()
    );
    let untouched = owner
        .resolve(
            &visible,
            &serde_json::from_value(
                json!({"id":expected["id"],"rev":expected["rev"],"scope":source}),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(untouched.body, opaque(&attachment)["body"]);
    for origin in [&source, &visible.address] {
        let mut typed = receipt["call"].clone();
        typed["definition"]["scope"] = json!(origin);
        typed["plan"]["scope"] = json!(origin);
        assert_eq!(
            owner
                .workflow(&visible, "invoke-definition", "call-first", typed.clone())
                .await
                .unwrap(),
            receipt["response"]
        );
        let mut second = receipt["second"].clone();
        second["definition"]["scope"] = json!(origin);
        second["plan"]["scope"] = json!(origin);
        assert_eq!(
            owner
                .workflow(&visible, "invoke-definition", "call-second", second.clone())
                .await
                .unwrap(),
            receipt["repeated"]
        );
        assert!(
            owner
                .workflow(&visible, "invoke-definition", "call-first", second)
                .await
                .is_err()
        );
        let equivalent = json!({"kind":"plan","id":"plan","body":{"formula_pins":[typed["definition"]],"fixture_origin":source}});
        let request_key:String=sqlx::query_scalar("SELECT key FROM bpim.receipts WHERE operation='put-revision' AND args->'body' ? 'formula_pins' LIMIT 1").fetch_one(&mut dst.admin).await.unwrap();
        owner
            .workflow(&visible, "put-revision", &request_key, equivalent.clone())
            .await
            .unwrap();
        let mut rewritten = equivalent;
        rewritten["body"]["fixture_origin"] = json!(visible.address);
        assert!(
            owner
                .workflow(&visible, "put-revision", &request_key, rewritten)
                .await
                .is_err()
        );
    }
    let mut foreign = receipt["call"].clone();
    foreign["definition"]["scope"] = json!("https://outsider.invalid/scopes/other/");
    assert!(
        owner
            .workflow(&visible, "invoke-definition", "call-first", foreign)
            .await
            .is_err()
    );
    let old = lease(&claim["occurrence"], &grant);
    for op in ["heartbeat", "release", "complete"] {
        let mut body = old.clone();
        if op == "heartbeat" {
            body["duration_seconds"] = json!(30);
        }
        if op == "complete" {
            body = submission(&claim["occurrence"], &grant, "passed");
        }
        assert!(worker.workflow(&visible, op, "never", body).await.is_err());
    }
    assert_eq!(db_inventory(&mut dst.admin, &visible).await, before);
    assert!(before["leases"].as_array().unwrap().is_empty());
    service.close().await;
    let restarted = dst.reopen(&key).await;
    let owner = restarted.authenticate(OWNER).unwrap();
    let worker = restarted.authenticate("worker-key").unwrap();
    assert_eq!(
        worker
            .workflow(&visible, "claim", "prepare", claim.clone())
            .await
            .unwrap(),
        grant
    );
    for (key, args, result) in [
        ("call-first", "call", "response"),
        ("call-second", "second", "repeated"),
    ] {
        assert_eq!(
            owner
                .workflow(&visible, "invoke-definition", key, receipt[args].clone())
                .await
                .unwrap(),
            receipt[result]
        );
    }
    assert_eq!(db_inventory(&mut dst.admin, &visible).await, before);
    let activated = owner
        .activate(
            &visible,
            "arrive",
            ticket.entry.cut.seq,
            &ticket.entry.private_digest,
        )
        .await
        .unwrap();
    let active = owner.open(&visible.id).await.unwrap();
    for (op, key, body) in [
        ("claim", "prepare", claim.clone()),
        ("complete", "failure", receipt["complete"].clone()),
        (
            "complete",
            "other-proof",
            submission(&claim["occurrence"], &grant, "passed"),
        ),
    ] {
        assert!(worker.workflow(&active, op, key, body).await.is_err());
    }
    let next = worker
        .workflow(&active, "claim", "post-activation", claim.clone())
        .await
        .unwrap();
    assert_ne!(next["attempt"], grant["attempt"]);
    let mut stale = lease(&claim["occurrence"], &next);
    stale["token"] = grant["token"].clone();
    assert!(
        worker
            .workflow(&active, "release", "stale", stale)
            .await
            .is_err()
    );
    assert_eq!(
        worker
            .workflow(&active, "claim", "post-activation", claim)
            .await
            .unwrap(),
        next
    );
    restarted.close().await;
    let rebooted = dst.reopen(&key).await;
    assert_eq!(
        rebooted
            .authenticate(OWNER)
            .unwrap()
            .activate(
                &visible,
                "arrive",
                ticket.entry.cut.seq,
                &ticket.entry.private_digest
            )
            .await
            .unwrap(),
        activated
    );
    rebooted.close().await;
}

async fn locked(observer: &mut PgConnection, role: &str) {
    tokio::time::timeout(std::time::Duration::from_secs(8),async{
        loop {
            let blocked:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database() AND usename=$1 AND wait_event_type='Lock' AND cardinality(pg_blocking_pids(pid))>0)").bind(role).fetch_one(&mut *observer).await.unwrap();
            if blocked{return}tokio::task::yield_now().await;
        }
    }).await.expect("observe an actual row or transaction waiter");
}
async fn ddl(db: &mut PgConnection, s: &str) {
    sqlx::raw_sql(s).execute(db).await.unwrap();
}
async fn record_count(db: &mut PgConnection, relation: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) FROM bpim.{relation}"))
        .fetch_one(db)
        .await
        .unwrap()
}
async fn blank(t: &mut Target) {
    for table in [
        "cases",
        "requests",
        "receipts",
        "workers",
        "revisions",
        "current_resource",
        "blobs",
        "journal",
        "catalog",
        "leases",
        "cuts",
        "restored",
        "inert",
        "restore_proofs",
    ] {
        assert_eq!(record_count(&mut t.admin, table).await, 0, "{table}");
    }
}
fn archive_source(f: &Fixture) -> String {
    f.src.app.replace("bpim_app", "bpim_verifier")
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn database_and_operator_fences_precede_every_installation_write() {
    let mut f = Fixture::start().await;
    let mut t = Target::new(&f.ticket).await;
    let ticket = t.request.clone();
    let mut failures = vec![];
    let mut a = ticket.clone();
    a.destination.installation = uuid::Uuid::new_v4();
    failures.push(a);
    let mut a = ticket.clone();
    a.destination.origin = f.ticket.origin.clone();
    failures.push(a);
    for input in [
        "ftp://bad-choice.test",
        "http://user:pass@bad.test",
        "https://bad.test/prefix",
        "https://bad.test?bad=true",
        "not-an-origin",
    ] {
        let mut a = ticket.clone();
        a.destination.origin = input.into();
        failures.push(a);
    }
    let mut a = ticket.clone();
    a.destination.authority.workers.clear();
    failures.push(a);
    let mut a = ticket.clone();
    a.destination.authority.owner = "other".into();
    failures.push(a);
    let mut a = ticket.clone();
    a.destination.authority.humans.clear();
    failures.push(a);
    let mut a = ticket.clone();
    a.ticket.generation += 1;
    failures.push(a);
    let mut a = ticket.clone();
    a.ticket.entry.private_digest = "a".repeat(64);
    failures.push(a);
    let mut a = ticket.clone();
    a.ticket.entry.public_digest = "a".repeat(64);
    failures.push(a);
    let mut a = ticket.clone();
    a.ticket.entry.locator = "../foreign".into();
    failures.push(a);
    let mut a = ticket.clone();
    a.ticket.case_id = uuid::Uuid::new_v4();
    failures.push(a);
    let mut a = ticket.clone();
    a.ticket.scope_id = uuid::Uuid::new_v4();
    failures.push(a);
    let mut a = ticket.clone();
    a.ticket.entry.cut.seq += 1;
    failures.push(a);
    let mut a = ticket.clone();
    a.ticket.authority.humans.clear();
    a.destination.authority = a.ticket.authority.clone();
    failures.push(a);
    for item in failures {
        assert!(
            import_package(&t.operator, &f.bundle, &f.key, t.home.path(), &item)
                .await
                .is_err()
        );
    }
    for url in [
        &t.app,
        &t.verifier,
        &t.cluster.url("bpim_storage"),
        &t.cluster.url("bpim_installer"),
        &t.cluster.url("postgres"),
    ] {
        assert!(
            import_package(url, &f.bundle, &f.key, t.home.path(), &ticket)
                .await
                .is_err()
        );
    }
    let mut operator = PgConnection::connect(&t.operator).await.unwrap();
    for statement in [
        "INSERT INTO bpim.cases DEFAULT VALUES",
        "UPDATE bpim.cases SET generation=9",
        "DELETE FROM bpim.revisions",
        "TRUNCATE bpim.receipts",
        "SELECT * FROM bpim.receipts",
        "ALTER TABLE bpim.cases DISABLE TRIGGER ALL",
        "SELECT bpim.prove_copy('x','{}','{}')",
        "SELECT bpim.lock_case('x')",
        "UPDATE bpim.installation SET identity='forged'",
        "INSERT INTO bpim.restore_proofs DEFAULT VALUES",
    ] {
        assert!(
            sqlx::query(statement).execute(&mut operator).await.is_err(),
            "{statement}"
        );
    }
    assert!(
        import_package(&t.operator, &f.bundle, &f.key, f.store.path(), &ticket)
            .await
            .is_err()
    );
    let default_key = f.store.path().join("nonauthority");
    secure(&default_key, &[99; 32]);
    assert!(
        import_package(&t.operator, &f.bundle, &default_key, t.home.path(), &ticket)
            .await
            .is_err()
    );
    let member = f.bundle.join("private/resume.bin");
    let prior = fs::read(&member).unwrap();
    let mut bytes = prior.clone();
    bytes[0] ^= 127;
    fs::write(&member, &bytes).unwrap();
    assert!(t.copy(&f).await.is_err());
    fs::write(&member, &prior).unwrap();
    let missing = f.bundle.join("inspection/manifest.json");
    let manifest = fs::read(&missing).unwrap();
    fs::remove_file(&missing).unwrap();
    assert!(t.copy(&f).await.is_err());
    fs::write(missing, manifest).unwrap();
    assert!(t.verify(&f).await.is_err());
    assert_eq!(record_count(&mut f.src.admin, "restore_proofs").await, 0);
    blank(&mut t).await;
    assert!(fs::read_dir(t.home.path()).unwrap().next().is_none());
    let other = t.home.path().join("occupied");
    fs::write(&other, b"previous bytes").unwrap();
    assert!(t.copy(&f).await.is_err());
    assert_eq!(fs::read(&other).unwrap(), b"previous bytes");
    blank(&mut t).await;
    fs::remove_file(&other).unwrap();
    let app = Provider::connect(Setup::config(&t.app, BASE))
        .await
        .unwrap();
    let owner = app.authenticate(OWNER).unwrap();
    owner
        .provision(Provision {
            key: "other".into(),
            title: "occupied".into(),
        })
        .await
        .unwrap();
    assert!(t.copy(&f).await.is_err());
    assert_eq!(t.count().await, 1);
    assert!(fs::read_dir(t.home.path()).unwrap().next().is_none());
    app.close().await;
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 5)]
async fn identical_and_conflicting_installs_wait_then_observe_a_complete_copy() {
    let f = Fixture::start().await;
    let mut t = Target::new(&f.ticket).await;
    let mut concurrent = t.request.clone();
    concurrent.destination.origin = "https://another-target.invalid".into();
    let mut freeze = PgConnection::connect(&t.cluster.url("postgres"))
        .await
        .unwrap();
    let mut table = freeze.begin().await.unwrap();
    sqlx::query("LOCK TABLE bpim.workers IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *table)
        .await
        .unwrap();
    let mut monitor = PgConnection::connect(&t.cluster.url("postgres"))
        .await
        .unwrap();
    let mut competitor = PgConnection::connect(&t.cluster.url("postgres"))
        .await
        .unwrap();
    let mut observer = PgConnection::connect(&t.cluster.url("postgres"))
        .await
        .unwrap();
    let (a, b, conflict, ()) = tokio::join!(
        t.copy(&f),
        async {
            locked(&mut monitor, "bpim_importer").await;
            t.copy(&f).await
        },
        async {
            locked(&mut competitor, "bpim_importer").await;
            import_package(&t.operator, &f.bundle, &f.key, t.home.path(), &concurrent).await
        },
        async {
            tokio::time::timeout(std::time::Duration::from_secs(7),async{loop{let waiting:i64=sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE usename='bpim_importer' AND wait_event_type='Lock' AND cardinality(pg_blocking_pids(pid))>0").fetch_one(&mut observer).await.unwrap();if waiting>=3{break}tokio::task::yield_now().await;}}).await.unwrap();
            assert_eq!(record_count(&mut observer, "cases").await, 0);
            assert_eq!(record_count(&mut observer, "revisions").await, 0);
            let side = f.src.session.provision(Provision {
                key: "independent".into(),
                title: "distinct".into(),
            });
            tokio::time::timeout(std::time::Duration::from_secs(2), side)
                .await
                .unwrap()
                .unwrap();
            table.commit().await.unwrap();
        }
    );
    assert_eq!(a.unwrap(), b.unwrap());
    assert!(conflict.is_err());
    assert_eq!(t.count().await, 1);
    assert_eq!(record_count(&mut t.admin, "restored").await, 1);
    assert_eq!(record_count(&mut t.admin, "leases").await, 0);
    assert_eq!(record_count(&mut t.admin, "inert").await, 1);
    let loaded = t.reopen(&f.key).await;
    let owner = loaded.authenticate(OWNER).unwrap();
    let view = owner.open(&f.src.case.id).await.unwrap();
    assert_eq!(view.state, "replay-only");
    loaded.close().await;
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deferred_install_failure_leaves_no_sql_and_lost_operator_reply_retries_in_place() {
    let f = Fixture::start().await;
    let mut t = Target::new(&f.ticket).await;
    // Hold admission in the initializer so the fault is installed after schema verification.
    let mut blocker = PgConnection::connect(&t.cluster.url("postgres"))
        .await
        .unwrap();
    let mut gate = blocker.begin().await.unwrap();
    sqlx::query("SELECT * FROM bpim.installation FOR UPDATE")
        .execute(&mut *gate)
        .await
        .unwrap();
    let mut observer = PgConnection::connect(&t.cluster.url("postgres"))
        .await
        .unwrap();
    let (attempt, ()) = tokio::join!(t.copy(&f), async {
        locked(&mut observer, "bpim_importer").await;
        ddl(&mut observer,"CREATE FUNCTION public.fail_delayed() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'reject final commit';END$$; CREATE CONSTRAINT TRIGGER fail_delayed AFTER INSERT ON bpim.restored DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.fail_delayed()").await;
        gate.commit().await.unwrap();
    });
    assert!(attempt.is_err());
    blank(&mut t).await;
    let member = t
        .home
        .path()
        .join("blobs")
        .join(f.ticket.scope_id.to_string())
        .join(&f.registered.digest);
    let staged = fs::metadata(&member).unwrap();
    assert_eq!(Blob::of(&fs::read(&member).unwrap()), f.registered);
    ddl(
        &mut t.admin,
        "DROP TRIGGER fail_delayed ON bpim.restored;DROP FUNCTION public.fail_delayed()",
    )
    .await;
    let request = directory();
    let path = request.path().join("admit.json");
    secure(&path, &serde_json::to_vec(&t.request).unwrap());
    let cmd = std::process::Command::new(env!("CARGO_BIN_EXE_bpim"))
        .args(["import-case", "--request"])
        .arg(path)
        .arg("--package")
        .arg(&f.bundle)
        .env_remove("BPIM_DATABASE_URL")
        .env_remove("BPIM_TOKEN")
        .env("BPIM_IMPORT_DATABASE_URL", &t.operator)
        .env("BPIM_ARCHIVE_ROOT", t.home.path())
        .env("BPIM_ARCHIVE_KEY_FILE", &f.key)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(cmd.success());
    assert_eq!(t.count().await, 1);
    let expected = db_inventory(&mut t.admin, &f.src.case).await;
    let recovered = t.copy(&f).await.unwrap();
    assert_eq!(recovered.installation, t.request.destination.installation);
    assert_eq!(db_inventory(&mut t.admin, &f.src.case).await, expected);
    use std::os::unix::fs::MetadataExt;
    assert_eq!(fs::metadata(&member).unwrap().ino(), staged.ino());
    assert!(t.verify(&f).await.is_ok());
    f.stop().await;
}

fn installed_member(dst: &Target, f: &Fixture) -> PathBuf {
    dst.home
        .path()
        .join("blobs")
        .join(f.ticket.scope_id.to_string())
        .join(&f.registered.digest)
}
async fn proof_absent(src: &mut Fixture) {
    assert_eq!(record_count(&mut src.src.admin, "restore_proofs").await, 0);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 5)]
async fn verifier_rejects_false_equivalence_and_keeps_failure_local() {
    let mut f = Fixture::start().await;
    let mut t = Target::new(&f.ticket).await;
    let src_url = archive_source(&f);
    let src_app = &f.src.app;
    t.copy(&f).await.unwrap();
    let before = db_inventory(&mut t.admin, &f.src.case).await;
    let trusted = db_inventory(&mut f.src.admin, &f.src.case).await;
    let route = &f.src.base;
    for (src, dst) in [
        (src_app, &t.verifier),
        (&src_url, &t.app),
        (&src_url, &t.operator),
        (&src_url, &src_url),
        (&t.verifier, &src_url),
    ] {
        assert!(
            verify_restore(src, dst, f.store.path(), &f.key, t.home.path(), &t.request)
                .await
                .is_err()
        );
    }
    let wrong = directory();
    assert!(
        verify_restore(
            &src_url,
            &t.verifier,
            f.store.path(),
            &f.key,
            wrong.path(),
            &t.request
        )
        .await
        .is_err()
    );
    assert!(
        verify_restore(
            &src_url,
            &t.verifier,
            wrong.path(),
            &f.key,
            t.home.path(),
            &t.request
        )
        .await
        .is_err()
    );
    let mut bad = t.request.clone();
    bad.destination.origin = route.clone();
    assert!(
        verify_restore(
            &src_url,
            &t.verifier,
            f.store.path(),
            &f.key,
            t.home.path(),
            &bad
        )
        .await
        .is_err()
    );
    let original = installed_member(&t, &f);
    let copied = fs::read(&original).unwrap();
    fs::remove_file(&original).unwrap();
    assert!(t.verify(&f).await.is_err());
    assert!(t.copy(&f).await.is_err());
    assert!(!original.exists());
    proof_absent(&mut f).await;
    secure(&original, &copied);
    let mut vandalized = copied.clone();
    vandalized[0] ^= 1;
    fs::write(&original, vandalized).unwrap();
    assert!(t.verify(&f).await.is_err());
    fs::write(&original, &copied).unwrap();
    let src_bytes = f
        .store
        .path()
        .join("blobs")
        .join(f.ticket.scope_id.to_string())
        .join(&f.registered.digest);
    fs::remove_file(&src_bytes).unwrap();
    assert!(t.verify(&f).await.is_err());
    secure(&src_bytes, &copied);
    let private = f.bundle.join("private/resume.bin");
    let pristine = fs::read(&private).unwrap();
    let mut corrupt = pristine.clone();
    corrupt[0] ^= 0x80;
    fs::write(&private, &corrupt).unwrap();
    assert!(t.verify(&f).await.is_err());
    fs::write(&private, pristine).unwrap();
    proof_absent(&mut f).await;
    let n = record_count(&mut t.admin, "inert").await;
    assert!(n > 0);
    let faults = [
        (
            "UPDATE bpim.receipts SET result='{}' WHERE operation='complete'",
            "UPDATE bpim.receipts SET result=saved.orig FROM public.saved WHERE saved.case_id=bpim.receipts.case_id AND saved.key=bpim.receipts.key AND saved.operation=bpim.receipts.operation AND saved.principal=bpim.receipts.principal",
        ),
        (
            "UPDATE bpim.workers SET principal='forged' WHERE principal='worker'",
            "UPDATE bpim.workers SET principal='worker' WHERE principal='forged'",
        ),
        (
            "UPDATE bpim.inert SET fact=jsonb_set(fact,'{proof}',to_jsonb(repeat('1',64)))",
            "UPDATE bpim.inert SET fact=saved_bytes.fact FROM public.saved_bytes WHERE saved_bytes.case_id=bpim.inert.case_id AND saved_bytes.occurrence_id=bpim.inert.occurrence_id",
        ),
        (
            "UPDATE bpim.requests SET title='other'",
            "UPDATE bpim.requests SET title='Workflow'",
        ),
        (
            "UPDATE bpim.cases SET generation=11",
            "UPDATE bpim.cases SET generation=1",
        ),
        (
            "UPDATE bpim.restored SET store='{}'",
            "UPDATE bpim.restored SET store=public.original.store FROM public.original",
        ),
        (
            "UPDATE bpim.restored SET ticket=jsonb_set(ticket,'{origin}','\"http://bogus.invalid\"')",
            "UPDATE bpim.restored SET ticket=public.original.ticket FROM public.original",
        ),
        (
            "UPDATE bpim.revisions SET body=jsonb_set(body,'{principal}',to_jsonb('bad'::text)) WHERE kind='bpim/outcome'",
            "UPDATE bpim.revisions SET body=public.old_history.body FROM public.old_history WHERE bpim.revisions.id=public.old_history.id AND bpim.revisions.rev=public.old_history.rev",
        ),
        (
            "UPDATE bpim.cases SET state='active'",
            "UPDATE bpim.cases SET state='replay-only'",
        ),
    ];
    ddl(&mut t.admin,"CREATE TABLE public.saved AS SELECT case_id,operation,key,principal,result AS orig FROM bpim.receipts;CREATE TABLE public.saved_bytes AS SELECT * FROM bpim.inert;CREATE TABLE public.original AS SELECT * FROM bpim.restored;CREATE TABLE public.old_history AS SELECT * FROM bpim.revisions;").await;
    for (poison, undo) in faults {
        ddl(&mut t.admin, poison).await;
        assert!(t.verify(&f).await.is_err(), "{poison}");
        proof_absent(&mut f).await;
        ddl(&mut t.admin, undo).await;
    }
    assert_eq!(db_inventory(&mut t.admin, &f.src.case).await, before);
    let source_id = f.src.case.id.0.to_string();
    let binding: Value = sqlx::query_scalar("SELECT ticket FROM bpim.integrity WHERE case_id=$1")
        .bind(&source_id)
        .fetch_one(&mut f.src.admin)
        .await
        .unwrap();
    sqlx::query("DELETE FROM bpim.integrity WHERE case_id=$1")
        .bind(&source_id)
        .execute(&mut f.src.admin)
        .await
        .unwrap();
    assert!(t.verify(&f).await.is_err());
    proof_absent(&mut f).await;
    sqlx::query("INSERT INTO bpim.integrity VALUES ($1,$2)")
        .bind(&source_id)
        .bind(&binding)
        .execute(&mut f.src.admin)
        .await
        .unwrap();
    ddl(&mut f.src.admin,"UPDATE bpim.catalog SET entry=jsonb_set(entry,'{private_digest}',to_jsonb(repeat('0',64)))").await;
    assert!(t.verify(&f).await.is_err());
    proof_absent(&mut f).await;
    sqlx::query("UPDATE bpim.catalog SET entry=$1 WHERE case_id=$2")
        .bind(json!(f.ticket.entry))
        .bind(&source_id)
        .execute(&mut f.src.admin)
        .await
        .unwrap();
    let mut app = PgConnection::connect(&f.src.app).await.unwrap();
    assert!(
        sqlx::query("INSERT INTO bpim.restore_proofs VALUES($1,'{}')")
            .bind(&source_id)
            .execute(&mut app)
            .await
            .is_err()
    );
    let mut verifier = PgConnection::connect(&src_url).await.unwrap();
    for illegal in [
        "UPDATE bpim.cases SET state='active'",
        "INSERT INTO bpim.restore_proofs DEFAULT VALUES",
        "UPDATE bpim.current_resource SET rev='x'",
        "SELECT * FROM bpim.receipts",
        "SELECT bpim.install_case('{}','{}','x','x','{}')",
        "DELETE FROM bpim.restored",
    ] {
        assert!(sqlx::query(illegal).execute(&mut verifier).await.is_err());
    }
    assert_eq!(record_count(&mut f.src.admin, "restore_proofs").await, 0);
    assert_eq!(t.verify(&f).await.unwrap()["state"], "restore-verified");
    assert_eq!(record_count(&mut f.src.admin, "restore_proofs").await, 1);
    assert_eq!(db_inventory(&mut f.src.admin, &f.src.case).await, trusted);
    assert_eq!(db_inventory(&mut t.admin, &f.src.case).await, before);
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 5)]
async fn proof_commit_holds_destination_fence_and_activation_is_atomic() {
    let mut f = Fixture::start().await;
    let neighbor = f
        .src
        .session
        .provision(Provision {
            key: "neighbor".into(),
            title: "Independent".into(),
        })
        .await
        .unwrap();
    let bytes = b"missing from source after shutdown";
    let same = f
        .src
        .session
        .register_blob(&neighbor, "same", bytes)
        .await
        .unwrap();
    assert_eq!(same.digest, f.registered.digest);
    let scope: String = sqlx::query_scalar("SELECT scope FROM bpim.cases WHERE id=$1")
        .bind(neighbor.id.0.to_string())
        .fetch_one(&mut f.src.admin)
        .await
        .unwrap();
    let member = f.store.path().join("blobs").join(scope).join(&same.digest);
    let neighbor_before = db_inventory(&mut f.src.admin, &neighbor).await;
    assert_eq!(fs::read(&member).unwrap(), bytes);
    let mut t = Target::new(&f.ticket).await;
    t.copy(&f).await.unwrap();
    let service = t.reopen(&f.key).await;
    let owner = service.authenticate(OWNER).unwrap();
    let case = owner.open(&f.src.case.id).await.unwrap();
    let cut = f.ticket.entry.cut.seq;
    let hash = &f.ticket.entry.private_digest;
    let initial = db_inventory(&mut t.admin, &case).await;
    for actor in ["other-key", "human-key", "worker-key"] {
        let p = service.authenticate(actor).unwrap();
        assert!(p.activate(&case, "activate", cut, hash).await.is_err());
        assert!(p.restore_status(&case).await.is_err());
    }
    assert!(
        owner
            .activate(&case, "activate", cut + 1, hash)
            .await
            .is_err()
    );
    assert!(
        owner
            .activate(&case, "activate", cut, &"0".repeat(64))
            .await
            .is_err()
    );
    assert!(owner.activate(&case, "	", cut, hash).await.is_err());
    let mut stale = case.clone();
    stale.generation += 1;
    assert!(owner.activate(&stale, "activate", cut, hash).await.is_err());
    assert!(
        owner
            .workflow(
                &case,
                "activate",
                "activate",
                json!({"private_digest":hash,"cut":cut,"scope_id":uuid::Uuid::new_v4()})
            )
            .await
            .is_err()
    );
    assert_eq!(initial, db_inventory(&mut t.admin, &case).await);
    let mut barrier = PgConnection::connect(&t.cluster.url("postgres"))
        .await
        .unwrap();
    let mut installer = barrier.begin().await.unwrap();
    sqlx::query("SELECT id FROM bpim.cases FOR UPDATE")
        .execute(&mut *installer)
        .await
        .unwrap();
    let mut check = PgConnection::connect(&t.cluster.url("postgres"))
        .await
        .unwrap();
    let (broken, ()) = tokio::join!(owner.activate(&case, "activate", cut, hash), async {
        locked(&mut check, "bpim_app").await;
        ddl(&mut check,"CREATE FUNCTION public.stop_activation() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'no activation';END$$; CREATE CONSTRAINT TRIGGER stop_activation AFTER UPDATE ON bpim.restored DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.stop_activation()").await;
        installer.commit().await.unwrap();
    });
    assert!(broken.is_err());
    assert_eq!(db_inventory(&mut t.admin, &case).await, initial);
    assert_eq!(owner.open(&case.id).await.unwrap().state, "replay-only");
    ddl(
        &mut t.admin,
        "DROP TRIGGER stop_activation ON bpim.restored;DROP FUNCTION public.stop_activation()",
    )
    .await;
    // A SHARE lock permits inventory reads and conflicts only with the final
    // proof insert. Wait for the verifier's real PostgreSQL lock request before
    // issuing activation. The target must still be frozen at this point.
    let mut held = PgConnection::connect(&f.src.app.replace("bpim_app", "postgres"))
        .await
        .unwrap();
    let mut monitor_source = PgConnection::connect(&f.src.app.replace("bpim_app", "postgres"))
        .await
        .unwrap();
    let mut hold = held.begin().await.unwrap();
    sqlx::query("LOCK TABLE bpim.restore_proofs IN SHARE MODE")
        .execute(&mut *hold)
        .await
        .unwrap();
    let mut monitor = PgConnection::connect(&f.src.app.replace("bpim_app", "postgres"))
        .await
        .unwrap();
    let mut observer = PgConnection::connect(&t.cluster.url("postgres"))
        .await
        .unwrap();
    let (verified, activated, ()) = tokio::join!(
        t.verify(&f),
        async {
            locked(&mut monitor, "bpim_verifier").await;
            owner.activate(&case, "activate", cut, hash).await
        },
        async {
            locked(&mut observer, "bpim_app").await;
            assert_eq!(record_count(&mut observer, "leases").await, 0);
            assert_eq!(db_inventory(&mut observer, &case).await, initial);
            assert_eq!(
                sqlx::query_scalar::<_, i64>("SELECT count(*) FROM bpim.restore_proofs")
                    .fetch_one(&mut *hold)
                    .await
                    .unwrap(),
                0
            );
            // The source case row must still be fenced while proof publication waits.
            let conflict = sqlx::query("SELECT id FROM bpim.cases WHERE id=$1 FOR UPDATE NOWAIT")
                .bind(f.src.case.id.0.to_string())
                .execute(&mut monitor_source)
                .await
                .unwrap_err();
            assert_eq!(
                conflict.as_database_error().unwrap().code().as_deref(),
                Some("55P03")
            );
            let other = f.src.session.provision(Provision {
                key: "parallel-case".into(),
                title: "independent".into(),
            });
            tokio::time::timeout(std::time::Duration::from_secs(3), other)
                .await
                .unwrap()
                .unwrap();
            hold.commit().await.unwrap();
        }
    );
    assert_eq!(verified.unwrap()["state"], "restore-verified");
    let result = activated.unwrap();
    assert_eq!(result["generation"], 2);
    assert_eq!(result["previous_cut"], cut);
    let (exact, rival) = tokio::join!(
        owner.activate(&case, "activate", cut, hash),
        owner.activate(&case, "fork", cut, hash)
    );
    assert_eq!(exact.unwrap(), result);
    assert!(rival.is_err());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT max(seq) FROM bpim.journal")
            .fetch_one(&mut t.admin)
            .await
            .unwrap(),
        cut + 1
    );
    let active = owner.open(&case.id).await.unwrap();
    assert_eq!(active.generation, 2);
    assert_eq!(active.state, "active");
    assert_eq!(record_count(&mut t.admin, "leases").await, 0);
    assert_eq!(record_count(&mut t.admin, "inert").await, 1);
    assert!(t.copy(&f).await.is_err());
    assert!(t.verify(&f).await.is_err());
    assert_eq!(record_count(&mut held, "restore_proofs").await, 1);
    assert_eq!(
        db_inventory(&mut f.src.admin, &neighbor).await,
        neighbor_before
    );
    assert_eq!(fs::read(member).unwrap(), bytes);
    service.close().await;
    f.stop().await;
}

fn operator_check(f: &Fixture, t: &Target, request: &Path) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_bpim"))
        .args(["verify-restore", "--request"])
        .arg(request)
        .env_remove("BPIM_DATABASE_URL")
        .env_remove("BPIM_TOKEN")
        .env("BPIM_VERIFY_SOURCE_URL", archive_source(f))
        .env("BPIM_VERIFY_DESTINATION_URL", &t.verifier)
        .env("BPIM_ARCHIVE_ROOT", f.store.path())
        .env("BPIM_RESTORE_ROOT", t.home.path())
        .env("BPIM_ARCHIVE_KEY_FILE", &f.key)
        .output()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_verifier_and_http_authorize_replay_against_the_destination_route() {
    let f = Fixture::start().await;
    let mut t = Target::new(&f.ticket).await;
    let listen = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listen.local_addr().unwrap());
    t.request.destination.origin = base.clone();
    t.copy(&f).await.unwrap();
    let spec = directory();
    let specfile = spec.path().join("expected.json");
    secure(&specfile, &serde_json::to_vec(&t.request).unwrap());
    let app = Provider::connect(Setup::config(&t.app, &base))
        .await
        .unwrap();
    app.enable_archive(Storage::open(t.home.path(), &f.key).unwrap())
        .unwrap();
    let server = tokio::spawn(axum::serve(listen, router(app.clone())).into_future());
    let http = Client::new(&base, OWNER.into()).unwrap();
    let worker = Client::new(&base, "worker-key".into()).unwrap();
    let human = Client::new(&base, "human-key".into()).unwrap();
    let outsider = Client::new(&base, "other-key".into()).unwrap();
    let case = http.open(&f.src.case.id).await.unwrap();
    let frame = case.clone();
    let baseline = db_inventory(&mut t.admin, &case).await;
    let reference: Reference = serde_json::from_value(
        json!({"id":f.pin["id"],"rev":f.pin["rev"],"scope":f.src.case.address}),
    )
    .unwrap();
    let read = http.resolve(&case, &reference).await.unwrap();
    assert_eq!(read.body, opaque(&f.registered)["body"]);
    let mut external = reference.clone();
    external.scope = Some(format!(
        "https://untrusted.invalid/scopes/{}/",
        f.ticket.scope_id
    ));
    assert!(http.resolve(&case, &external).await.is_err());
    assert!(outsider.open(&case.id).await.is_err());
    assert!(worker.restore_status(&case).await.is_err());
    assert!(human.restore_status(&case).await.is_err());
    assert!(worker.ready(&case).await.unwrap().ready.is_empty());
    assert_eq!(
        worker
            .workflow(&case, "claim", "prepare", f.claim.clone())
            .await
            .unwrap(),
        f.grant
    );
    assert_eq!(
        human
            .workflow(&case, "decide-plan", "approve", f.replay["approve"].clone())
            .await
            .unwrap(),
        f.replay["approval"]
    );
    let mut alias = f.replay["call"].clone();
    alias["definition"]["scope"] = json!(f.src.case.address);
    alias["plan"]["scope"] = json!(case.address);
    assert_eq!(
        http.workflow(&case, "invoke-definition", "call-first", alias)
            .await
            .unwrap(),
        f.replay["response"]
    );
    let body = worker
        .workflow(&case, "complete", "failure", f.replay["complete"].clone())
        .await
        .unwrap();
    assert_eq!(body, f.replay["result"]);
    let mut changed = f.claim.clone();
    changed["duration_seconds"] = json!(55);
    assert!(
        worker
            .workflow(&case, "claim", "prepare", changed)
            .await
            .is_err()
    );
    let source_id = case.id.0.to_string();
    let pin = sqlx::query_scalar::<_, String>("SELECT address FROM bpim.cases WHERE id=$1")
        .bind(&source_id)
        .fetch_one(&mut t.admin)
        .await
        .unwrap();
    assert_eq!(pin, case.address);
    assert_eq!(db_inventory(&mut t.admin, &case).await, baseline);
    let receipt = operator_check(&f, &t, &specfile);
    assert!(receipt.status.success(), "{:?}", receipt.status);
    let installed: Value = serde_json::from_slice(&receipt.stdout).unwrap();
    assert_eq!(installed["state"], "restore-verified");
    assert_eq!(
        installed["destination"],
        t.request.destination.installation.to_string()
    );
    assert_eq!(installed, t.verify(&f).await.unwrap());
    let source_status = f.src.http.restore_status(&f.src.case).await.unwrap();
    assert_eq!(source_status["state"], "restore-verified");
    assert_eq!(source_status["cut"], f.ticket.entry.cut.seq);
    assert_eq!(
        http.restore_status(&case).await.unwrap()["state"],
        "replay-only"
    );
    assert_eq!(record_count(&mut t.admin, "restore_proofs").await, 0);
    assert_eq!(db_inventory(&mut t.admin, &case).await, baseline);
    let stop = app.clone();
    server.abort();
    let _ = server.await;
    stop.close().await;
    let rebooted = Provider::connect(Setup::config(&t.app, &base))
        .await
        .unwrap();
    let storage = directory();
    assert!(
        rebooted
            .enable_archive(Storage::open(storage.path(), &f.key).unwrap())
            .is_err()
    );
    rebooted
        .enable_archive(Storage::open(t.home.path(), &f.key).unwrap())
        .unwrap();
    let watcher = rebooted.authenticate(OWNER).unwrap();
    let test = watcher.open(&frame.id).await.unwrap();
    assert_eq!(test.state, "replay-only");
    let activation = watcher
        .activate(
            &case,
            "advance",
            f.ticket.entry.cut.seq,
            &f.ticket.entry.private_digest,
        )
        .await
        .unwrap();
    assert_eq!(activation["generation"], case.generation + 1);
    assert_eq!(
        watcher
            .activate(
                &case,
                "advance",
                f.ticket.entry.cut.seq,
                &f.ticket.entry.private_digest
            )
            .await
            .unwrap(),
        activation
    );
    let active = watcher.open(&case.id).await.unwrap();
    assert!(
        watcher
            .workflow(
                &active,
                "invoke-definition",
                "call-first",
                f.replay["call"].clone()
            )
            .await
            .is_err()
    );
    let new_invocation = watcher
        .workflow(
            &active,
            "invoke-definition",
            "active-call",
            f.replay["call"].clone(),
        )
        .await
        .unwrap();
    assert_ne!(
        new_invocation["invocation"],
        f.replay["response"]["invocation"]
    );
    rebooted.close().await;
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deferred_proof_rollback_and_competing_activation_never_create_partial_authority() {
    let mut f = Fixture::start().await;
    let mut t = Target::new(&f.ticket).await;
    t.copy(&f).await.unwrap();
    let case = &f.src.case;
    let n = f.ticket.entry.cut.seq;
    let digest = &f.ticket.entry.private_digest;
    let before = db_inventory(&mut t.admin, case).await;
    let original = db_inventory(&mut f.src.admin, case).await;
    let admin_url = f.src.app.replace("bpim_app", "postgres");
    let mut gate = PgConnection::connect(&admin_url).await.unwrap();
    let mut tx = gate.begin().await.unwrap();
    sqlx::query("SELECT id FROM bpim.cases WHERE id=$1 FOR UPDATE")
        .bind(case.id.0.to_string())
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let mut injector = PgConnection::connect(&admin_url).await.unwrap();
    let (failed, ()) = tokio::join!(t.verify(&f), async {
        locked(&mut injector, "bpim_verifier").await;
        ddl(&mut injector,"CREATE FUNCTION public.stop_proof() RETURNS trigger LANGUAGE plpgsql AS $fault$ BEGIN RAISE EXCEPTION 'no proof'; END $fault$; CREATE CONSTRAINT TRIGGER stop_proof AFTER INSERT ON bpim.restore_proofs DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.stop_proof()").await;
        tx.commit().await.unwrap();
    });
    assert!(failed.is_err());
    assert_eq!(record_count(&mut f.src.admin, "restore_proofs").await, 0);
    assert_eq!(db_inventory(&mut t.admin, case).await, before);
    assert_eq!(db_inventory(&mut f.src.admin, case).await, original);
    ddl(
        &mut injector,
        "DROP TRIGGER stop_proof ON bpim.restore_proofs;DROP FUNCTION public.stop_proof()",
    )
    .await;
    let service = t.reopen(&f.key).await;
    let owner = service.authenticate(OWNER).unwrap();
    let current = owner.open(&case.id).await.unwrap();
    // Activation may proceed on an isolated copy. Exactly one owner request can
    // win, even without source contact or a positive verification artifact.
    let (left, right) = tokio::join!(
        owner.activate(&current, "one", n, digest),
        owner.activate(&current, "two", n, digest)
    );
    let (key, reply) = match (left, right) {
        (Ok(receipt), Err(_)) => ("one", receipt),
        (Err(_), Ok(receipt)) => ("two", receipt),
        _ => panic!("expected exactly one transition"),
    };
    assert_eq!(reply["generation"], 2);
    assert_eq!(
        owner.activate(&current, key, n, digest).await.unwrap(),
        reply
    );
    assert!(t.verify(&f).await.is_err());
    assert_eq!(record_count(&mut f.src.admin, "restore_proofs").await, 0);
    assert_eq!(db_inventory(&mut f.src.admin, case).await, original);
    service.close().await;
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retire_verified_source_only() {
    let mut f = Fixture::start().await;
    let neighbor = f
        .src
        .session
        .provision(Provision {
            key: "neighbor".into(),
            title: "Independent".into(),
        })
        .await
        .unwrap();
    let bytes = b"missing from source after shutdown";
    let same = f
        .src
        .session
        .register_blob(&neighbor, "same", bytes)
        .await
        .unwrap();
    assert_eq!(same.digest, f.registered.digest);
    let scope: String = sqlx::query_scalar("SELECT scope FROM bpim.cases WHERE id=$1")
        .bind(neighbor.id.0.to_string())
        .fetch_one(&mut f.src.admin)
        .await
        .unwrap();
    let member = f.store.path().join("blobs").join(scope).join(&same.digest);
    let neighbor_before = db_inventory(&mut f.src.admin, &neighbor).await;
    assert_eq!(fs::read(&member).unwrap(), bytes);

    let case = &f.src.case;
    let owner = &f.src.session;
    let entry = &f.ticket.entry;
    let t = Target::new(&f.ticket).await;
    t.copy(&f).await.unwrap();
    assert!(owner.retire_case(case, entry, "forget").await.is_err());
    t.verify(&f).await.unwrap();
    assert!(
        f.src
            .worker
            .retire_case(case, entry, "forget")
            .await
            .is_err()
    );
    assert!(
        f.src
            .reviewer
            .retire_case(case, entry, "forget")
            .await
            .is_err()
    );
    assert!(
        f.src
            .provider
            .authenticate("other-key")
            .unwrap()
            .retire_case(case, entry, "forget")
            .await
            .is_err()
    );
    let mut stale = case.clone();
    stale.generation += 1;
    assert!(owner.retire_case(&stale, entry, "forget").await.is_err());
    let mut wrong = entry.clone();
    wrong.cut.seq += 1;
    assert!(owner.retire_case(case, &wrong, "forget").await.is_err());
    assert!(owner.retire_case(&neighbor, entry, "forget").await.is_err());
    assert!(
        owner
            .workflow(
                case,
                "retire",
                "forget",
                json!({"verified":true,"path":".."})
            )
            .await
            .is_err()
    );
    let before = db_inventory(&mut f.src.admin, case).await;
    let mut runtime = PgConnection::connect(&f.src.app).await.unwrap();
    for sql in [
        "DELETE FROM bpim.journal",
        "UPDATE bpim.retirements SET cleaned=true",
        "DELETE FROM bpim.restore_proofs",
        "UPDATE bpim.cases SET state='retired'",
    ] {
        let denial = sqlx::query(sql).execute(&mut runtime).await.unwrap_err();
        assert_eq!(
            denial.as_database_error().unwrap().code().as_deref(),
            Some("42501")
        );
    }
    let refused =
        sqlx::query("SELECT bpim.retire_step($1,'outsider','forged','{}','{}','purge','{}')")
            .bind(case.id.0.to_string())
            .execute(&mut runtime)
            .await
            .unwrap_err();
    assert_eq!(
        refused.as_database_error().unwrap().code().as_deref(),
        Some("BP002")
    );
    let source_id = case.id.0.to_string();
    let proof: Value = sqlx::query_scalar("SELECT proof FROM bpim.restore_proofs WHERE case_id=$1")
        .bind(&source_id)
        .fetch_one(&mut f.src.admin)
        .await
        .unwrap();
    let mut fake = proof.clone();
    fake["destination"] = json!(uuid::Uuid::new_v4());
    for value in [&fake, &proof] {
        sqlx::query("UPDATE bpim.restore_proofs SET proof=$2 WHERE case_id=$1")
            .bind(&source_id)
            .bind(value)
            .execute(&mut f.src.admin)
            .await
            .unwrap();
        if value == &fake {
            assert!(owner.retire_case(case, entry, "forget").await.is_err());
        }
    }
    for role in ["bpim_importer", "bpim_verifier", "bpim_storage"] {
        let mut db = PgConnection::connect(&f.src.app.replace("bpim_app", role))
            .await
            .unwrap();
        let denial = sqlx::query("SELECT bpim.retire_step('x','x','x','{}','{}','purge','{}')")
            .execute(&mut db)
            .await
            .unwrap_err();
        assert_eq!(
            denial.as_database_error().unwrap().code().as_deref(),
            Some("42501")
        );
    }
    let private = f.bundle.join("private/resume.bin");
    let original = fs::read(&private).unwrap();
    secure(&private, b"changed before intent");
    assert!(owner.retire_case(case, entry, "forget").await.is_err());
    assert_eq!(record_count(&mut f.src.admin, "retirements").await, 0);
    assert_eq!(db_inventory(&mut f.src.admin, case).await, before);
    secure(&private, &original);
    let objects = f
        .store
        .path()
        .join("blobs")
        .join(f.ticket.scope_id.to_string());
    let object = objects.join(&same.digest);
    // The process exits before the HTTP response at each committed boundary.
    let mut expected = before.clone();
    for (boundary, state) in [
        ("intent", "retiring"),
        ("purge", "retired"),
        ("cleanup", "retired"),
    ] {
        crash_retirement(&f, boundary).await;
        let observed = owner.archive_status(case, entry.cut.seq).await.unwrap();
        assert_eq!(observed["state"], state);
        assert_eq!(observed["cleanup_completed"], boundary == "cleanup");
        assert!(owner.retire_case(case, entry, "rival").await.is_err());
        let mut changed = entry.clone();
        changed.private_digest = "0".repeat(64);
        assert!(owner.retire_case(case, &changed, "forget").await.is_err());
        assert_eq!(
            db_inventory(&mut f.src.admin, &neighbor).await,
            neighbor_before
        );
        assert_eq!(fs::read(&member).unwrap(), bytes);
        if boundary == "intent" {
            expected["case"]["state"] = json!("retiring");
            assert_eq!(db_inventory(&mut f.src.admin, case).await, expected);
            secure(&private, b"altered after intent");
            assert!(owner.retire_case(case, entry, "forget").await.is_err());
            secure(&private, &original);
            secure(&object, b"live mismatch");
            assert!(owner.retire_case(case, entry, "forget").await.is_err());
            secure(&object, bytes);
            let real: Value = sqlx::query_scalar(
                "SELECT result FROM bpim.receipts WHERE case_id=$1 AND key='call-first'",
            )
            .bind(&source_id)
            .fetch_one(&mut f.src.admin)
            .await
            .unwrap();
            sqlx::query(
                "UPDATE bpim.receipts SET result='{}' WHERE case_id=$1 AND key='call-first'",
            )
            .bind(&source_id)
            .execute(&mut f.src.admin)
            .await
            .unwrap();
            assert!(owner.retire_case(case, entry, "forget").await.is_err());
            sqlx::query("UPDATE bpim.receipts SET result=$2 WHERE case_id=$1 AND key='call-first'")
                .bind(&source_id)
                .bind(real)
                .execute(&mut f.src.admin)
                .await
                .unwrap();
            purge_barrier(&f).await;
            assert_eq!(db_inventory(&mut f.src.admin, case).await, expected);
            assert_eq!(fs::read(&object).unwrap(), bytes);
        } else {
            let purged = db_inventory(&mut f.src.admin, case).await;
            assert_eq!(purged["case"]["state"], "retired");
            for field in [
                "workers",
                "receipts",
                "journal",
                "leases",
                "revisions",
                "heads",
                "blobs",
            ] {
                assert_eq!(purged[field], json!([]), "{field}");
            }
            assert_eq!(purged["request"], before["request"]);
            if boundary == "purge" {
                assert_eq!(fs::read(&object).unwrap(), bytes);
                secure(&private, b"altered after commit");
                assert!(owner.retire_case(case, entry, "forget").await.is_err());
                assert_eq!(fs::read(&object).unwrap(), bytes);
                secure(&private, &original);
            } else {
                assert!(!objects.exists());
            }
        }
    }
    assert!(f.src.worker.open(&case.id).await.is_err());
    assert!(owner.ready(&case.id).await.is_err());
    assert!(
        owner
            .resolve(case, &serde_json::from_value(f.pin.clone()).unwrap())
            .await
            .is_err()
    );
    assert!(
        f.src
            .reviewer
            .workflow(case, "approve-plan", "approve", f.replay["approve"].clone())
            .await
            .is_err()
    );
    assert_eq!(record_count(&mut f.src.admin, "restore_proofs").await, 1);
    assert_eq!(record_count(&mut f.src.admin, "retirements").await, 1);
    assert_eq!(
        sqlx::query_scalar::<_, Value>("SELECT proof FROM bpim.restore_proofs WHERE case_id=$1")
            .bind(&source_id)
            .fetch_one(&mut f.src.admin)
            .await
            .unwrap(),
        proof
    );
    let answer = owner.retire_case(case, entry, "forget").await.unwrap();
    assert_eq!(answer["state"], "retired");
    assert_eq!(
        owner.retire_case(case, entry, "forget").await.unwrap(),
        answer
    );
    assert!(owner.retire_case(case, entry, "another").await.is_err());
    assert_eq!(
        owner.archive_status(case, entry.cut.seq).await.unwrap()["cleanup_completed"],
        true
    );
    assert_eq!(owner.open(&case.id).await.unwrap().state, "retired");
    assert!(
        owner
            .workflow(
                case,
                "invoke-definition",
                "call-first",
                f.replay["call"].clone()
            )
            .await
            .is_err()
    );
    assert!(
        f.src
            .worker
            .workflow(case, "claim", "prepare", f.claim.clone())
            .await
            .is_err()
    );
    assert_eq!(
        db_inventory(&mut f.src.admin, &neighbor).await,
        neighbor_before
    );
    assert_eq!(fs::read(member).unwrap(), bytes);
    assert!(
        !f.store
            .path()
            .join("blobs")
            .join(f.ticket.scope_id.to_string())
            .exists()
    );
    let retry = owner
        .provision(Provision {
            key: "setup".into(),
            title: "Workflow".into(),
        })
        .await
        .unwrap();
    assert_eq!(retry, owner.open(&case.id).await.unwrap());
    let mut changed_case = case.clone();
    changed_case.generation += 1;
    assert!(
        owner
            .retire_case(&changed_case, entry, "forget")
            .await
            .is_err()
    );
    assert_eq!(
        owner.restore_status(case).await.unwrap()["state"],
        "retired"
    );
    let transport = directory();
    let secret = directory();
    let key = secret.path().join("copy.key");
    secure(&key, &fs::read(&f.key).unwrap());
    copy_protected(&f.bundle, transport.path());
    let second = Target::new(&f.ticket).await;
    let replay = f.replay.clone();
    let id = case.id.clone();
    f.stop().await;
    import_package(
        &second.operator,
        transport.path(),
        &key,
        second.home.path(),
        &second.request,
    )
    .await
    .unwrap();
    let provider = second.reopen(&key).await;
    let session = provider.authenticate(OWNER).unwrap();
    let visible = session.open(&id).await.unwrap();
    for (k, a, r) in [
        ("call-first", "call", "response"),
        ("call-second", "second", "repeated"),
    ] {
        assert_eq!(
            session
                .workflow(&visible, "invoke-definition", k, replay[a].clone())
                .await
                .unwrap(),
            replay[r]
        );
    }
    provider.close().await;
}

// This executable hosts an isolated HTTP server. No exit hook is installed in
// the library's default storage or in the parent's embedded provider.
#[tokio::test]
async fn retirement_service_child() {
    let Ok(url) = std::env::var("BPIM_CHILD_DATABASE") else {
        return;
    };
    let base = std::env::var("BPIM_CHILD_ORIGIN").unwrap();
    let root = PathBuf::from(std::env::var_os("BPIM_CHILD_ROOT").unwrap());
    let key = PathBuf::from(std::env::var_os("BPIM_CHILD_KEY").unwrap());
    let mut storage = Storage::open(&root, &key).unwrap();
    storage.observe_retirement(|phase| {
        if std::env::var("BPIM_CHILD_BOUNDARY").as_deref() == Ok(phase) {
            std::process::exit(73);
        }
    });
    let provider = Provider::connect(Setup::config(&url, &base)).await.unwrap();
    provider.enable_archive(storage).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    fs::write(
        std::env::var_os("BPIM_CHILD_READY").unwrap(),
        listener.local_addr().unwrap().to_string(),
    )
    .unwrap();
    axum::serve(listener, router(provider)).await.unwrap();
}

async fn crash_retirement(f: &Fixture, boundary: &str) {
    let handoff = directory();
    let file = handoff.path().join("address");
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .kill_on_drop(true)
        .args(["--exact", "retirement_service_child", "--nocapture"])
        .env("BPIM_CHILD_DATABASE", &f.src.app)
        .env("BPIM_CHILD_ORIGIN", &f.src.base)
        .env("BPIM_CHILD_ROOT", f.store.path())
        .env("BPIM_CHILD_KEY", &f.key)
        .env("BPIM_CHILD_READY", &file)
        .env("BPIM_CHILD_BOUNDARY", boundary)
        .spawn()
        .unwrap();
    let result=tokio::time::timeout(std::time::Duration::from_secs(12), async {
        loop {
            if let Ok(addr) = fs::read_to_string(&file) && let Ok(socket)=addr.parse::<std::net::SocketAddr>() {
                let entry = &f.ticket.entry;
                let lost = reqwest::Client::new().post(format!("http://{socket}/bpim/v1/casefiles/{}/workflow/retire",f.src.case.id.0))
                    .bearer_auth(OWNER).header("idempotency-key","forget")
                    .json(&json!({"scope_id":f.ticket.scope_id,"generation":f.ticket.generation,"cut":entry.cut.seq,"handle":entry.handle,"locator":entry.locator,"inspection_digest":entry.public_digest,"private_digest":entry.private_digest}))
                    .send().await;
                if let Ok(response) = lost { panic!("unexpected reply at {boundary}: {}",response.text().await.unwrap()); }
                while child.try_wait().unwrap().is_none() { tokio::time::sleep(std::time::Duration::from_millis(20)).await; }
                return (socket,lost);
            }
            if child.try_wait().unwrap().is_some() { break; }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("service failed to start")
    }).await;
    let _ = child.start_kill();
    let status = child.wait().await.unwrap();
    let (socket, lost) = result.expect("retirement boundary");
    assert_eq!(status.code(), Some(73), "{boundary}: {lost:?}");
    assert!(lost.is_err());
    assert!(tokio::net::TcpStream::connect(socket).await.is_err());
}

async fn purge_barrier(f: &Fixture) {
    let admin_url = f.src.app.replace("bpim_app", "postgres");
    let mut gate = PgConnection::connect(&admin_url).await.unwrap();
    let mut monitor = PgConnection::connect(&admin_url).await.unwrap();
    ddl(&mut monitor,"CREATE FUNCTION public.abort_retire() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'deferred purge'; END $$; CREATE CONSTRAINT TRIGGER abort_retire AFTER UPDATE ON bpim.retirements DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.abort_retire()").await;
    let mut tx = gate.begin().await.unwrap();
    sqlx::query("LOCK TABLE bpim.journal IN SHARE MODE")
        .execute(&mut *tx)
        .await
        .unwrap();
    let id = f.src.case.id.0.to_string();
    let (error, ()) = tokio::join!(
        f.src
            .session
            .retire_case(&f.src.case, &f.ticket.entry, "forget"),
        async {
            locked(&mut monitor, "bpim_app").await;
            let can_progress = f.src.session.provision(Provision {
                key: "side-operation".into(),
                title: "parallel".into(),
            });
            tokio::time::timeout(std::time::Duration::from_secs(3), can_progress)
                .await
                .unwrap()
                .unwrap();
            let phase: String = sqlx::query_scalar("SELECT state FROM bpim.cases WHERE id=$1")
                .bind(&id)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            assert_eq!(phase, "retiring");
            let visible:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM bpim.receipts WHERE case_id=$1) AND EXISTS(SELECT FROM bpim.cuts WHERE case_id=$1)").bind(&id).fetch_one(&mut *tx).await.unwrap();
            assert!(visible);

            // Both competing operations queue behind the pending case row. The
            // deferred failure forces each new owner to observe the same intent.
            let (other, retry, ()) = tokio::join!(
                f.src
                    .session
                    .retire_case(&f.src.case, &f.ticket.entry, "contender"),
                f.src
                    .session
                    .retire_case(&f.src.case, &f.ticket.entry, "forget"),
                async {
                    tokio::time::timeout(std::time::Duration::from_secs(6),async {
                    loop {
                        let waiters:i64=sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE usename='bpim_app' AND cardinality(pg_blocking_pids(pid))>0").fetch_one(&mut monitor).await.unwrap();
                        if waiters>=3 { break; }
                        tokio::task::yield_now().await;
                    }
                }).await.expect("purge and both keys must actually wait");
                    tx.commit().await.unwrap();
                }
            );
            assert!(other.is_err() && retry.is_err());
        }
    );
    assert!(error.is_err());
    ddl(
        &mut monitor,
        "DROP TRIGGER abort_retire ON bpim.retirements; DROP FUNCTION public.abort_retire()",
    )
    .await;
}
