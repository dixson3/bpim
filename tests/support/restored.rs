//! Black-box managed admission using the same histories as the sealing suite.
use super::*;
#[path = "restored_live.rs"]
mod live;
#[path = "retirement.rs"]
mod retirement;

#[tokio::test]
async fn restored_retry() {
    let mut s = processes::retry_history().await;
    let root = ArchiveRoot::new();
    root.install(&s);
    let api = s.http.casefile().await.unwrap();
    let cut = api.process_checkpoint(&s.case).await.unwrap();
    let mut histories = Vec::new();
    for pin in cut["heads"].as_array().unwrap() {
        let id = pin["id"].as_str().unwrap();
        let rows = api.history(&s.case, id).await.unwrap();
        histories.push((id, rows));
    }
    let (_, issued) = sealing::published(&s, &root).await;
    let dest = Receiver::new(&root, &issued).await;
    disconnect(&mut s).await;
    dest.install(&dest.request).await.unwrap();
    let (provider, server) = dest.serve().await;
    let http = dest.client("owner-key");
    let owner = http.casefile().await.unwrap();
    let restored = owner.open(&s.case.id).await.unwrap();
    let observed = owner.process_checkpoint(&restored).await.unwrap();
    assert_eq!(observed["cursor"], cut["cursor"].as_i64().unwrap() + 2);
    assert_eq!(observed["heads"], cut["heads"]);
    for (id, rows) in histories {
        assert!(
            owner.history(&restored, id).await.unwrap() == rows,
            "historical revision changed"
        );
    }
    reconnect(&mut s).await;
    server.abort();
    let _ = server.await;
    provider.close().await;
    dest.db.close().await.unwrap();
    s.stop().await;
}

#[tokio::test]
async fn pending_continuation() {
    let mut s = Setup::start().await;
    let root = ArchiveRoot::new();
    root.install(&s);
    let d = continuation::held(&s, 300).await;
    let prior = s
        .agent
        .casefile()
        .await
        .unwrap()
        .recover_case(&s.case.id)
        .await
        .unwrap();
    let (_, issued) = sealing::published(&s, &root).await;
    let dest = Receiver::new(&root, &issued).await;
    disconnect(&mut s).await;
    dest.install(&dest.request).await.unwrap();
    let (provider, server) = dest.serve().await;
    let http = dest.client("owner-key");
    let owner = http.casefile().await.unwrap();
    let reviewer = dest.client("human-key");
    let human = reviewer.casefile().await.unwrap();
    let actor = dest.client("worker-key");
    let worker = actor.casefile().await.unwrap();
    let cut = owner.open(&s.case.id).await.unwrap();
    let view = worker.recover_case(&cut.id).await.unwrap();
    let mut archived = prior["bindings"].clone();
    let ownership = &mut archived[0]["ownership"]["current"];
    ownership["effective"] = json!("inert");
    ownership["deadline"] = Value::Null;
    ownership["original_active"] = json!(false);
    assert!(view["bindings"] == archived, "pending binding differs");
    let mut vote = continuation::decision(&cut, &view["bindings"][0], "approve");
    assert!(
        human
            .guarded("decide-plan", "authorize", &vote)
            .await
            .is_err()
    );
    reconnect(&mut s).await;
    let proof = dest.verify(&s, &root).await.unwrap();
    owner.activate(&cut, "next", &proof).await.unwrap();
    let live = owner.open(&s.case.id).await.unwrap();
    let before = worker.recover_case(&live.id).await.unwrap();
    vote.case = live.clone();
    assert!(
        human
            .guarded("decide-plan", "authorize", &vote)
            .await
            .is_err()
    );
    let mut cmd = d.command.clone();
    cmd.case = live.clone();
    for key in ["original", "different"] {
        assert!(worker.start_child(key, &cmd).await.is_err());
    }
    let after = worker.recover_case(&live.id).await.unwrap();
    assert_eq!(before["cursor"], after["cursor"]);
    assert!(
        before["bindings"] == after["bindings"],
        "stale authority changed pending history"
    );
    server.abort();
    let _ = server.await;
    provider.close().await;
    dest.db.close().await.unwrap();
    s.stop().await;
}

#[tokio::test]
async fn restored_observations() {
    let (mut s, commands) = generations::observed_history(true, true).await.unwrap();
    let root = ArchiveRoot::new();
    root.install(&s);
    let api = s.http.casefile().await.unwrap();
    let status = api.owner_status(&s.case, "ticket").await.unwrap();
    let outputs = &status["runs"]["approval"]["body"]["outputs"];
    assert_eq!(outputs.as_object().unwrap().len(), 4);
    let mut histories = Vec::new();
    for id in ["ticket", "publish"] {
        histories.push((id, api.history(&s.case, id).await.unwrap()));
    }
    let (_, issued) = sealing::published(&s, &root).await;
    let dest = Receiver::new(&root, &issued).await;
    disconnect(&mut s).await;
    dest.install(&dest.request).await.unwrap();
    let (provider, server) = dest.serve().await;
    let http = dest.client("owner-key");
    let owner = http.casefile().await.unwrap();
    let human = dest.client("human-key");
    let observer = human.casefile().await.unwrap();
    let cut = owner.open(&s.case.id).await.unwrap();
    assert_eq!(owner.owner_status(&cut, "ticket").await.unwrap(), status);
    for (id, expected) in histories {
        assert_eq!(owner.history(&cut, id).await.unwrap(), expected);
    }
    reconnect(&mut s).await;
    let permit = dest.verify(&s, &root).await.unwrap();
    owner
        .activate(&cut, "new-generation", &permit)
        .await
        .unwrap();
    let live = owner.open(&s.case.id).await.unwrap();
    let prior = owner.process_checkpoint(&live).await.unwrap();
    for (mut cmd, op, key) in commands
        .into_iter()
        .zip(["answer-request", "claim-observer", "submit-observer"])
        .zip(["yes", "grant", "observed"])
        .map(|((c, o), k)| (c, o, k))
    {
        cmd.case = live.clone();
        for k in [key, "fresh"] {
            assert!(observer.guarded(op, k, &cmd).await.is_err());
        }
    }
    assert_eq!(prior, owner.process_checkpoint(&live).await.unwrap());
    server.abort();
    let _ = server.await;
    provider.close().await;
    dest.db.close().await.unwrap();
    s.stop().await;
}
use bpim::archive::{
    Storage,
    restore::{
        Destination, ImportRequest, Ticket, import_package, installation_id, verify_restore,
    },
};
use sealing::ArchiveRoot;
use sqlx::{Connection as _, PgConnection};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};
use support::Cluster;
use tokio::net::TcpListener;

fn copy(source: &Path, dest: &Path) {
    for item in fs::read_dir(source).unwrap() {
        let item = item.unwrap();
        let p = item.path();
        let target = dest.join(item.file_name());
        if p.is_dir() {
            fs::create_dir(&target).unwrap();
            copy(&p, &target)
        } else {
            fs::copy(&p, &target).unwrap();
        }
        fs::set_permissions(target, fs::metadata(p).unwrap().permissions()).unwrap();
    }
}
fn protected(path: &Path, b: &[u8]) {
    fs::write(path, b).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
fn cli() -> Command {
    let mut command = Command::new(
        std::env::var_os("BPIM_TEST_INSTALLED_CLI")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_bpim").into()),
    );
    command.env_clear();
    command
}
fn operator(command: &mut Command) -> Value {
    let name = command
        .get_args()
        .next()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let reply = command.output().unwrap();
    assert!(
        reply.status.success(),
        "operator refused {name} {:?}",
        reply.status.code()
    );
    serde_json::from_slice(&reply.stdout).unwrap()
}

struct Receiver {
    cluster: Cluster,
    db: PgConnection,
    config: Config,
    request: ImportRequest,
    media: ArchiveRoot,
    secrets: ArchiveRoot,
    store: ArchiveRoot,
}
impl Receiver {
    async fn new(source: &ArchiveRoot, check: &Value) -> Self {
        let ticket: Ticket = serde_json::from_value(check["ticket"].clone()).unwrap();
        let cluster = Cluster::start().await;
        let root = cluster.url("postgres");
        bootstrap(&root).await.unwrap();
        install(&cluster.url("bpim_installer")).await.unwrap();
        let db = PgConnection::connect(&root).await.unwrap();
        let operator_url = cluster.url("bpim_importer");
        let observed = operator(
            cli()
                .arg("destination-id")
                .env("BPIM_IMPORT_DATABASE_URL", &operator_url),
        );
        let installation = installation_id(&operator_url).await.unwrap();
        assert_eq!(json!(installation), observed["installation"]);
        assert_ne!(installation, ticket.installation);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let mut config = Setup::config(&cluster.url("bpim_app"), &origin);
        for key in config.credentials.values_mut() {
            *key = format!("rotated-{key}");
        }
        let request = ImportRequest {
            destination: Destination {
                installation,
                origin,
                authority: ticket.authority.clone(),
            },
            ticket,
        };
        let media = ArchiveRoot::new();
        let secrets = ArchiveRoot::new();
        let store = ArchiveRoot::new();
        fs::remove_file(media.root().join("operator")).unwrap();
        fs::remove_file(store.root().join("operator")).unwrap();
        copy(&source.bundle(), media.root());
        protected(
            &secrets.root().join("operator"),
            &fs::read(source.root().join("operator")).unwrap(),
        );
        protected(
            &secrets.root().join("request"),
            &serde_json::to_vec(&request).unwrap(),
        );
        Self {
            cluster,
            db,
            config,
            request,
            media,
            secrets,
            store,
        }
    }
    fn key(&self) -> PathBuf {
        self.secrets.root().join("operator")
    }
    fn import_cli(&self) -> Value {
        operator(
            cli()
                .arg("import-case")
                .arg("--request")
                .arg(self.secrets.root().join("request"))
                .arg("--package")
                .arg(self.media.root())
                .env(
                    "BPIM_IMPORT_DATABASE_URL",
                    self.cluster.url("bpim_importer"),
                )
                .env("BPIM_ARCHIVE_ROOT", self.store.root())
                .env("BPIM_ARCHIVE_KEY_FILE", self.key()),
        )
    }
    async fn install(&self, spec: &ImportRequest) -> Result<Value, Error> {
        let receipt = import_package(
            &self.cluster.url("bpim_importer"),
            self.media.root(),
            &self.key(),
            self.store.root(),
            spec,
        )
        .await?;
        Ok(json!(receipt))
    }
    async fn verify(&self, s: &Setup, archive: &ArchiveRoot) -> Result<Value, Error> {
        verify_restore(
            &s.app.replace("bpim_app", "bpim_verifier"),
            &self.cluster.url("bpim_verifier"),
            archive.root(),
            &self.key(),
            self.store.root(),
            &self.request,
        )
        .await
    }
    async fn serve(&self) -> (Provider, tokio::task::JoinHandle<std::io::Result<()>>) {
        let listener = TcpListener::bind(self.config.origin.trim_start_matches("http://"))
            .await
            .unwrap();
        let provider = Provider::connect(Config {
            origin: self.config.origin.clone(),
            database_url: self.config.database_url.clone(),
            humans: self.config.humans.clone(),
            credentials: self.config.credentials.clone(),
        })
        .await
        .unwrap();
        provider
            .enable_archive(Storage::open(self.store.root(), &self.key()).unwrap())
            .unwrap();
        let server = tokio::spawn(axum::serve(listener, router(provider.clone())).into_future());
        (provider, server)
    }
    fn client(&self, key: &str) -> Client {
        Client::new(&self.config.origin, format!("rotated-{key}")).unwrap()
    }
}

async fn disconnect(s: &mut Setup) {
    s.take_offline().await;
    assert!(s.http.casefile().await.is_err());
    // This database is exclusively owned by this ephemeral fixture.
    let mut control = PgConnection::connect(
        &s.app
            .replace("bpim_app", "postgres")
            .replace("/postgres?", "/template1?"),
    )
    .await
    .unwrap();
    sqlx::query("ALTER DATABASE postgres ALLOW_CONNECTIONS false")
        .execute(&mut control)
        .await
        .unwrap();
    control.close().await.unwrap();
}
async fn reconnect(s: &mut Setup) {
    sqlx::query("ALTER DATABASE postgres ALLOW_CONNECTIONS true")
        .execute(&mut s.admin)
        .await
        .unwrap();
}
async fn exercise_delivery(held: bool) {
    let mut s = Setup::start().await;
    let root = ArchiveRoot::new();
    root.install(&s);
    let (expected, old_vote) = continuation::history_with_decision(&s, held).await;
    let ref_id = s.case.id.clone();
    let old = s
        .agent
        .casefile()
        .await
        .unwrap()
        .recover_starts(&ref_id)
        .await
        .unwrap();
    let origin = s.agent.casefile().await.unwrap();
    let parent_id = expected["bindings"][0]["parent"]["id"]["id"]
        .as_str()
        .unwrap();
    let original_call = origin.settlement_command(&ref_id, parent_id).await.unwrap();
    let ack_client = Client::new(&s.base, "other-key".into()).unwrap();
    let original_ack = ack_client
        .casefile()
        .await
        .unwrap()
        .guarded("complete", "settle", &original_call)
        .await
        .unwrap();
    let (_, issued) = sealing::published(&s, &root).await;
    let api = s.http.casefile().await.unwrap();
    let route = api.restore_status(&s.case).await.unwrap();
    assert_eq!(route["private_digest"], issued["private_digest"]);
    let dest = Receiver::new(&root, &issued).await;
    disconnect(&mut s).await;
    let admission = dest.import_cli();
    assert_eq!(admission, dest.install(&dest.request).await.unwrap());
    let (provider, server) = dest.serve().await;
    let actor = dest.client("worker-key");
    let http = dest.client("owner-key");
    let owner = http.casefile().await.unwrap();
    let current = owner.open(&ref_id).await.unwrap();
    assert_eq!(current.state, "replay-only");
    assert_ne!(current.address, s.case.address);
    assert_eq!(current.generation, s.case.generation);
    assert_eq!(current.id, s.case.id);
    let former = Client::new(&dest.config.origin, "owner-key".into()).unwrap();
    if let Ok(prior) = former.casefile().await {
        assert!(prior.open(&ref_id).await.is_err());
    }
    let worker = actor.casefile().await.unwrap();
    assert!(worker.restore_status(&current).await.is_err());
    let state = owner.restore_status(&current).await.unwrap();
    assert_eq!(state["state"], "replay-only");
    assert_eq!(state["scope_id"], issued["ticket"]["scope_id"]);
    assert_eq!(state["source_address"], s.case.address);
    let visible = worker.recover_case(&ref_id).await.unwrap();
    assert_eq!(visible["bindings"], expected["bindings"]);
    assert_eq!(visible["cursor"], expected["cursor"].as_i64().unwrap() + 2);
    let saved = worker.recover_starts(&ref_id).await.unwrap();
    let item = &saved["bindings"][0];
    assert_eq!(item["private"], old["bindings"][0]["private"]);
    assert_eq!(
        worker.replay_child_start(item).await.unwrap().value,
        item["private"]["value"]
    );
    assert!(owner.recover_starts(&ref_id).await.is_err());
    let parent = item["parent"]["id"]["id"].as_str().unwrap();
    let intent = worker.settlement_command(&ref_id, parent).await.unwrap();
    let outsider = dest.client("other-key");
    let caller = outsider.casefile().await.unwrap();
    let settled = caller.guarded("complete", "settle", &intent).await.unwrap();
    assert_eq!(settled, original_ack);
    assert_eq!(settled.value["audit"], item["delivery"]["audit"]);
    assert!(worker.guarded("complete", "settle", &intent).await.is_err());
    let projected = owner.recover_case(&ref_id).await.unwrap();
    let original = &projected["bindings"][0];
    if held {
        let mut vote = old_vote.clone().unwrap();
        vote.case = current.clone();
        let human = dest.client("human-key");
        let decision = human
            .casefile()
            .await
            .unwrap()
            .guarded("decide-plan", "authorized-continuation", &vote)
            .await
            .unwrap();
        assert_eq!(
            decision.value["decision"],
            original["continuation"]["decision"]["id"]
        );
    }
    assert!(owner.activate(&current, "promote", &issued).await.is_err());
    reconnect(&mut s).await;
    let report = operator(
        cli()
            .arg("verify-restore")
            .arg("--request")
            .arg(dest.secrets.root().join("request"))
            .env(
                "BPIM_VERIFY_SOURCE_URL",
                s.app.replace("bpim_app", "bpim_verifier"),
            )
            .env(
                "BPIM_VERIFY_DESTINATION_URL",
                dest.cluster.url("bpim_verifier"),
            )
            .env("BPIM_ARCHIVE_ROOT", root.root())
            .env("BPIM_ARCHIVE_KEY_FILE", dest.key())
            .env("BPIM_RESTORE_ROOT", dest.store.root()),
    );
    assert_eq!(report, dest.verify(&s, &root).await.unwrap());
    assert!(worker.activate(&current, "promote", &report).await.is_err());
    let mut forged = report.clone();
    forged["activation_permit"] = json!("d".repeat(64));
    assert!(
        owner
            .activate(&current, "invalid-permit", &forged)
            .await
            .is_err()
    );
    assert_eq!(owner.open(&ref_id).await.unwrap().state, "replay-only");
    let mut changed = report.clone();
    changed["private_digest"] = json!("f".repeat(64));
    assert!(owner.activate(&current, "promote", &changed).await.is_err());
    let ack = owner.activate(&current, "promote", &report).await.unwrap();
    assert_eq!(
        ack,
        owner.activate(&current, "promote", &report).await.unwrap()
    );
    assert!(owner.activate(&current, "second", &report).await.is_err());
    let active = owner.open(&ref_id).await.unwrap();
    assert_eq!(active.generation, 2);
    assert_eq!(
        owner.restore_status(&active).await.unwrap()["generation"],
        2
    );
    assert!(worker.recover_starts(&ref_id).await.is_err());
    let now = worker.recover_case(&ref_id).await.unwrap();
    assert_eq!(
        now["bindings"][0]["ownership"]["current"]["effective"],
        "prior-generation"
    );
    if held {
        let mut vote = old_vote.unwrap();
        vote.case = active.clone();
        let reviewer = dest.client("human-key");
        let human = reviewer.casefile().await.unwrap();
        for key in ["authorized-continuation", "new-continuation"] {
            assert!(human.guarded("decide-plan", key, &vote).await.is_err());
        }
    }
    let mut stale = intent.clone();
    stale.case = active.clone();
    for key in ["settle", "fresh-attempt"] {
        assert!(caller.guarded("complete", key, &stale).await.is_err());
    }
    assert_eq!(
        now["cursor"],
        worker.recover_case(&ref_id).await.unwrap()["cursor"]
    );
    server.abort();
    let _ = server.await;
    provider.close().await;
    let (reopened, srv) = dest.serve().await;
    let again = http.casefile().await.unwrap();
    assert_eq!(
        ack,
        again.activate(&current, "promote", &report).await.unwrap()
    );
    assert_eq!(again.open(&ref_id).await.unwrap(), active);
    srv.abort();
    let _ = srv.await;
    reopened.close().await;
    dest.db.close().await.unwrap();
    s.stop().await;
}

#[tokio::test]
async fn signed_inconsistent_receipt() {
    let mut s = Setup::start().await;
    let root = ArchiveRoot::new();
    root.install(&s);
    let base = activate(&s, true).await;
    let row = new_task(&s, &base, "unfinished").await;
    let _ = acquire(&s, &row).await;
    // Corrupt a restored source backup before the real publisher computes its cut.
    // Both profiles and the operator ticket will authenticate the same wrong actor.
    let n=sqlx::query("UPDATE bpim.receipts SET args=jsonb_set(args,'{_casefile,identity,actor}',to_jsonb('reviewer'::text)) WHERE operation='claim'").execute(&mut s.admin).await.unwrap().rows_affected();
    assert_eq!(n, 1);
    let (_, issued) = sealing::published(&s, &root).await;
    let mut dest = Receiver::new(&root, &issued).await;
    disconnect(&mut s).await;
    let pair =
        bpim::archive::read_resume(dest.media.root(), &dest.key(), &dest.request.ticket.entry)
            .unwrap();
    let receipt = pair.inventory["receipts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["operation"] == "claim")
        .unwrap();
    assert_ne!(
        receipt["args"]["_casefile"]["identity"]["actor"],
        receipt["principal"]
    );
    assert!(dest.install(&dest.request).await.is_err());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM bpim.cases")
            .fetch_one(&mut dest.db)
            .await
            .unwrap(),
        0
    );
    assert!(fs::read_dir(dest.store.root()).unwrap().next().is_none());
    reconnect(&mut s).await;
    dest.db.close().await.unwrap();
    s.stop().await;
}

#[tokio::test]
async fn pinned_admission() {
    let mut s = Setup::start().await;
    let root = ArchiveRoot::new();
    root.install(&s);
    activate(&s, true).await;
    let (_, check) = sealing::published(&s, &root).await;
    let dest = Receiver::new(&root, &check).await;
    let mut dest = dest;
    let mut invalid = dest.request.clone();
    invalid.destination.installation = invalid.ticket.installation;
    assert!(dest.install(&invalid).await.is_err());
    invalid = dest.request.clone();
    invalid.destination.origin = invalid.ticket.origin.clone();
    assert!(dest.install(&invalid).await.is_err());
    invalid = dest.request.clone();
    invalid.destination.authority.workers.clear();
    assert!(dest.install(&invalid).await.is_err());
    invalid = dest.request.clone();
    invalid.ticket.generation = 2;
    assert!(dest.install(&invalid).await.is_err());
    assert!(
        import_package(
            &dest.cluster.url("bpim_verifier"),
            dest.media.root(),
            &dest.key(),
            dest.store.root(),
            &dest.request
        )
        .await
        .is_err()
    );
    let bytes = dest.media.root().join("private/resume.bin");
    let mode = fs::metadata(&bytes).unwrap().permissions();
    let original = fs::read(&bytes).unwrap();
    let mut broken = original.clone();
    broken[0] ^= 1;
    protected(&bytes, &broken);
    fs::set_permissions(&bytes, mode.clone()).unwrap();
    assert!(dest.install(&dest.request).await.is_err());
    protected(&bytes, &original);
    fs::set_permissions(&bytes, mode).unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM bpim.cases")
            .fetch_one(&mut dest.db)
            .await
            .unwrap(),
        0
    );
    sqlx::raw_sql("CREATE FUNCTION public.pause_admission() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'simulated disconnect'; END $$; CREATE CONSTRAINT TRIGGER interrupt_admission AFTER INSERT ON bpim.restored DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.pause_admission()").execute(&mut dest.db).await.unwrap();
    assert!(dest.install(&dest.request).await.is_err());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM bpim.cases")
            .fetch_one(&mut dest.db)
            .await
            .unwrap(),
        0
    );
    sqlx::raw_sql(
        "DROP TRIGGER interrupt_admission ON bpim.restored; DROP FUNCTION public.pause_admission()",
    )
    .execute(&mut dest.db)
    .await
    .unwrap();
    let admitted = dest.install(&dest.request).await.unwrap();
    assert_eq!(admitted, dest.import_cli());
    let (p, job) = dest.serve().await;
    let http = dest.client("owner-key");
    let owner = http.casefile().await.unwrap();
    let receiving = owner.open(&s.case.id).await.unwrap();
    assert_eq!(
        owner.restore_status(&receiving).await.unwrap()["state"],
        "replay-only"
    );
    sqlx::raw_sql("CREATE FUNCTION public.reject_proof() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'lost proof'; END $$; CREATE CONSTRAINT TRIGGER stop_proof AFTER INSERT ON bpim.restore_proofs DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.reject_proof()").execute(&mut s.admin).await.unwrap();
    assert!(dest.verify(&s, &root).await.is_err());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM bpim.restore_proofs")
            .fetch_one(&mut s.admin)
            .await
            .unwrap(),
        0
    );
    sqlx::raw_sql(
        "DROP TRIGGER stop_proof ON bpim.restore_proofs; DROP FUNCTION public.reject_proof()",
    )
    .execute(&mut s.admin)
    .await
    .unwrap();
    let proof = dest.verify(&s, &root).await.unwrap();
    assert_eq!(proof, dest.verify(&s, &root).await.unwrap());
    assert!(
        verify_restore(
            &s.app,
            &dest.cluster.url("bpim_verifier"),
            root.root(),
            &dest.key(),
            dest.store.root(),
            &dest.request
        )
        .await
        .is_err()
    );
    sqlx::raw_sql("CREATE FUNCTION public.reject_activation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'lost activation'; END $$; CREATE CONSTRAINT TRIGGER stop_activation AFTER UPDATE ON bpim.restored DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.reject_activation()").execute(&mut dest.db).await.unwrap();
    assert!(
        owner
            .activate(&receiving, "open-live", &proof)
            .await
            .is_err()
    );
    assert_eq!(owner.open(&s.case.id).await.unwrap().state, "replay-only");
    sqlx::raw_sql(
        "DROP TRIGGER stop_activation ON bpim.restored; DROP FUNCTION public.reject_activation()",
    )
    .execute(&mut dest.db)
    .await
    .unwrap();
    let a = owner
        .activate(&receiving, "open-live", &proof)
        .await
        .unwrap();
    assert_eq!(
        a,
        owner
            .activate(&receiving, "open-live", &proof)
            .await
            .unwrap()
    );
    job.abort();
    let _ = job.await;
    p.close().await;
    dest.db.close().await.unwrap();
    s.stop().await;
}

#[tokio::test]
async fn held_delivery() {
    exercise_delivery(true).await;
}
#[tokio::test]
async fn straight_delivery() {
    exercise_delivery(false).await;
}
