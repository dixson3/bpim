//! Destructive operations here target only the fresh per-test PostgreSQL cluster
//! and scope-qualified object directories created by this fixture.
use super::*;
use bpim::archive::Entry;

#[tokio::test]
async fn managed_retirement_child() {
    let Some(base) = std::env::var_os("BPIM_TEST_RETIRE_ORIGIN") else {
        return;
    };
    let origin = base.into_string().unwrap();
    let node = Provider::connect(Setup::config(
        &std::env::var("BPIM_TEST_RETIRE_APP").unwrap(),
        &origin,
    ))
    .await
    .unwrap();
    let root = PathBuf::from(std::env::var_os("BPIM_TEST_RETIRE_STORE").unwrap());
    let mut archive = Storage::open(&root, &root.join("operator")).unwrap();
    archive.observe_retirement(|stage| {
        if std::env::var("BPIM_TEST_RETIRE_EXIT").unwrap() == stage {
            std::process::exit(77)
        }
    });
    node.enable_archive(archive).unwrap();
    let socket = TcpListener::bind(origin.trim_start_matches("http://"))
        .await
        .unwrap();
    fs::write(
        std::env::var_os("BPIM_TEST_RETIRE_READY").unwrap(),
        b"ready",
    )
    .unwrap();
    axum::serve(socket, router(node)).await.unwrap();
}

async fn interrupt(s: &mut Setup, store: &ArchiveRoot, stage: &str, entry: &Entry, proof: &Value) {
    s.take_offline().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ready");
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .kill_on_drop(true)
        .args(["--exact", "restored::retirement::managed_retirement_child"])
        .env("BPIM_TEST_RETIRE_APP", &s.app)
        .env("BPIM_TEST_RETIRE_ORIGIN", &s.base)
        .env("BPIM_TEST_RETIRE_STORE", store.root())
        .env("BPIM_TEST_RETIRE_EXIT", stage)
        .env("BPIM_TEST_RETIRE_READY", &path)
        .spawn()
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        while !path.is_file() {
            assert!(child.try_wait().unwrap().is_none());
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let client = Client::new(&s.base, "owner-key".into()).unwrap();
        assert!(
            client
                .casefile()
                .await
                .unwrap()
                .retire(&s.case, "retire-cut", entry, proof)
                .await
                .is_err()
        );
        assert_eq!(child.wait().await.unwrap().code(), Some(77));
    })
    .await
    .expect("committed phase was not reached");
    s.restart_with(Setup::config(&s.app, &s.base)).await;
    store.install(s);
}

async fn facts(db: &mut PgConnection, id: &str) -> Value {
    sqlx::query_scalar("SELECT jsonb_build_object(
        'state',state,
        'journal',(SELECT count(*) FROM bpim.journal WHERE case_id=c.id),
        'revisions',(SELECT count(*) FROM bpim.revisions WHERE scope=c.scope),
        'receipts',(SELECT count(*) FROM bpim.receipts WHERE case_id=c.id),
        'intent',(SELECT count(*) FROM bpim.retirements WHERE case_id=c.id),
        'proof',(SELECT count(*) FROM bpim.restore_proofs WHERE case_id=c.id),
        'entry',(SELECT count(*) FROM bpim.catalog WHERE case_id=c.id),
        'ticket',(SELECT count(*) FROM bpim.integrity WHERE case_id=c.id)) FROM bpim.cases c WHERE id=$1")
    .bind(id).fetch_one(db).await.unwrap()
}

#[tokio::test]
async fn verified_held_retirement() {
    let mut s = Setup::start().await;
    let root = ArchiveRoot::new();
    root.install(&s);
    let expected = continuation::history(&s, true).await;
    let api = s.http.casefile().await.unwrap();
    let submitter = Client::new(&s.base, "other-key".into()).unwrap();
    let settlement = s
        .agent
        .casefile()
        .await
        .unwrap()
        .settlement_command(
            &s.case.id,
            expected["bindings"][0]["parent"]["id"]["id"]
                .as_str()
                .unwrap(),
        )
        .await
        .unwrap();
    let original = submitter
        .casefile()
        .await
        .unwrap()
        .guarded("complete", "settle", &settlement)
        .await
        .unwrap();
    let neighbor = s
        .session
        .provision(Provision {
            key: "adjacent".into(),
            title: "Adjacent".into(),
        })
        .await
        .unwrap();
    api.guarded(
        "enroll",
        "managed-neighbor",
        &cmd(
            &neighbor,
            api.guard_state(&neighbor).await.unwrap(),
            json!({}),
        ),
    )
    .await
    .unwrap();
    let bytes = b"same bytes across independent scopes";
    let object = api.register_blob(&s.case, "kept", bytes).await.unwrap();
    let other = api
        .register_blob(&neighbor, "neighbor-blob", bytes)
        .await
        .unwrap();
    assert_eq!(other.value, object.value);
    let saved = s
        .agent
        .casefile()
        .await
        .unwrap()
        .recover_starts(&s.case.id)
        .await
        .unwrap();
    let (cut, issued) = sealing::published(&s, &root).await;
    let first = Receiver::new(&root, &issued).await;
    let entry = &first.request.ticket.entry;
    let folder = root.root().join("blobs");
    let blob = folder
        .join(first.request.ticket.scope_id.to_string())
        .join(object.value["$blob"]["digest"].as_str().unwrap());
    let adjacent = folder
        .join(
            neighbor
                .address
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap(),
        )
        .join(blob.file_name().unwrap());
    assert_eq!(fs::read(&blob).unwrap(), bytes);
    assert_eq!(fs::read(&adjacent).unwrap(), bytes);
    let owner = s.http.casefile().await.unwrap();
    assert!(
        s.agent
            .casefile()
            .await
            .unwrap()
            .recover_starts(&s.case.id)
            .await
            .is_err()
    );
    assert!(
        owner
            .register_blob(&s.case, "sealed-mutation", b"denied")
            .await
            .is_err()
    );
    let mut missing = json!({"state":"restore-verified","case_id":s.case.id,"scope_id":first.request.ticket.scope_id,"destination":first.request.destination.installation,"cut":cut,"private_digest":entry.private_digest,"activation_permit":"a".repeat(64)});
    assert!(
        owner
            .retire(&s.case, "retire-cut", entry, &missing)
            .await
            .is_err()
    );
    disconnect(&mut s).await;
    first.import_cli();
    let (provider, server) = first.serve().await;
    let target = first.client("worker-key");
    let worker = target.casefile().await.unwrap();
    let replay = worker.open(&s.case.id).await.unwrap();
    assert_eq!(replay.state, "replay-only");
    assert!(worker.recover_case(&s.case.id).await.unwrap()["bindings"] == expected["bindings"]);
    let replay_intent = worker
        .settlement_command(
            &s.case.id,
            expected["bindings"][0]["parent"]["id"]["id"]
                .as_str()
                .unwrap(),
        )
        .await
        .unwrap();
    let replay_client = first.client("other-key");
    assert_eq!(
        original,
        replay_client
            .casefile()
            .await
            .unwrap()
            .guarded("complete", "settle", &replay_intent)
            .await
            .unwrap()
    );
    let recovered = worker.recover_starts(&s.case.id).await.unwrap();
    assert!(saved["bindings"][0]["private"] == recovered["bindings"][0]["private"]);
    assert_eq!(
        worker
            .replay_child_start(&recovered["bindings"][0])
            .await
            .unwrap()
            .value,
        saved["bindings"][0]["private"]["value"]
    );
    reconnect(&mut s).await;
    let report = first.verify(&s, &root).await.unwrap();
    let destination = first.client("owner-key");
    let installed = destination.casefile().await.unwrap();
    installed
        .activate(&replay, "destination-live", &report)
        .await
        .unwrap();
    assert_eq!(installed.open(&s.case.id).await.unwrap().generation, 2);
    s.restart_with(Setup::config(&s.app, &s.base)).await;
    root.install(&s);
    let src = s.http.casefile().await.unwrap();
    let source_id = s.case.id.0.to_string();
    let before = facts(&mut s.admin, &source_id).await;
    let retained_sql = "SELECT jsonb_build_array(c.id,c.scope,c.address,c.generation,c.owner_id,i.ticket,p.proof,a.entry) FROM bpim.cases c JOIN bpim.integrity i ON c.id=i.case_id JOIN bpim.restore_proofs p ON c.id=p.case_id JOIN bpim.catalog a ON c.id=a.case_id WHERE c.id=$1";
    let ledger: Value = sqlx::query_scalar(retained_sql)
        .bind(&source_id)
        .fetch_one(&mut s.admin)
        .await
        .unwrap();
    assert_eq!(before["proof"], 1);
    missing = report.clone();
    missing["activation_permit"] = json!("b".repeat(64));
    let mut stale = report.clone();
    stale["destination"] = json!(Uuid::new_v4());
    assert!(
        src.retire(&s.case, "retire-cut", entry, &stale)
            .await
            .is_err()
    );
    assert!(
        src.retire(&s.case, "retire-cut", entry, &missing)
            .await
            .is_err()
    );
    assert!(
        s.agent
            .casefile()
            .await
            .unwrap()
            .retire(&s.case, "retire-cut", entry, &report)
            .await
            .is_err()
    );
    let mut wrong = s.case.clone();
    wrong.generation += 1;
    assert!(
        src.retire(&wrong, "retire-cut", entry, &report)
            .await
            .is_err()
    );
    for field in ["handle", "locator", "public_digest", "private_digest"] {
        let mut changed = json!(entry);
        changed[field] = json!("f".repeat(64));
        let mismatch: Entry = serde_json::from_value(changed).unwrap();
        assert!(
            src.retire(&s.case, "retire-cut", &mismatch, &report)
                .await
                .is_err()
        );
    }
    let mut wrong_cut = entry.clone();
    wrong_cut.cut.seq += 1;
    assert!(
        src.retire(&s.case, "retire-cut", &wrong_cut, &report)
            .await
            .is_err()
    );
    assert!(
        src.retire(&s.case, "validate", entry, &report)
            .await
            .is_err()
    );
    let pair = root.bundle();
    let private = pair.join("private/resume.bin");
    let packet = fs::read(&private).unwrap();
    let manifest = pair.join("inspection/manifest.json");
    let inspection = fs::read(&manifest).unwrap();
    let mutate = |path: &Path| {
        let mut data = fs::read(path).unwrap();
        data[0] ^= 1;
        fs::write(path, data).unwrap();
    };
    mutate(&manifest);
    assert!(
        src.retire(&s.case, "retire-cut", entry, &report)
            .await
            .is_err()
    );
    mutate(&manifest);
    mutate(&private);
    assert!(
        src.retire(&s.case, "retire-cut", entry, &report)
            .await
            .is_err()
    );
    mutate(&private);
    mutate(&blob);
    assert!(
        src.retire(&s.case, "retire-cut", entry, &report)
            .await
            .is_err()
    );
    mutate(&blob);
    assert_eq!(facts(&mut s.admin, &source_id).await, before);
    for (boundary, state) in [
        ("intent", "retiring"),
        ("purge", "retired"),
        ("cleanup", "retired"),
    ] {
        interrupt(&mut s, &root, boundary, entry, &report).await;
        let reader = s.http.casefile().await.unwrap();
        let status = reader.archive_status(&s.case, cut).await.unwrap();
        let audit = reader.restore_status(&s.case).await.unwrap();
        assert_eq!(audit["state"], state);
        assert_eq!(audit["destination"], report["destination"]);
        assert_eq!(audit["private_digest"], entry.private_digest);
        assert!(
            reader
                .retire(&s.case, "retire-cut", entry, &stale)
                .await
                .is_err()
        );
        assert_eq!(status["state"], state);
        assert_eq!(status["cleanup_completed"], boundary == "cleanup");
        assert!(
            reader
                .retire(&s.case, "different-key", entry, &report)
                .await
                .is_err()
        );
        assert!(reader.recover_case(&s.case.id).await.is_err());
        assert!(reader.history(&s.case, "plan").await.is_err());
        assert!(reader.export(&s.case, "issue", cut).await.is_err());
        assert!(reader.register_blob(&s.case, "kept", bytes).await.is_err());
        let mut changed = entry.clone();
        changed.public_digest = "1".repeat(64);
        assert!(
            reader
                .retire(&s.case, "retire-cut", &changed, &report)
                .await
                .is_err()
        );
        let observed = facts(&mut s.admin, &source_id).await;
        assert!(
            ledger
                == sqlx::query_scalar::<_, Value>(retained_sql)
                    .bind(&source_id)
                    .fetch_one(&mut s.admin)
                    .await
                    .unwrap()
        );
        if boundary == "intent" {
            // Fault injection only on the disposable source. A changed, previously
            // verified attestation must not authorize the next locked phase.
            let id = s.case.id.0.to_string();
            let auth: Value =
                sqlx::query_scalar("SELECT proof FROM bpim.restore_proofs WHERE case_id=$1")
                    .bind(&id)
                    .fetch_one(&mut s.admin)
                    .await
                    .unwrap();
            let mut changed = auth.clone();
            changed["destination"] = json!(Uuid::new_v4());
            for value in [changed, auth] {
                sqlx::query("UPDATE bpim.restore_proofs SET proof=$2 WHERE case_id=$1")
                    .bind(&id)
                    .bind(&value)
                    .execute(&mut s.admin)
                    .await
                    .unwrap();
                if value["destination"] != report["destination"] {
                    assert!(
                        reader
                            .retire(&s.case, "retire-cut", entry, &report)
                            .await
                            .is_err()
                    );
                }
            }
            assert_eq!(observed["revisions"], before["revisions"]);
            assert_eq!(observed["receipts"], before["receipts"]);
            mutate(&private);
            assert!(
                reader
                    .retire(&s.case, "retire-cut", entry, &report)
                    .await
                    .is_err()
            );
            mutate(&private);
            mutate(&blob);
            assert!(
                reader
                    .retire(&s.case, "retire-cut", entry, &report)
                    .await
                    .is_err()
            );
            mutate(&blob);
            assert_eq!(observed, facts(&mut s.admin, &source_id).await);
        } else {
            assert_eq!(
                observed,
                json!({"state":"retired","journal":0,"receipts":0,"revisions":0,"intent":1,"proof":1,"entry":1,"ticket":1})
            );
        }
        if boundary == "purge" {
            mutate(&private);
            assert!(
                reader
                    .retire(&s.case, "retire-cut", entry, &report)
                    .await
                    .is_err()
            );
            mutate(&private);
        }
        assert_eq!(blob.exists(), boundary != "cleanup");
        assert_eq!(fs::read(&adjacent).unwrap(), bytes);
    }
    let tail = s.http.casefile().await.unwrap();
    let ack = tail
        .retire(&s.case, "retire-cut", entry, &report)
        .await
        .unwrap();
    assert_eq!(
        ack,
        tail.retire(&s.case, "retire-cut", entry, &report)
            .await
            .unwrap()
    );
    assert_eq!(ack.value["state"], "retired");
    assert_eq!(ack.value["id"], json!(s.case.id));
    assert!(fs::read(&private).unwrap() == packet);
    assert!(fs::read(&manifest).unwrap() == inspection);
    let intent: Value =
        sqlx::query_scalar("SELECT to_jsonb(r) FROM bpim.retirements r WHERE case_id=$1")
            .bind(&source_id)
            .fetch_one(&mut s.admin)
            .await
            .unwrap();
    let meta: Value = serde_json::from_str(
        intent["request_key"]
            .as_str()
            .unwrap()
            .strip_prefix("casefile/1:")
            .unwrap(),
    )
    .unwrap();
    assert!(
        intent["evidence"] == ledger[6]
            && intent["terminal"] == ack.value
            && intent["cleaned"] == true
    );
    assert!(
        meta["reply"]["callId"] == json!(ack.call_id)
            && meta["reply"]["transaction"] == json!(ack.transaction)
            && meta["reply"]["cause"] == ack.cause
            && meta["key"] == "retire-cut"
    );
    assert_eq!(
        tail.register_blob(&neighbor, "neighbor-blob", bytes)
            .await
            .unwrap(),
        other
    );
    // Copy again from the original surviving pair with the source endpoint down.
    s.take_offline().await;
    let second = Receiver::new(&root, &issued).await;
    assert_ne!(
        second.request.destination.installation,
        first.request.destination.installation
    );
    second.import_cli();
    let (provider2, server2) = second.serve().await;
    let recovery = second.client("owner-key");
    let independent = recovery.casefile().await.unwrap();
    let replay_copy = independent.open(&s.case.id).await.unwrap();
    assert_eq!(replay_copy.state, "replay-only");
    assert_ne!(replay_copy.address, replay.address);
    assert!(
        independent
            .activate(&replay_copy, "wrong-destination", &report)
            .await
            .is_err()
    );
    assert_eq!(independent.open(&s.case.id).await.unwrap(), replay_copy);
    let again = second.client("worker-key");
    let user = again.casefile().await.unwrap();
    assert_eq!(user.open(&s.case.id).await.unwrap().id, s.case.id);
    assert!(user.recover_case(&s.case.id).await.unwrap()["bindings"] == expected["bindings"]);
    let restored_command = user
        .settlement_command(
            &s.case.id,
            expected["bindings"][0]["parent"]["id"]["id"]
                .as_str()
                .unwrap(),
        )
        .await
        .unwrap();
    let replay_submitter = second.client("other-key");
    assert_eq!(
        original,
        replay_submitter
            .casefile()
            .await
            .unwrap()
            .guarded("complete", "settle", &restored_command)
            .await
            .unwrap()
    );
    let after = user.recover_starts(&s.case.id).await.unwrap();
    assert!(after["bindings"][0]["private"] == saved["bindings"][0]["private"]);
    server.abort();
    server2.abort();
    let _ = server.await;
    let _ = server2.await;
    provider.close().await;
    provider2.close().await;
    first.db.close().await.unwrap();
    second.db.close().await.unwrap();
    s.stop().await;
}
