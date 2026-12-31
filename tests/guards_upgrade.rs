#[allow(dead_code)]
#[path = "support/workflow.rs"]
mod fixture;
mod support;
use bpim::*;
use fixture::Setup;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use tokio::{net::TcpListener, process::Command};

async fn snapshot(admin: &mut PgConnection, id: &str) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_array(bpim.history($1),(SELECT jsonb_agg(s) FROM bpim_wire.scopes s))",
    )
    .bind(id)
    .fetch_one(admin)
    .await
    .unwrap()
}
async fn installer_v5(cluster: &support::Cluster) {
    bootstrap(&cluster.url("postgres")).await.unwrap();
    let mut db = PgConnection::connect(&cluster.url("bpim_installer"))
        .await
        .unwrap();
    for ddl in [
        include_str!("../src/install.sql"),
        include_str!("../src/workflow.sql"),
        include_str!("../src/archive.sql"),
        include_str!("../src/restore.sql"),
        include_str!("../src/retire.sql"),
        include_str!("../src/wire.sql"),
    ] {
        sqlx::raw_sql(ddl).execute(&mut db).await.unwrap();
    }
}
#[tokio::test]
async fn native_upgrade_is_rollback_safe() {
    let cluster = support::Cluster::start().await;
    installer_v5(&cluster).await;
    let installer = cluster.url("bpim_installer");
    let app = cluster.url("bpim_app");
    let mut admin = PgConnection::connect(&cluster.url("postgres"))
        .await
        .unwrap();
    let mut runtime = PgConnection::connect(&app).await.unwrap();
    let id: String =
        sqlx::query_scalar("SELECT bpim.provision('owner','old','Native','http://localhost')")
            .fetch_one(&mut runtime)
            .await
            .unwrap();
    let previous = snapshot(&mut admin, &id).await;
    assert!(
        Provider::connect(Setup::config(&app, "http://localhost"))
            .await
            .is_err()
    );
    sqlx::raw_sql("GRANT INSERT ON bpim.receipts TO bpim_app")
        .execute(&mut admin)
        .await
        .unwrap();
    assert!(install(&installer).await.is_err());
    sqlx::raw_sql("REVOKE INSERT ON bpim.receipts FROM bpim_app;
      CREATE FUNCTION public.reject_upgrade() RETURNS event_trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'interrupted'; END$$;
      CREATE EVENT TRIGGER reject_upgrade ON ddl_command_end WHEN TAG IN ('ALTER FUNCTION') EXECUTE FUNCTION public.reject_upgrade()").execute(&mut admin).await.unwrap();
    assert!(install(&installer).await.is_err());
    let version: i32 = sqlx::query_scalar("SELECT version FROM bpim.version")
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(version, 5);
    assert_eq!(previous, snapshot(&mut admin, &id).await);
    sqlx::raw_sql("DROP EVENT TRIGGER reject_upgrade;DROP FUNCTION public.reject_upgrade()")
        .execute(&mut admin)
        .await
        .unwrap();
    install(&installer).await.unwrap();
    install(&installer).await.unwrap();
    assert_eq!(previous, snapshot(&mut admin, &id).await);
    for stmt in [
        "INSERT INTO bpim.receipts DEFAULT VALUES",
        "DELETE FROM bpim.journal",
        "UPDATE bpim.current_resource SET rev=rev",
        "SELECT bpim.native_commit('a',1,'a','a','a','{}','{}','[]')",
    ] {
        assert_eq!(
            sqlx::query(stmt)
                .execute(&mut runtime)
                .await
                .unwrap_err()
                .as_database_error()
                .unwrap()
                .code()
                .as_deref(),
            Some("42501")
        );
    }
    sqlx::raw_sql("ALTER FUNCTION bpim.case_guard(text,integer,text,text,text) RESET search_path")
        .execute(&mut admin)
        .await
        .unwrap();
    assert!(
        Provider::connect(Setup::config(&app, "http://localhost"))
            .await
            .is_err()
    );
    assert!(install(&installer).await.is_err());
}

#[tokio::test]
#[ignore = "needs native v5 bpimd compiled from the catalog predecessor"]
async fn live_native_predecessor() {
    let binary = std::env::var("BPIM_TEST_V5_BINARY").unwrap();
    let cluster = support::Cluster::start().await;
    installer_v5(&cluster).await;
    let app = cluster.url("bpim_app");
    let installer = cluster.url("bpim_installer");
    let mut admin = PgConnection::connect(&cluster.url("postgres"))
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let base = format!("http://{address}");
    drop(listener);
    let config = Setup::config(&app, &base);
    use std::os::unix::fs::PermissionsExt;
    let archive = tempfile::tempdir_in("target").unwrap();
    let root = archive.path().canonicalize().unwrap();
    let key_file = root.join("key");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(&key_file, [9u8; 32]).unwrap();
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut previous = Command::new(binary)
        .env("BPIM_DATABASE_URL", &app)
        .env("BPIM_BASE_URL", &base)
        .env("BPIM_BIND", address.to_string())
        .env("BPIM_CREDENTIALS", json!(config.credentials).to_string())
        .env("BPIM_HUMANS", json!(config.humans).to_string())
        .env("BPIM_ARCHIVE_ROOT", &root)
        .env("BPIM_ARCHIVE_KEY_FILE", &key_file)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let user = Client::new(&base, "owner-key".into()).unwrap();
    let worker = Client::new(&base, "worker-key".into()).unwrap();
    let request = Provision {
        key: "predecessor".into(),
        title: "Before upgrade".into(),
    };
    for _ in 0..100 {
        if user.list().await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }
    let case = user.provision(&request).await.unwrap();
    let human = Client::new(&base, "human-key".into()).unwrap();
    let ordinary = human
        .provision_scope("ordinary", Default::default())
        .await
        .unwrap();
    let before = json!({"id":"plan","kind":"plan","body":{"goal":"first"}});
    let pin = user
        .workflow(&case, "put-revision", "first", before.clone())
        .await
        .unwrap();
    user.workflow(&case, "grant-worker", "worker", json!({"worker":"worker"}))
        .await
        .unwrap();
    let policy=user.workflow(&case,"configure-policy","gates",json!({"gates":{"review":{"required":true,"approvers":["reviewer","second"]}},"plan_gate":"review","legacy_base":null})).await.unwrap();
    let proposed = user
        .workflow(
            &case,
            "propose-plan",
            "proposal",
            json!({"base":policy["active"],"plan":pin}),
        )
        .await
        .unwrap();
    let decision =
        json!({"base":policy["active"],"proposal":proposed["proposal"],"decision":"approve"});
    let accepted = human
        .workflow(&case, "decide-plan", "approve", decision.clone())
        .await
        .unwrap();
    let create = json!({"id":"todo","plan":pin,"inputs":[],"guidance":[]});
    user.workflow(&case, "create-occurrence", "work", create)
        .await
        .unwrap();
    let ready = worker.ready(&case).await.unwrap();
    assert_eq!(ready.ready.len(), 1);
    let sealed = user
        .provision(&Provision {
            key: "old-archive".into(),
            title: "Archive v5".into(),
        })
        .await
        .unwrap();
    user.close_case(&sealed, "old-close", "done").await.unwrap();
    let cut = user.seal(&sealed, "old-seal").await.unwrap()["cut"]
        .as_i64()
        .unwrap();
    let export = user.export(&sealed, cut).await.unwrap();
    let proof = user.verify_archive(&sealed, cut).await.unwrap();
    previous.kill().await.unwrap();
    let id = case.id.0.to_string();
    let baseline = snapshot(&mut admin, &id).await;
    install(&installer).await.unwrap();
    install(&installer).await.unwrap();
    assert_eq!(baseline, snapshot(&mut admin, &id).await);
    let listener = TcpListener::bind(address).await.unwrap();
    let provider = Provider::connect(Setup::config(&app, &base)).await.unwrap();
    provider
        .enable_archive(bpim::archive::Storage::open(&root, &key_file).unwrap())
        .unwrap();
    let server = tokio::spawn(axum::serve(listener, router(provider.clone())).into_future());
    assert_eq!(user.export(&sealed, cut).await.unwrap(), export);
    assert_eq!(user.verify_archive(&sealed, cut).await.unwrap(), proof);
    assert_eq!(user.provision(&request).await.unwrap(), case);
    assert_eq!(
        user.workflow(&case, "put-revision", "first", before.clone())
            .await
            .unwrap(),
        pin
    );
    assert_eq!(
        human
            .provision_scope("ordinary", Default::default())
            .await
            .unwrap()
            .address,
        ordinary.address
    );
    assert_eq!(worker.ready(&case).await.unwrap(), ready);
    assert_eq!(
        human
            .workflow(&case, "decide-plan", "approve", decision)
            .await
            .unwrap(),
        accepted
    );
    let extension = user.casefile().await.unwrap();
    let enroll = GuardedCommand {
        case: case.clone(),
        expected: extension.guard_state(&case).await.unwrap(),
        input: json!({}),
    };
    extension.guarded("enroll", "adopt", &enroll).await.unwrap();
    assert_eq!(
        user.workflow(&case, "put-revision", "first", before)
            .await
            .unwrap(),
        pin
    );
    assert_eq!(
        extension.history(&case, "plan").await.unwrap()[0]
            .id
            .rev
            .to_string(),
        pin["rev"]
    );
    assert_eq!(worker.ready(&case).await.unwrap(), ready);
    assert!(
        user.workflow(
            &case,
            "put-revision",
            "legacy",
            json!({"id":"plan","kind":"plan","body":{}})
        )
        .await
        .is_err()
    );
    server.abort();
    let _ = server.await;
    provider.close().await;
}

#[tokio::test]
async fn guarded_predecessor_requires_exact_wire_and_function_before_v7() {
    let cluster = support::Cluster::start().await;
    installer_v5(&cluster).await;
    let installer = cluster.url("bpim_installer");
    let app = cluster.url("bpim_app");
    let mut db = PgConnection::connect(&installer).await.unwrap();
    sqlx::raw_sql(include_str!("../src/guards.sql"))
        .execute(&mut db)
        .await
        .unwrap();
    let mut runtime = PgConnection::connect(&app).await.unwrap();
    let id: String =
        sqlx::query_scalar("SELECT bpim.provision('owner','six','Original','http://localhost')")
            .fetch_one(&mut runtime)
            .await
            .unwrap();
    let mut admin = PgConnection::connect(&cluster.url("postgres"))
        .await
        .unwrap();
    let stored = snapshot(&mut admin, &id).await;
    let tamper = "GRANT INSERT ON bpim.leases TO bpim_app";
    sqlx::raw_sql(tamper).execute(&mut admin).await.unwrap();
    assert!(install(&installer).await.is_err());
    assert_eq!(
        sqlx::query_scalar::<_, i32>("SELECT version FROM bpim.version")
            .fetch_one(&mut admin)
            .await
            .unwrap(),
        6
    );
    sqlx::raw_sql("REVOKE INSERT ON bpim.leases FROM bpim_app")
        .execute(&mut admin)
        .await
        .unwrap();
    let previous = include_str!("../src/guards.sql");
    let start = previous.find("CREATE FUNCTION bpim.commit_work").unwrap();
    let ddl = previous[start..]
        .split("REVOKE ALL")
        .next()
        .unwrap()
        .replace(
            "CREATE FUNCTION bpim.commit_work",
            "CREATE OR REPLACE FUNCTION bpim.commit_work",
        );
    sqlx::raw_sql(&ddl.replace("BEGIN", "BEGIN\n  -- altered body"))
        .execute(&mut db)
        .await
        .unwrap();
    assert!(install(&installer).await.is_err());
    sqlx::raw_sql(&ddl).execute(&mut db).await.unwrap();
    sqlx::raw_sql("GRANT UPDATE ON bpim_wire.scopes TO bpim_app")
        .execute(&mut admin)
        .await
        .unwrap();
    assert!(install(&installer).await.is_err());
    sqlx::raw_sql("REVOKE UPDATE ON bpim_wire.scopes FROM bpim_app")
        .execute(&mut admin)
        .await
        .unwrap();
    install(&installer).await.unwrap();
    install(&installer).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i32>("SELECT version FROM bpim.version")
            .fetch_one(&mut admin)
            .await
            .unwrap(),
        7
    );
    assert_eq!(stored, snapshot(&mut admin, &id).await);
    assert!(
        sqlx::raw_sql("DELETE FROM bpim.leases")
            .execute(&mut runtime)
            .await
            .is_err()
    );
    assert!(
        sqlx::raw_sql("INSERT INTO bpim.receipts DEFAULT VALUES")
            .execute(&mut runtime)
            .await
            .is_err()
    );
}
