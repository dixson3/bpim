//! Run through conformance/run. Only this process owns the provider URL and credential.
use bpim::*;
use std::process::Command;
use uuid::Uuid;
#[path = "../support/mod.rs"]
mod support;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires staged upstream gate and Node"]
async fn upstream() {
    let cluster = support::Cluster::start().await;
    bootstrap(&cluster.url("postgres")).await.unwrap();
    install(&cluster.url("bpim_installer")).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let origin = format!("http://{addr}");
    drop(listener);
    let token = Uuid::new_v4().to_string();
    let observer = Uuid::new_v4().to_string();
    let provider = Provider::connect(Config {
        database_url: cluster.url("bpim_app"),
        origin: origin.clone(),
        credentials: [
            ("alice".into(), token.clone()),
            ("observer".into(), observer.clone()),
        ]
        .into(),
        humans: [("alice".into())].into(),
    })
    .await
    .unwrap();
    let alice = provider.authenticate(&token).unwrap();
    let client = Client::new(&origin, token.clone()).unwrap();
    std::fs::write(".h/observations", "").unwrap();
    for path in [".h/restart.request", ".h/restart.ready", ".h/process.json"] {
        if std::path::Path::new(path).exists() {
            std::fs::remove_file(path).unwrap();
        }
    }
    let mut driver = Command::new(".h/node");
    driver
        .arg("conformance/drive.mjs")
        .env("BPIM_SECRET", &token);
    let protected = alice
        .provision(Provision {
            key: "protected".into(),
            title: "Protected case".into(),
        })
        .await
        .unwrap();
    driver.env("protected", &protected.address);
    // Keep the direct suite in upstream order. Later media and export cases
    // consume its seeds. Each bulk load starts in its own allocation so that
    // records from earlier scenarios cannot leak into the transfer envelope.
    let list: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(".h/cases.json").unwrap()).unwrap();
    let focus = std::env::var("GATE_CASE").unwrap_or_default();
    let policy = ScopePolicy {
        current_only: true,
        retention: Some(2),
        snapshots: Some(2),
        ..Default::default()
    };
    let ordinary = alice
        .provision_scope("ordinary", policy.clone())
        .await
        .unwrap();
    driver.env("ordinary", &ordinary.address);
    let mut loads = Vec::new();
    for (index, case) in list.iter().enumerate() {
        let label = case["label"].as_str().unwrap();
        if label.starts_with("import") && (focus.is_empty() || label == focus) {
            let src = alice
                .provision_scope(&format!("transfer-{index}"), policy.clone())
                .await
                .unwrap();
            loads.push(src.address);
        }
    }
    driver.env("BPIM_GATE_SCOPES", serde_json::to_string(&loads).unwrap());
    for variant in ["restricted", "reader", "writer"] {
        let policy = ScopePolicy {
            restricted: variant == "restricted",
            current_only: variant == "restricted",
            read_only: variant == "reader",
            selectors: variant != "restricted",
            ..Default::default()
        };
        let scope = alice.provision_scope(variant, policy).await.unwrap();
        driver.env(variant, scope.address);
    }
    let witness = alice
        .provision_scope("restart", ScopePolicy::default())
        .await
        .unwrap();
    driver.env("BPIM_WITNESS", &witness.address);
    let audit = alice
        .provision_scope(
            "assertions",
            ScopePolicy {
                selectors: true,
                readers: vec!["observer".into()],
                ..ScopePolicy::default()
            },
        )
        .await
        .unwrap();
    driver
        .env("BPIM_PROBE_SCOPE", &audit.address)
        .env("BPIM_OBSERVER", &observer);
    provider.close().await;
    let db = cluster.url("bpim_app");
    let binary = std::env::var_os("BPIM_INSTALL_ROOT")
        .map(|root| std::path::PathBuf::from(root).join("bin/bpimd"))
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_bpimd").into());
    let binary = binary.canonicalize().unwrap();
    if let Some(work) = std::env::var_os("BPIM_QUALIFICATION_DIR") {
        assert_eq!(
            binary,
            std::path::PathBuf::from(work).join("installed/bin/bpimd")
        );
    }
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(4))
        .build()
        .unwrap();
    let launch = || {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(".h/observations")
            .unwrap();
        tokio::process::Command::new(&binary)
            .env("BPIM_DATABASE_URL", &db)
            .env("BPIM_BASE_URL", &origin)
            .env("BPIM_BIND", &addr)
            .env(
                "BPIM_CREDENTIALS",
                serde_json::json!({"alice":token,"observer":observer}).to_string(),
            )
            .env("BPIM_HUMANS", r#"["alice"]"#)
            .env("BPIM_HTTP_RECEIPTS", "1")
            .env_remove("BPIM_ARCHIVE_ROOT")
            .env_remove("BPIM_ARCHIVE_KEY_FILE")
            .stderr(log)
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    };
    let mut server = launch();
    let first = wait_ready(&mut server, &binary, &origin, &http).await;
    client
        .show(&protected.address, "casefile", None)
        .await
        .unwrap();
    // A durable witness is in an independent ordinary scope on this installation.
    let probe = format!("{}restart-record", witness.address);
    let nonce = Uuid::new_v4().to_string();
    let response = http
        .put(&probe)
        .bearer_auth(&token)
        .json(&serde_json::json!({"type":"issue","body":{"title":nonce}}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let pin = response.json::<serde_json::Value>().await.unwrap();
    let before = read_back(&db, witness.scope, &nonce, &pin, &http, &probe, &token).await;
    let mut worker = driver
        .env("BPIM_WITNESS_PIN", pin["rev"].as_str().unwrap())
        .env("BPIM_BASE_URL", &origin)
        .spawn()
        .unwrap();
    let mut restarted = false;
    let waited = tokio::time::timeout(std::time::Duration::from_secs(210), async {
        loop {
            if let Some(done) = worker.try_wait().unwrap() {
                break done;
            }
            assert!(
                server.try_wait().unwrap().is_none(),
                "installed daemon exited prematurely"
            );
            if !restarted && std::path::Path::new(".h/restart.request").is_file() {
                assert_eq!(
                    read_back(&db, witness.scope, &nonce, &pin, &http, &probe, &token).await,
                    before
                );
                server.kill().await.unwrap();
                assert!(server.try_wait().unwrap().is_some());
                assert!(
                    http.get(format!("{origin}/health")).send().await.is_err(),
                    "another process still answers"
                );
                server = launch();
                let second = wait_ready(&mut server, &binary, &origin, &http).await;
                assert_ne!(first, second);
                assert_eq!(
                    read_back(&db, witness.scope, &nonce, &pin, &http, &probe, &token).await,
                    before
                );
                restarted = true;
                std::fs::write(".h/restart.ready", "verified").unwrap();
            }
            tokio::time::sleep(std::time::Duration::from_millis(35)).await;
        }
    })
    .await;
    if waited.is_err() {
        let _ = worker.kill();
        let _ = worker.wait();
    }
    let status = waited.expect("driver deadline");
    assert_eq!(
        read_back(&db, witness.scope, &nonce, &pin, &http, &probe, &token).await,
        before
    );
    let version: String = sqlx::query_scalar("SELECT current_setting('server_version')")
        .fetch_one(&mut pg(&db).await)
        .await
        .unwrap();
    assert!(version.starts_with("16."));
    server.kill().await.unwrap();
    assert!(server.try_wait().unwrap().is_some());
    // A new directory with no socket or server. Exercise the installed CLI
    // and actual runtime role instead of manufacturing a failed test report.
    let empty = tempfile::tempdir().unwrap();
    let disconnected = format!(
        "postgresql://bpim_app@localhost/postgres?host={}",
        empty.path().display()
    );
    let mut denied = tokio::process::Command::new(&binary)
        .env("BPIM_DATABASE_URL", disconnected)
        .env("BPIM_BASE_URL", &origin)
        .env("BPIM_BIND", &addr)
        .env(
            "BPIM_CREDENTIALS",
            serde_json::json!({"alice":token}).to_string(),
        )
        .env_remove("BPIM_ARCHIVE_ROOT")
        .env_remove("BPIM_ARCHIVE_KEY_FILE")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let rejected = tokio::time::timeout(std::time::Duration::from_secs(36), denied.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(!rejected.success() && rejected.code().is_some());
    assert!(http.get(format!("{origin}/health")).send().await.is_err());
    std::fs::write(".h/process.json",serde_json::to_vec_pretty(&serde_json::json!({
        "postgres":version, "realExecutable":true,"restarted":restarted,"oldListenerGone":restarted,"postgresReadback":true,"samePin":true,"absentDatabaseRejected":true,"role":"bpim_app","reaped":true
    })).unwrap()).unwrap();
    assert!(status.success());
}

async fn wait_ready(
    server: &mut tokio::process::Child,
    binary: &std::path::Path,
    origin: &str,
    http: &reqwest::Client,
) -> u32 {
    let pid = server.id().unwrap();
    for _ in 0..250 {
        assert!(
            server.try_wait().unwrap().is_none(),
            "installed daemon exited at startup"
        );
        if http
            .get(format!("{origin}/health"))
            .send()
            .await
            .is_ok_and(|r| r.status() == 200)
        {
            assert_eq!(
                std::fs::read_link(format!("/proc/{pid}/exe")).unwrap(),
                binary
            );
            return pid;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("daemon startup timed out")
}
async fn pg(url: &str) -> sqlx::PgConnection {
    use sqlx::Connection;
    sqlx::PgConnection::connect(url).await.unwrap()
}
async fn read_back(
    db: &str,
    scope: Uuid,
    nonce: &str,
    pin: &serde_json::Value,
    http: &reqwest::Client,
    url: &str,
    token: &str,
) -> serde_json::Value {
    let body = http
        .get(url)
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    let (role,doc,commits):(String,String,i64)=sqlx::query_as("SELECT current_user::text,v.document,(SELECT count(*) FROM bpim_wire.commits WHERE scope=$1) FROM bpim_wire.versions v JOIN bpim_wire.heads h USING(scope,id,rev) WHERE h.scope=$1 AND h.id='restart-record'")
        .bind(scope).fetch_one(&mut pg(db).await).await.unwrap();
    assert_eq!(role, "bpim_app");
    assert_eq!(commits, 1);
    assert_eq!(body["id"], *pin);
    assert_eq!(body["body"]["title"], nonce);
    assert_eq!(
        body,
        serde_json::from_str::<serde_json::Value>(&doc).unwrap()
    );
    body
}
