//! Exercise the two executable examples through a live provider. Cargo builds
//! examples in a separate target before running their public interfaces.
mod support;
use bpim::*;
use serde_json::Value;
use support::Cluster;
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn native_examples() {
    let cluster = Cluster::start().await;
    bootstrap(&cluster.url("postgres")).await.unwrap();
    install(&cluster.url("bpim_installer")).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let provider = Provider::connect(Config {
        database_url: cluster.url("bpim_app"),
        origin: base.clone(),
        credentials: [
            ("example-owner".into(), "creator".into()),
            ("example-worker".into(), "runner".into()),
            ("example-reviewer".into(), "approver".into()),
        ]
        .into(),
        humans: ["example-reviewer".into()].into(),
    })
    .await
    .unwrap();
    let server = tokio::spawn(axum::serve(listener, router(provider.clone())).into_future());
    for example in ["completion", "invocation"] {
        let output = tokio::process::Command::new(env!("CARGO"))
            .args([
                "run",
                "--locked",
                "--offline",
                "--quiet",
                "--example",
                example,
            ])
            .env("BPIM_BASE_URL", &base)
            .env("BPIM_EXAMPLE_OWNER_TOKEN", "creator")
            .env("BPIM_EXAMPLE_WORKER_TOKEN", "runner")
            .env("BPIM_EXAMPLE_REVIEWER_TOKEN", "approver")
            .env("BPIM_TOKEN", "creator")
            .env(
                "TMPDIR",
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target"),
            )
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{example}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let rows = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str::<Value>(s).unwrap())
            .collect::<Vec<_>>();
        if example == "completion" {
            let ack = &rows[0];
            assert_ne!(ack["failed_commit"], ack["fixed_commit"]);
            assert_eq!(ack["verdict"], "passed");
            assert_ne!(ack["failure"], ack["retest"]);
        } else {
            assert_eq!(rows.len(), 2);
            assert!(rows[0]["acknowledgment"]["run"].is_null());
            assert!(rows[1]["acknowledgment"]["run"].is_object());
            assert_ne!(
                rows[0]["acknowledgment"]["invocation"],
                rows[1]["acknowledgment"]["invocation"]
            );
        }
        println!("{example} verified {}", rows.len());
    }
    server.abort();
    let _ = server.await;
    provider.close().await;
}
