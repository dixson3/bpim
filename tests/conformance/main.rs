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
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let token = Uuid::new_v4().to_string();
    let provider = Provider::connect(Config {
        database_url: cluster.url("bpim_app"),
        origin,
        credentials: [("alice".into(), token.clone())].into(),
        humans: [("alice".into())].into(),
    })
    .await
    .unwrap();
    let alice = provider.authenticate(&token).unwrap();
    let client = Client::new(
        &format!("http://{}", listener.local_addr().unwrap()),
        token.clone(),
    )
    .unwrap();
    std::fs::write(".h/observations", "").unwrap();
    let app = router(provider).layer(axum::middleware::from_fn(
        |req: axum::extract::Request, next: axum::middleware::Next| async move {
            use std::io::Write;
            let method = req.method().clone();
            let target = req
                .uri()
                .path()
                .splitn(4, '/')
                .nth(3)
                .unwrap_or_default()
                .to_owned();
            let response = next.run(req).await;
            let mut trace = std::fs::OpenOptions::new()
                .append(true)
                .open(".h/observations")
                .unwrap();
            writeln!(trace, "{method}\t/{target}\t{}", response.status().as_u16()).unwrap();
            response
        },
    ));
    let server = tokio::spawn(axum::serve(listener, app).into_future());
    let mut driver = Command::new(".h/node");
    driver
        .arg("conformance/drive.mjs")
        .env("BPIM_SECRET", token);
    let protected = alice
        .provision(Provision {
            key: "protected".into(),
            title: "Protected case".into(),
        })
        .await
        .unwrap();
    client
        .show(&protected.address, "casefile", None)
        .await
        .unwrap();
    driver.env("protected", protected.address);
    for variant in ["ordinary", "restricted", "reader", "writer"] {
        let policy = ScopePolicy {
            restricted: variant == "restricted",
            read_only: variant == "reader",
            selectors: variant == "reader",
            retention: (variant == "ordinary").then_some(2),
            snapshots: (variant == "ordinary").then_some(2),
            ..Default::default()
        };
        let scope = alice.provision_scope(variant, policy).await.unwrap();
        driver.env(variant, scope.address);
    }
    let status = driver.status().unwrap();
    server.abort();
    assert!(status.success());
}
