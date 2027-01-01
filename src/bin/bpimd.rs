use bpim::{Config, Error, Provider, router};
use std::env;
#[tokio::main]
async fn main() -> Result<(), Error> {
    let get = |name| env::var(name).map_err(|_| Error::Invalid);
    let provider = Provider::connect(Config {
        database_url: get("BPIM_DATABASE_URL")?,
        origin: get("BPIM_BASE_URL")?,
        credentials: serde_json::from_str(&get("BPIM_CREDENTIALS")?).map_err(|_| Error::Invalid)?,
        humans: serde_json::from_str(&env::var("BPIM_HUMANS").unwrap_or_else(|_| "[]".into()))
            .map_err(|_| Error::Invalid)?,
    })
    .await?;
    if let Ok(root) = env::var("BPIM_ARCHIVE_ROOT") {
        provider.enable_archive(bpim::archive::Storage::open(
            std::path::Path::new(&root),
            std::path::Path::new(&get("BPIM_ARCHIVE_KEY_FILE")?),
        )?)?;
    }
    let listener = tokio::net::TcpListener::bind(get("BPIM_BIND")?)
        .await
        .map_err(|_| Error::Unavailable)?;
    // Optional process-local receipts for installations that correlate wire checks.
    // Exclude the bearer, body, query string and resource name from the stream.
    let mut service = router(provider.clone());
    if env::var("BPIM_HTTP_RECEIPTS").as_deref() == Ok("1") {
        service = service.layer(axum::middleware::from_fn(receipt));
    }
    if env::var("BPIM_CASEFILE_RECEIPTS").as_deref() == Ok("1") {
        service = service.layer(axum::middleware::from_fn(member_receipt));
    }
    axum::serve(listener, service)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|_| Error::Unavailable)?;
    provider.close().await;
    Ok(())
}

// Keep the generic receipt format independent. A tag is added only by the
// compiled Casefile dispatcher after settlement, never from a URI or body.
async fn member_receipt(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let response = next.run(request).await;
    if let Some(member) = response.extensions().get::<bpim::CasefileMethod>() {
        eprintln!(
            "casefile-v1\t{}\t{}\t{}\t{}\t{}",
            member.name(),
            response.status().as_u16(),
            member.synthetic_role(),
            member.settlement(),
            member.refusal().unwrap_or("-")
        );
    }
    response
}

async fn receipt(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let verb = request.method().clone();
    let path = request
        .uri()
        .path()
        .splitn(4, '/')
        .nth(3)
        .unwrap_or_default();
    let route = match path {
        "" => "/",
        "sys/capabilities" => "/sys/capabilities",
        "-/create" => "/-/create",
        "-/changes" => "/-/changes",
        "-/enumerate" => "/-/enumerate",
        "-/import" => "/-/import",
        "-/export" => "/-/export",
        _ if path.ends_with("/-/revisions") => "/target/-/revisions",
        _ if path.ends_with("/-/call") => "/target/-/call",
        _ => "/target",
    };
    let res = next.run(request).await;
    eprintln!("{verb}\t{route}\t{}", res.status().as_u16());
    res
}
