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
    axum::serve(listener, router(provider.clone()))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|_| Error::Unavailable)?;
    provider.close().await;
    Ok(())
}
