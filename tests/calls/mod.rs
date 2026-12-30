//! Only the fixture knows how to install, provision and restart the provider.
mod client;
use super::Fixture;
use client::Consumer;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_http_lifecycle_and_recovery() {
    let mut f = Fixture::start().await;
    let user = |base: &str, name: &str| Consumer::new(base, &f.credentials[name]);
    let owner = user(&f.main.address, "owner");
    let editor = user(&f.main.address, "editor");
    let observer = user(&f.main.address, "observer");
    let outside = user(&f.main.address, "outside");
    let destination = user(&f.other.address, "owner");
    let state = client::lifecycle(&owner, &editor, &observer, &outside, &destination).await;
    f.restart().await;
    client::recover(&owner, &destination, state).await;
    f.close().await;
}
