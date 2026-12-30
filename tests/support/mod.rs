use sqlx::{Connection, PgConnection};
use std::process::Command;
use uuid::Uuid;

// Private socket directory. No published TCP port, log file or persistent volume.
pub struct Cluster {
    dir: tempfile::TempDir,
    name: String,
}
impl Drop for Cluster {
    fn drop(&mut self) {
        match Command::new("podman")
            .args(["rm", "--ignore", "--volumes", "-f", &self.name])
            .output()
        {
            Ok(output) if output.status.success() => {}
            Ok(output) => eprintln!(
                "cleanup {} failed: {}",
                self.name,
                String::from_utf8_lossy(&output.stderr)
            ),
            Err(error) => eprintln!("cleanup {} failed: {error}", self.name),
        }
    }
}
impl Cluster {
    pub async fn start() -> Self {
        Self::with_lifetime(600).await
    }

    pub async fn with_lifetime(seconds: u32) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let cluster = Self {
            dir,
            name: format!("bpim-{}", Uuid::new_v4()),
        };
        assert!(
            Command::new("podman")
                .args([
                    "run",
                    "--rm",
                    // conmon enforces a hard lifetime even if SIGKILL skips Drop.
                    &format!("--timeout={seconds}"),
                    "--label",
                    &format!(
                        "bpim.test.run={}",
                        std::env::var("BPIM_TEST_RUN").unwrap_or_else(|_| cluster.name.clone())
                    ),
                    "--network=none",
                    "--label",
                    &format!("bpim.test.pid={}", std::process::id()),
                    "-d",
                    "--name",
                    &cluster.name,
                    "--userns=keep-id",
                    "-e",
                    "PGDATA=/tmp/pg",
                    "-v",
                    &format!("{}:/var/run/postgresql:Z", cluster.dir.path().display()),
                    "-e",
                    "POSTGRES_HOST_AUTH_METHOD=trust",
                    "postgres:16-alpine",
                    "postgres",
                    "-c",
                    "listen_addresses="
                ])
                .output()
                .unwrap()
                .status
                .success()
        );
        let admin_url = cluster.url("postgres");
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            loop {
                if String::from_utf8_lossy(
                    &Command::new("podman")
                        .args(["logs", &cluster.name])
                        .output()
                        .unwrap()
                        .stdout,
                )
                .contains("init process complete")
                    && let Ok(db) = PgConnection::connect(&admin_url).await
                {
                    drop(db);
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("PostgreSQL 16 must be ready");

        cluster
    }
    #[allow(dead_code)]
    pub fn name(&self) -> &str {
        &self.name
    }
    #[allow(dead_code)]
    pub fn path(&self) -> &std::path::Path {
        self.dir.path()
    }
    pub fn url(&self, user: &str) -> String {
        format!(
            "postgresql://{user}@localhost/postgres?host={}",
            self.dir.path().display()
        )
    }
}
