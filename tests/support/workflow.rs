use crate::support::Cluster;
use bpim::*;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use std::collections::HashSet;
use tokio::net::TcpListener;

/// The external consumer uses the same public provider as bpimd, with a
/// separately controlled admin connection only for observing/faulting commits.
pub struct Setup {
    pub admin: PgConnection,
    pub session: Session,
    pub worker: Session,
    pub reviewer: Session,
    pub case: Case,
    pub provider: Provider,
    pub base: String,
    pub app: String,
    pub scope: ScopeId,
    pub http: Client,
    pub agent: Client,
    pub human: Client,
    server: Listener,
    _cluster: Cluster,
}
enum Listener {
    Stopped,
    Local(tokio::task::JoinHandle<std::io::Result<()>>),
    Installed(Box<tokio::process::Child>, tempfile::NamedTempFile),
}

impl Listener {
    async fn shutdown(&mut self) {
        // Transfer fixtures first shut down public traffic, then call stop
        // after inspecting the private database. A JoinHandle is single-use.
        match std::mem::replace(self, Self::Stopped) {
            Self::Stopped => {}
            Self::Local(task) => {
                task.abort();
                let _ = task.await;
            }
            Self::Installed(mut child, _log) => {
                child.kill().await.unwrap();
            }
        }
    }
}

impl Setup {
    pub fn config(url: &str, base: &str) -> Config {
        Config {
            database_url: url.into(),
            origin: base.into(),
            credentials: [
                ("owner", "owner-key"),
                ("worker", "worker-key"),
                ("second", "second-key"),
                ("reviewer", "human-key"),
                ("outsider", "other-key"),
            ]
            .into_iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect(),
            humans: HashSet::from(["reviewer".into(), "second".into()]),
        }
    }
    pub async fn start() -> Self {
        Self::start_with(None).await
    }

    /// Only opt in for fixtures whose HTTP assertions can use a second pool.
    #[allow(dead_code)] // Shared fixture compiled separately by other test targets.
    pub async fn decision_fixture() -> Self {
        Self::start_with(std::env::var_os("CASEFILE_DECISION_DAEMON")).await
    }

    async fn start_with(binary: Option<std::ffi::OsString>) -> Self {
        let cluster = Cluster::start().await;
        let root = cluster.url("postgres");
        bootstrap(&root).await.unwrap();
        install(&cluster.url("bpim_installer")).await.unwrap();
        let admin = PgConnection::connect(&root).await.unwrap();
        let app = cluster.url("bpim_app");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let provider = Provider::connect(Self::config(&app, &base)).await.unwrap();
        let session = provider.authenticate("owner-key").unwrap();
        let worker = provider.authenticate("worker-key").unwrap();
        let reviewer = provider.authenticate("human-key").unwrap();
        let case = session
            .provision(Provision {
                key: "setup".into(),
                title: "Workflow".into(),
            })
            .await
            .unwrap();
        let scope = provider.scope(&case.address).unwrap();
        let server = if let Some(binary) = binary {
            assert!(std::path::Path::new(&binary).is_absolute());
            let config = Self::config(&app, &base);
            let log = tempfile::NamedTempFile::new().unwrap();
            let address = listener.local_addr().unwrap();
            drop(listener);
            let mut child = tokio::process::Command::new(binary)
                .env("BPIM_DATABASE_URL", &app)
                .env("BPIM_BASE_URL", &base)
                .env("BPIM_BIND", address.to_string())
                .env(
                    "BPIM_CREDENTIALS",
                    serde_json::to_string(&config.credentials).unwrap(),
                )
                .env(
                    "BPIM_HUMANS",
                    serde_json::to_string(&config.humans).unwrap(),
                )
                .env_remove("BPIM_ARCHIVE_ROOT")
                .env("BPIM_CASEFILE_RECEIPTS", "1")
                .stderr(log.reopen().unwrap())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(15), async {
                loop {
                    assert!(
                        child.try_wait().unwrap().is_none(),
                        "installed daemon exited"
                    );
                    if tokio::net::TcpStream::connect(address).await.is_ok() {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("installed decision fixture readiness");
            Listener::Installed(Box::new(child), log)
        } else {
            Listener::Local(tokio::spawn(
                axum::serve(listener, router(provider.clone())).into_future(),
            ))
        };
        let client = |secret: &str| Client::new(&base, secret.into()).unwrap();
        let http = client("owner-key");
        let agent = client("worker-key");
        let human = client("human-key");
        let setup = Self {
            admin,
            session,
            worker,
            reviewer,
            case,
            provider,
            base,
            scope,
            app,
            http,
            agent,
            human,
            server,
            _cluster: cluster,
        };
        setup.op("grant-worker", json!({"worker":"worker"})).await;
        setup
    }
    // Check dispatch in this fixture only. The caller separately checks the
    // returned pins, independent SQL state and rejected transitions.
    #[allow(dead_code)] // Used by the decisions target only.
    pub fn require_guard(&self, operation: &str, actor: &str, error: &Error) {
        let Error::Guard(code) = error else {
            panic!("unexpected decision refusal: {operation}")
        };
        if let Listener::Installed(_, log) = &self.server {
            let facts = std::fs::read_to_string(log.path()).unwrap();
            assert!(facts.lines().any(|line| {
                matches!(line.split('\t').collect::<Vec<_>>().as_slice(),
                    ["casefile-v1", op, "409", slot, "guard", actual] if *op == operation && *slot == actor && actual == code)
            }), "missing installed decision guard {operation}");
            println!("installed-guard {operation} {actor} {code}");
        }
    }

    #[allow(dead_code)] // Used by the decisions target only.
    pub fn require_reads(&self, members: &[&str]) {
        for name in members {
            self.check_settlement(name, "200", "read", Some("owner"));
            self.check_settlement(name, "409", "guard", Some("owner"));
        }
    }

    #[allow(dead_code)] // Only decisions uses the installed continuation fixtures.
    pub fn require_receipt_pair(&self, name: &str, slot: &str) {
        self.check_settlement(name, "200", "receipt", Some(slot));
        self.check_settlement(name, "409", "conflict", Some(slot));
    }

    #[allow(dead_code)] // Only decisions exercises private start recovery here.
    pub fn require_private_start(&self) {
        self.check_settlement("recover-start", "200", "read", Some("worker"));
    }

    #[allow(dead_code)] // Installed ownership checks only run in decisions.
    pub fn require_custody(&self, variant: &str, settled: &[(&str, &str)]) {
        if let Listener::Installed(child, _) = &self.server {
            assert!(child.id().is_some());
            for (operation, actor) in settled {
                self.check_settlement(operation, "200", "receipt", Some(actor));
                println!("installed-effect {operation} {actor}");
            }
            println!("installed-decision {variant}");
        }
    }

    fn check_settlement(&self, name: &str, status: &str, effect: &str, actor: Option<&str>) {
        if let Listener::Installed(_, log) = &self.server {
            let facts = std::fs::read_to_string(log.path()).unwrap();
            assert!(facts.lines().any(|line| {
                matches!(line.split('\t').collect::<Vec<_>>().as_slice(),
                    ["casefile-v1", op, http, slot, settlement, _] if *op == name && *http == status && *settlement == effect && actor.is_none_or(|who| who == *slot))
            }), "missing installed decision observation {name} {status} {effect}");
        }
    }

    #[allow(dead_code)] // Used by the decisions target only.
    pub fn require_dispatch(&self, scenario: &str, expected: &[(&str, &str, &str)]) {
        if let Listener::Installed(child, _) = &self.server {
            assert!(child.id().is_some());
            for (name, status, effect) in expected {
                self.check_settlement(name, status, effect, None);
            }
            println!("installed-decision {scenario}");
        }
    }

    /// Restart only the listener owned by this fixture and reopen its pool.
    #[allow(dead_code)]
    pub async fn restart_with(&mut self, config: Config) {
        self.server.shutdown().await;
        self.provider.close().await;
        let listener = TcpListener::bind(self.base.strip_prefix("http://").unwrap())
            .await
            .unwrap();
        self.provider = Provider::connect(config).await.unwrap();
        self.session = self.provider.authenticate("owner-key").unwrap();
        self.worker = self.provider.authenticate("worker-key").unwrap();
        self.reviewer = self.provider.authenticate("human-key").unwrap();
        self.server = Listener::Local(tokio::spawn(
            axum::serve(listener, router(self.provider.clone())).into_future(),
        ));
    }
    /// Shut down all public source traffic while retaining the operator's isolated
    /// SQL cluster for later source-first verification.
    #[allow(dead_code)]
    pub async fn take_offline(&mut self) {
        self.server.shutdown().await;
        self.provider.close().await;
    }
    pub async fn stop(mut self) {
        // Keep the server and all client handles alive until shutdown begins.
        drop((self.http, self.human, self.agent, self.base, self.app));
        self.server.shutdown().await;
        self.provider.close().await;
    }
    pub async fn op(&self, name: &str, args: Value) -> Value {
        self.session
            .workflow(&self.case, name, &uuid::Uuid::new_v4().to_string(), args)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"))
    }
    pub async fn put(&self, id: &str, kind: &str, body: Value) -> Value {
        self.op("put-revision", json!({"id":id,"kind":kind,"body":body}))
            .await
    }
    pub async fn create(&self, id: &str, plan: &Value) -> Value {
        self.op(
            "create-occurrence",
            json!({"id":id,"plan":plan,"inputs":[],"guidance":[]}),
        )
        .await
    }
    pub async fn read(&self, pin: &Value) -> Resource {
        self.session
            .show(
                &self.scope,
                pin["id"].as_str().unwrap(),
                Some(pin["rev"].as_str().unwrap().parse().unwrap()),
            )
            .await
            .unwrap()
    }
    pub async fn head(&self, id: &str) -> Resource {
        self.session.show(&self.scope, id, None).await.unwrap()
    }
    pub async fn claim(&self, pin: &Value) -> Value {
        self.agent
            .workflow(
                &self.case,
                "claim",
                &uuid::Uuid::new_v4().to_string(),
                json!({"occurrence":pin,"duration_seconds":60}),
            )
            .await
            .unwrap()
    }
    pub async fn complete(&self, task: &Value, grant: &Value, verdict: &str) -> Value {
        self.worker
            .workflow(
                &self.case,
                "complete",
                &uuid::Uuid::new_v4().to_string(),
                submission(task, grant, verdict),
            )
            .await
            .unwrap()
    }
    pub async fn counts(&mut self) -> Vec<i64> {
        sqlx::query_scalar("SELECT ARRAY[(SELECT count(*) FROM bpim.revisions),(SELECT count(*) FROM bpim.current_resource),(SELECT count(*) FROM bpim.receipts),(SELECT count(*) FROM bpim.leases),(SELECT count(*) FROM bpim.workers)]").fetch_one(&mut self.admin).await.unwrap()
    }
}
pub fn lease(pin: &Value, grant: &Value) -> Value {
    json!({"occurrence_id":pin["id"],"attempt_id":grant["attempt"]["id"],"token":grant["token"]})
}
pub fn submission(pin: &Value, grant: &Value, verdict: &str) -> Value {
    let mut a = lease(pin, grant);
    a["submission"] = json!({"verdict":verdict,"commit":"a".repeat(40),"evidence":{"logs":["run"]},"refs":[],"amendment":null});
    a
}
