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
    server: tokio::task::JoinHandle<std::io::Result<()>>,
    _cluster: Cluster,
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
        let server = tokio::spawn(axum::serve(listener, router(provider.clone())).into_future());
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
    /// Restart only the listener owned by this fixture and reopen its pool.
    #[allow(dead_code)]
    pub async fn restart_with(&mut self, config: Config) {
        self.server.abort();
        let _ = (&mut self.server).await;
        self.provider.close().await;
        let listener = TcpListener::bind(self.base.strip_prefix("http://").unwrap())
            .await
            .unwrap();
        self.provider = Provider::connect(config).await.unwrap();
        self.session = self.provider.authenticate("owner-key").unwrap();
        self.worker = self.provider.authenticate("worker-key").unwrap();
        self.reviewer = self.provider.authenticate("human-key").unwrap();
        self.server =
            tokio::spawn(axum::serve(listener, router(self.provider.clone())).into_future());
    }
    /// Shut down all public source traffic while retaining the operator's isolated
    /// SQL cluster for later source-first verification.
    #[allow(dead_code)]
    pub async fn take_offline(&mut self) {
        self.server.abort();
        self.provider.close().await;
    }
    pub async fn stop(self) {
        // Keep the server and all client handles alive until shutdown begins.
        drop((self.http, self.human, self.agent, self.base, self.app));
        self.server.abort();
        let _ = self.server.await;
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
