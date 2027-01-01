//! Require a measured server-side wait. A task barrier alone cannot establish a database race.
use bpim::*;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use std::time::Duration;
use uuid::Uuid;

pub struct Contention<'a> {
    lock: sqlx::Transaction<'a, sqlx::Postgres>,
    pid: i32,
}
impl<'a> Contention<'a> {
    pub async fn block(admin: &'a mut PgConnection, case: &Case) -> Self {
        let mut lock = admin.begin().await.unwrap();
        sqlx::query("SELECT bpim.lock_case($1)")
            .bind(case.id.0.to_string())
            .execute(&mut *lock)
            .await
            .unwrap();
        let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *lock)
            .await
            .unwrap();
        Self { lock, pid }
    }
    pub async fn observe_then_commit(mut self, n: i64) {
        self.waiters(n).await;
        self.unlock().await;
    }
    pub async fn waiters(&mut self, n: i64) {
        tokio::time::timeout(Duration::from_secs(10),async {
            loop {
                let waiting:i64=sqlx::query_scalar("WITH RECURSIVE waiting(pid) AS (SELECT $1::integer UNION SELECT a.pid FROM (SELECT DISTINCT pid FROM pg_locks WHERE NOT granted) a JOIN waiting w ON w.pid=ANY(pg_blocking_pids(a.pid))) SELECT count(*)-1 FROM waiting").bind(self.pid).fetch_one(&mut *self.lock).await.unwrap();
                if waiting>=n{break;}
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("requests did not actually queue behind the PostgreSQL case lock");
    }
    pub async fn after_deadline(&mut self, case: &Case) {
        let wait:f64=sqlx::query_scalar("SELECT extract(epoch FROM deadline-clock_timestamp())::double precision FROM bpim.leases WHERE case_id=$1").bind(case.id.0.to_string()).fetch_one(&mut *self.lock).await.unwrap();
        assert!(
            wait > 0. && wait < 10.,
            "expected both transactions to be waiting while the lease was live"
        );
        sqlx::query("SELECT pg_sleep($1)")
            .bind(wait + 0.03)
            .execute(&mut *self.lock)
            .await
            .unwrap();
    }
    pub async fn unlock(self) {
        self.lock.commit().await.unwrap();
    }
}
#[derive(Clone)]
pub struct Assignment {
    pub case: Case,
    pub run: String,
    pub pin: Value,
    pub task: Value,
}
impl Assignment {
    pub async fn allow(
        owner: &CasefileClient<'_>,
        case: &Case,
        task: &Value,
        worker: &str,
        submitter: &str,
    ) -> Self {
        let run = Uuid::new_v4().to_string();
        let input = json!({"run":run,"worker":worker,"submitter":submitter,"occurrence":task});
        let expected = json!({(task["id"].as_str().unwrap()):task["rev"],(format!("workflow/run/{run}")):null});
        let pin = owner
            .guarded(
                "authorize-run",
                &run,
                &GuardedCommand {
                    case: case.clone(),
                    expected,
                    input,
                },
            )
            .await
            .unwrap()
            .value;
        Self {
            case: case.clone(),
            task: task.clone(),
            run,
            pin,
        }
    }
    pub fn cmd(&self, head: Option<&Value>, extra: Value) -> GuardedCommand {
        let mut input = json!({"run":self.run,"occurrence":self.task});
        let mut expected = json!({(self.pin["id"].as_str().unwrap()):self.pin["rev"],(self.task["id"].as_str().unwrap()):self.task["rev"],(format!("workflow/ownership/{}",self.task["id"].as_str().unwrap())):head.map(|p|p["rev"].clone())});
        for (k, v) in extra.as_object().unwrap() {
            input[k] = v.clone();
        }
        GuardedCommand {
            case: self.case.clone(),
            expected: expected.take(),
            input,
        }
    }
    pub fn leased(&self, grant: &Value, head: &Value) -> GuardedCommand {
        let attempt = &grant["attempt"];
        let mut cmd = self.cmd(
            Some(head),
            json!({"token":grant["token"],"attempt_id":attempt["id"]}),
        );
        cmd.expected[attempt["id"].as_str().unwrap()] = attempt["rev"].clone();
        cmd
    }
    pub fn transfer(&self, grant: &Value, head: &Value, recipient: &Self) -> GuardedCommand {
        let mut cmd = self.leased(grant, head);
        cmd.expected[recipient.pin["id"].as_str().unwrap()] = recipient.pin["rev"].clone();
        cmd.input["target_run"] = json!(recipient.run);
        cmd.input["duration_seconds"] = json!(120);
        cmd
    }
    pub fn redeem(&self, notice: &Value) -> GuardedCommand {
        self.cmd(
            Some(&notice["head"]),
            json!({"reservation_id":notice["reservation"]["id"],"duration_seconds":120}),
        )
    }
}
