#[path = "support/workflow.rs"]
mod harness;
mod support;
use bpim::*;
use harness::*;
use serde_json::{Value, json};
use sqlx::Connection;
use std::process::Command;
use std::time::Duration;
use uuid::Uuid;

const GIT_ROOT: &str = env!("CARGO_MANIFEST_DIR");
fn commit() -> String {
    let output = Command::new("git")
        .current_dir(GIT_ROOT)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().into()
}
async fn setup(f: &Setup, required: bool) -> (Value, Value, Value) {
    let policy=f.op("configure-policy",json!({"gates":{"review":{"required":required,"approvers":["reviewer","second"]}},"plan_gate":"review","legacy_base":null})).await;
    let plan = f.put("plan", "plan", json!({"release":"first"})).await;
    let initial = f
        .op("propose-plan", json!({"base":policy["active"],"plan":plan}))
        .await;
    let active = if required {
        f.reviewer.workflow(&f.case,"decide-plan","activate",json!({"base":policy["active"],"proposal":initial["proposal"],"decision":"approve"})).await.unwrap()
    } else {
        assert!(initial["decision"].is_object());
        initial
    };
    let pin = f.create("tests", &plan).await;
    (active["active"].clone(), plan, pin)
}
async fn failure(f: &Setup, task: &Value, plan: &Value) -> (Value, Value) {
    let grant = f.claim(task).await;
    let mut args = submission(task, &grant, "failed");
    args["submission"]["amendment"] = json!({"plan":plan,"fix":"fix","retest":"retest"});
    (grant, args)
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejection_and_automatic_gates() {
    for required in [true, false] {
        let mut f = Setup::start().await;
        let (base, plan, task) = setup(&f, required).await;
        let updated = f.put("plan", "plan", json!({"v":2})).await;
        let (_, args) = failure(&f, &task, &updated).await;
        let ack = f
            .worker
            .workflow(&f.case, "complete", "failed", args.clone())
            .await
            .unwrap();
        let proposal = f.read(&ack["proposal"]).await;
        assert_eq!(proposal.body["obligations"].as_array().unwrap().len(), 2);
        assert_eq!(proposal.body["gate"]["required"], required);
        if required {
            let input = json!({"base":base,"proposal":ack["proposal"],"decision":"reject"});
            let outsider = f.provider.authenticate("other-key").unwrap();
            let before = f.counts().await;
            assert!(matches!(
                outsider
                    .workflow(&f.case, "decide-plan", "deny", input.clone())
                    .await,
                Err(Error::Missing)
            ));
            assert!(matches!(
                f.session
                    .workflow(&f.case, "decide-plan", "deny", input.clone())
                    .await,
                Err(Error::Refused(_))
            ));
            let mut bad = input.clone();
            bad["base"]["rev"] = json!(Uuid::new_v4());
            assert!(
                f.reviewer
                    .workflow(&f.case, "decide-plan", "bad", bad)
                    .await
                    .is_err()
            );
            assert_eq!(before, f.counts().await);
            let rejected = f
                .reviewer
                .workflow(&f.case, "decide-plan", "reject", input.clone())
                .await
                .unwrap();
            assert_eq!(rejected["active"], base);
            assert_eq!(f.read(&base).await.body["plan"], plan);
            for id in ["fix", "retest"] {
                assert_eq!(f.head(id).await.body["state"], "rejected")
            }
            f.op("configure-policy",json!({"gates":{"other":{"required":false,"approvers":[]}},"plan_gate":"other","legacy_base":null})).await;
            assert_eq!(
                f.reviewer
                    .workflow(&f.case, "decide-plan", "reject", input.clone())
                    .await
                    .unwrap(),
                rejected
            );
            // A worker grant removes human authority even when the original gate still lists the user.
            f.op("grant-worker", json!({"worker":"reviewer"})).await;
            assert!(matches!(
                f.reviewer
                    .workflow(&f.case, "decide-plan", "reject", input)
                    .await,
                Err(Error::Refused(_))
            ));
            assert!(matches!(
                f.session
                    .workflow(
                        &f.case,
                        "propose-plan",
                        "duplicate",
                        json!({"base":base,"plan":updated})
                    )
                    .await,
                Err(Error::Guard("duplicate-proposal"))
            ));
        } else {
            assert!(ack["decision"].is_object());
            assert_ne!(ack["active"], base);
            let fix = json!(f.head("fix").await.id);
            let grant = f.claim(&fix).await;
            f.complete(&fix, &grant, "failed").await;
            assert!(f.worker.ready(&f.case.id).await.unwrap().ready.is_empty());
            let retest = json!(f.head("retest").await.id);
            assert!(
                f.worker
                    .workflow(
                        &f.case,
                        "claim",
                        "impossible",
                        json!({"occurrence":retest,"duration_seconds":10})
                    )
                    .await
                    .is_err()
            );
        }
        assert_eq!(
            ack,
            f.worker
                .workflow(&f.case, "complete", "new-key", args)
                .await
                .unwrap()
        );
        f.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crossed_decisions_and_private_recovery() {
    let mut f = Setup::start().await;
    let (base, plan, task) = setup(&f, true).await;
    let old = f.create("stale", &plan).await;
    let held = f.claim(&old).await;
    let (grant, changed_task) = (f.claim(&task).await, task.clone());
    let next = f.put("plan", "plan", json!({"next":true})).await;
    let input = json!({"base":base,"plan":next});
    let (l, r) = tokio::join!(
        f.session
            .workflow(&f.case, "propose-plan", "a", input.clone()),
        f.http.workflow(&f.case, "propose-plan", "b", input)
    );
    assert_ne!(l.is_ok(), r.is_ok());
    let proposal = l.or(r).unwrap()["proposal"].clone();
    let state = f.counts().await;
    let human = f.provider.authenticate("second-key").unwrap();
    let args = json!({"base":base,"proposal":proposal,"decision":"approve"});
    let (l, r) = tokio::join!(
        f.reviewer
            .workflow(&f.case, "decide-plan", "choice", args.clone()),
        human.workflow(&f.case, "decide-plan", "choice", args.clone())
    );
    assert_ne!(l.is_ok(), r.is_ok());
    let next_active = l.or(r).unwrap()["active"].clone();
    assert_eq!(f.counts().await[2], state[2] + 1);
    let mut amendment = submission(&old, &held, "failed");
    amendment["submission"]["amendment"] = json!({"plan":plan,"fix":"f","retest":"r"});
    let state = f.counts().await;
    assert!(matches!(
        f.worker
            .workflow(&f.case, "complete", "stale", amendment)
            .await,
        Err(Error::Guard("stale-base"))
    ));
    assert_eq!(state, f.counts().await);
    assert_eq!(f.read(&next_active).await.body["plan"], next);
    let args = submission(&changed_task, &grant, "passed");
    let (x, y) = tokio::join!(
        f.worker.workflow(&f.case, "complete", "left", args.clone()),
        f.agent.workflow(&f.case, "complete", "right", args.clone())
    );
    let saved = x.unwrap();
    assert_eq!(saved, y.unwrap());
    assert_eq!(f.counts().await[2], state[2] + 2);
    assert_eq!(
        f.read(&saved["outcome"]).await.body["attempt"],
        grant["attempt"]
    );
    assert_eq!(
        f.read(&saved["evidence"]).await.body["data"],
        args["submission"]["evidence"]
    );
    f.op("grant-worker", json!({"worker":"second"})).await;
    assert!(
        human
            .workflow(&f.case, "complete", "right", args.clone())
            .await
            .is_err()
    );
    let mut bad = args.clone();
    bad["submission"]["commit"] = json!("c".repeat(64));
    assert!(
        f.worker
            .workflow(&f.case, "complete", "left", bad)
            .await
            .is_err()
    );
    let mut wrong = f.case.clone();
    wrong.generation += 1;
    assert!(matches!(
        f.worker
            .workflow(&wrong, "complete", "right", args.clone())
            .await,
        Err(Error::Guard("stale-generation"))
    ));
    sqlx::query("DELETE FROM bpim.workers WHERE case_id=$1 AND principal='worker'")
        .bind(f.case.id.0.to_string())
        .execute(&mut f.admin)
        .await
        .unwrap();
    assert!(matches!(
        f.worker
            .workflow(&f.case, "complete", "left", args.clone())
            .await,
        Err(Error::Missing)
    ));
    f.op("grant-worker", json!({"worker":"worker"})).await;
    sqlx::query("UPDATE bpim.cases SET state='closed' WHERE id=$1")
        .bind(f.case.id.0.to_string())
        .execute(&mut f.admin)
        .await
        .unwrap();
    assert_eq!(
        f.worker
            .workflow(&f.case, "complete", "recover", args.clone())
            .await
            .unwrap(),
        saved
    );
    assert!(f.worker.ready(&f.case.id).await.unwrap().ready.is_empty());
    sqlx::query("UPDATE bpim.cases SET state='sealed' WHERE id=$1")
        .bind(f.case.id.0.to_string())
        .execute(&mut f.admin)
        .await
        .unwrap();
    assert!(
        f.worker
            .workflow(&f.case, "complete", "left", args)
            .await
            .is_err()
    );
    f.stop().await;
}

async fn wait_for_lock(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) {
    tokio::time::timeout(Duration::from_secs(4),async{loop{if sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE pg_backend_pid()=ANY(pg_blocking_pids(pid)))").fetch_one(&mut **tx).await.unwrap(){return}tokio::time::sleep(Duration::from_millis(5)).await}}).await.unwrap()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_dependency_commit_orders() {
    let mut f = Setup::start().await;
    let plan = f.put("plan", "plan", json!({})).await;
    for edge_first in [true, false] {
        let id = if edge_first { "first" } else { "second" };
        let prerequisite = format!("pre-{id}");
        f.create(&prerequisite, &plan).await;
        let pin = f.create(id, &plan).await;
        let lease = f.claim(&pin).await;
        let mut tx = f.admin.begin().await.unwrap();
        sqlx::query("SELECT FROM bpim.cases WHERE id=$1 FOR UPDATE")
            .bind(f.case.id.0.to_string())
            .execute(&mut *tx)
            .await
            .unwrap();
        let spawn = |edge: bool| {
            let caller = if edge {
                f.session.clone()
            } else {
                f.worker.clone()
            };
            let case = f.case.clone();
            let task = pin.clone();
            let grant = lease.clone();
            let pre = prerequisite.clone();
            tokio::spawn(async move {
                if edge {
                    caller
                        .workflow(
                            &case,
                            "add-dependency",
                            id,
                            json!({"dependent":id,"prerequisite":pre}),
                        )
                        .await
                } else {
                    caller
                        .workflow(&case, "complete", id, submission(&task, &grant, "passed"))
                        .await
                }
            })
        };
        let one = spawn(edge_first);
        wait_for_lock(&mut tx).await;
        let two = spawn(!edge_first);
        tokio::time::timeout(Duration::from_secs(5),async{loop{sqlx::query("SELECT pg_stat_clear_snapshot()").execute(&mut *tx).await.unwrap();let n:i64=sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%bpim.lock_case%'").fetch_one(&mut *tx).await.unwrap();if n==2{break}tokio::time::sleep(Duration::from_millis(8)).await}}).await.unwrap();
        tx.commit().await.unwrap();
        one.await.unwrap().unwrap();
        assert!(matches!(two.await.unwrap(), Err(Error::Guard(_))));
        assert_eq!(
            f.head(id).await.body["state"],
            if edge_first { "open" } else { "completed" }
        );
    }
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn completion_crosses_expiry() {
    let mut f = Setup::start().await;
    let plan = f.put("plan", "plan", json!({})).await;
    let first = f.create("job", &plan).await;
    let grant = f.claim(&first).await;

    let mut tx = f.admin.begin().await.unwrap();
    sqlx::query("SELECT FROM bpim.cases FOR UPDATE")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE bpim.leases SET deadline=clock_timestamp()+interval '400 milliseconds'")
        .execute(&mut *tx)
        .await
        .unwrap();
    let mut args = submission(&first, &grant, "passed");
    args["submission"]["commit"] = json!(commit());
    let pending = tokio::spawn({
        let case = f.case.clone();
        let caller = f.worker.clone();
        async move { caller.workflow(&case, "complete", "wait", args).await }
    });
    wait_for_lock(&mut tx).await;
    sqlx::query("SELECT pg_sleep(greatest(0,extract(epoch FROM deadline-clock_timestamp())::float8)) FROM bpim.leases").execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        pending.await.unwrap(),
        Err(Error::Guard("stale-acquisition"))
    ));
    assert_eq!(f.head("job").await.id, json_pin(&first));
    f.stop().await;
}
fn json_pin(value: &Value) -> Pin {
    serde_json::from_value(value.clone()).unwrap()
}
