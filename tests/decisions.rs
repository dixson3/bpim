#[path = "support/workflow.rs"]
#[allow(dead_code)]
mod fixture;
#[path = "support/decision_ownership.rs"]
mod lease_effects;
#[path = "support/ownership.rs"]
#[allow(dead_code)]
mod ownership;
#[path = "support/guards.rs"]
mod snapshot;
mod support;
use bpim::*;
use fixture::Setup;
use ownership::Assignment;
#[path = "support/continuation.rs"]
mod continuation;
#[path = "support/delivery.rs"]
mod delivery;
#[path = "support/generations.rs"]
mod generations;
#[path = "support/decision_orders.rs"]
mod orders;
#[path = "support/processes.rs"]
mod processes;
#[path = "support/restored.rs"]
mod restored;
#[path = "support/sealing.rs"]
mod sealing;
#[path = "support/settlement.rs"]
mod settlement;
use serde_json::{Value, json};
use snapshot::observe;
use uuid::Uuid;
const ACTIVE: &str = "workflow/active-plan";
const POLICY: &str = "workflow/policy";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
fn cmd(c: &Case, expected: Value, input: Value) -> GuardedCommand {
    GuardedCommand {
        case: c.clone(),
        expected,
        input,
    }
}
fn policy(c: &Case, required: bool, state: &Value) -> GuardedCommand {
    cmd(
        c,
        json!({(POLICY):state["policy"]["rev"],(ACTIVE):state["active"]["rev"]}),
        json!({"gates":{"review":{"required":required,"approvers":["reviewer","second"]}},"plan_gate":"review","legacy_base":null}),
    )
}
async fn stage(s: &Setup, required: bool) -> Value {
    let c = &s.case;
    let owner = s.http.casefile().await.unwrap();
    s.op("grant-worker", json!({"worker":"outsider"})).await;
    owner
        .guarded(
            "enroll",
            "enroll",
            &cmd(c, owner.guard_state(c).await.unwrap(), json!({})),
        )
        .await
        .unwrap();
    owner
        .guarded(
            "configure-policy",
            "config",
            &policy(c, required, &Value::Null),
        )
        .await
        .unwrap()
        .value
}
async fn put(s: &Setup, id: &str, kind: &str) -> Value {
    s.http
        .casefile()
        .await
        .unwrap()
        .guarded(
            "put-revision",
            id,
            &cmd(
                &s.case,
                json!({(id):null}),
                json!({"id":id,"kind":kind,"body":{"purpose":id}}),
            ),
        )
        .await
        .unwrap()
        .value
}
async fn propose(s: &Setup, base: &Value, id: &str) -> Value {
    let p = put(s, id, "plan").await;
    s.http
        .casefile()
        .await
        .unwrap()
        .guarded(
            "propose-plan",
            &format!("suggest-{id}"),
            &cmd(
                &s.case,
                json!({(ACTIVE):base["active"]["rev"],(POLICY):base["policy"]["rev"]}),
                json!({"base":base["active"],"plan":p}),
            ),
        )
        .await
        .unwrap()
        .value
}
async fn head(api: &CasefileClient<'_>, c: &Case, id: &str) -> Value {
    json!(api.show(c, id, None).await.unwrap().id)
}
async fn view(api: &CasefileClient<'_>, c: &Case, op: &str, p: &Value) -> Value {
    let r = Reference {
        id: p["id"].as_str().unwrap().into(),
        scope: Some(c.address.clone()),
        rev: Some(serde_json::from_value(p["rev"].clone()).unwrap()),
    };
    api.decision_record(c, op, &r).await.unwrap().body
}
async fn vote_command(
    api: &CasefileClient<'_>,
    c: &Case,
    proposal: &Value,
    decision: &str,
) -> GuardedCommand {
    let stored = view(api, c, "proposal", proposal).await;
    let mut expected =
        json!({(ACTIVE):stored["base"]["rev"],(proposal["id"].as_str().unwrap()):proposal["rev"]});
    for item in stored["obligations"].as_array().unwrap() {
        expected[item["id"].as_str().unwrap()] = item["rev"].clone();
    }
    cmd(
        c,
        expected,
        json!({"proposal":proposal,"base":stored["base"],"decision":decision}),
    )
}
async fn activate(s: &Setup, gated: bool) -> Value {
    let mut current = stage(s, gated).await;
    let review = propose(s, &current, "plan").await;
    let owner = s.http.casefile().await.unwrap();
    let result = if gated {
        let human = s.human.casefile().await.unwrap();
        let ballot = vote_command(&owner, &s.case, &review["proposal"], "approve").await;
        human
            .guarded("decide-plan", "allow", &ballot)
            .await
            .unwrap()
            .value
    } else {
        review
    };
    let d = view(&owner, &s.case, "decision", &result["decision"]).await;
    assert_eq!(d["mode"], if gated { "human" } else { "automatic" });
    if !gated {
        assert!(d["principal"].is_null());
    }
    current["active"] = result["active"].clone();
    current["plan"] = head(&owner, &s.case, "plan").await;
    current
}
async fn new_task(s: &Setup, base: &Value, name: &str) -> Value {
    s.http
        .casefile()
        .await
        .unwrap()
        .guarded(
            "create-occurrence",
            &format!("create-{name}"),
            &cmd(
                &s.case,
                json!({(name):null,(ACTIVE):base["active"]["rev"]}),
                json!({"id":name,"plan":base["plan"],"inputs":[],"guidance":[]}),
            ),
        )
        .await
        .unwrap()
        .value
}
async fn acquire(s: &Setup, row: &Value) -> (Assignment, Value) {
    let owner = s.http.casefile().await.unwrap();
    let a = Assignment::allow(&owner, &s.case, row, "worker", "outsider").await;
    let service = s.agent.casefile().await.unwrap();
    let pinned = service
        .guarded(
            "claim",
            &format!("get-{}", a.run),
            &a.cmd(None, json!({"duration_seconds":300})),
        )
        .await
        .unwrap();
    (a, pinned.value)
}
fn finish(
    a: &Assignment,
    lease: &Value,
    base: &Value,
    verdict: &str,
    amend: Value,
) -> GuardedCommand {
    let input = json!({"attempt":lease["attempt"],"head":lease["head"],"run":a.pin,"occurrence":a.task,"token":null,"base":base["active"],"submission":{"commit":SHA,"verdict":verdict,"refs":[],"evidence":{"report":"assertions","opaque":{"scope":"urn:opaque"}},"amendment":amend}});
    let mut expected = json!({(ACTIVE):base["active"]["rev"]});
    for pin in [&a.task, &lease["attempt"], &lease["head"], &a.pin] {
        expected[pin["id"].as_str().unwrap()] = pin["rev"].clone();
    }
    if !amend.is_null() {
        expected[POLICY] = base["policy"]["rev"].clone();
        for k in ["fix", "retest"] {
            expected[amend[k].as_str().unwrap()] = Value::Null;
        }
    }
    cmd(&a.case, expected, input)
}
#[tokio::test]
async fn enrollment_and_success() {
    let mut s = Setup::start().await;
    let base = activate(&s, true).await;
    let input = put(&s, "sample", "input").await;
    let task = new_task(&s, &base, "build").await;
    let (a, lease) = acquire(&s, &task).await;
    let mut request = finish(&a, &lease, &base, "passed", Value::Null);
    request.input["submission"]["refs"] = json!([input]);
    let http = Client::new(&s.base, "other-key".into()).unwrap();
    let delegate = http.casefile().await.unwrap();
    let observer = s.http.casefile().await.unwrap();
    let stable = observe(&mut s.admin, &s.case).await;
    assert!(
        s.agent
            .casefile()
            .await
            .unwrap()
            .guarded("complete", "attempt", &request)
            .await
            .is_err()
    );
    let mut fake = request.clone();
    fake.input["submission"]["refs"][0]["rev"] = json!(Uuid::new_v4());
    assert!(
        delegate
            .guarded("complete", "invalid", &fake)
            .await
            .is_err()
    );
    assert_eq!(stable, observe(&mut s.admin, &s.case).await);
    let accepted = delegate
        .guarded("complete", "accept", &request)
        .await
        .unwrap();
    let outcome = view(&observer, &s.case, "outcome", &accepted.value["outcome"]).await;
    let body = view(
        &observer,
        &s.case,
        "submission",
        &accepted.value["submission"],
    )
    .await;
    assert_eq!(outcome["submitter"], "outsider");
    assert_eq!(body["submission"], request.input["submission"]);
    assert_eq!(body["worker"], "worker");
    assert_eq!(body["digest"], outcome["digest"]);
    let accepted_store = observe(&mut s.admin, &s.case).await;
    let c = &s.case;
    let mut qualified = request.clone();
    qualified.input["submission"]["refs"][0]["scope"] = json!(c.address);
    assert_eq!(
        delegate
            .guarded("complete", "retry", &qualified)
            .await
            .unwrap(),
        accepted
    );
    let mut opaque = qualified.clone();
    opaque.input["submission"]["evidence"]["opaque"]["scope"] = json!(c.address);
    assert!(
        delegate
            .guarded("complete", "new-opaque", &opaque)
            .await
            .is_err()
    );
    let mut phony = qualified.clone();
    phony.input["token"] = json!("mismatch");
    assert!(
        delegate
            .guarded("complete", "wrong-proof", &phony)
            .await
            .is_err()
    );
    let changed = Client::new(&s.base, "worker-key".into()).unwrap();
    assert!(
        changed
            .casefile()
            .await
            .unwrap()
            .guarded("complete", "accept", &qualified)
            .await
            .is_err()
    );
    assert_eq!(accepted_store, observe(&mut s.admin, &s.case).await);
    s.stop().await;
}

use ownership::Contention;
fn amendment(plan: &Value) -> Value {
    json!({"plan":plan,"fix":"correct","retest":"check"})
}
fn voters(s: &Setup) -> (Client, Client) {
    (
        Client::new(&s.base, "human-key".into()).unwrap(),
        Client::new(&s.base, "second-key".into()).unwrap(),
    )
}
async fn raw_audit(db: &mut sqlx::PgConnection, c: &Case) -> Value {
    sqlx::query_scalar("SELECT jsonb_build_object('heads',(SELECT jsonb_object_agg(h.id,h.rev) FROM bpim.current_resource h WHERE h.scope=t.scope), 'events',ARRAY(SELECT jsonb_build_object('op',frame->'operation','who',frame->'principal','writes',frame->'changes','seq',seq) FROM bpim.journal WHERE case_id=t.id AND frame->>'operation' IN ('complete','decide-plan') ORDER BY seq),'proofs',ARRAY(SELECT jsonb_build_object('op',operation,'who',principal,'call',args->'_casefile'->'call','transaction',args->'_casefile'->'transaction','effect',result->'outcome') FROM bpim.receipts WHERE case_id=t.id AND operation IN ('complete','decide-plan') ORDER BY key), 'rows',ARRAY(SELECT to_jsonb(r) FROM bpim.revisions r WHERE scope=t.scope AND kind IN ('bpim/evidence','bpim/decision','bpim/proposal','bpim/submission','bpim/outcome','bpim/audit') ORDER BY id,rev), 'leases',(SELECT count(*) FROM bpim.leases WHERE case_id=t.id)) FROM bpim.cases t WHERE t.id=$1").bind(c.id.0.to_string()).fetch_one(db).await.unwrap()
}
async fn coordinated(f: &mut Setup, yes_first: bool, complete_first: bool) {
    let c = &f.case;
    let base = activate(f, true).await;
    let row = new_task(f, &base, "race").await;
    let (a, lease) = acquire(f, &row).await;
    let alternate = put(f, "alternative", "plan").await;
    let amendment_request = finish(&a, &lease, &base, "failed", amendment(&alternate));
    let pending = propose(f, &base, "replacement").await;
    let current = f.http.casefile().await.unwrap();
    let yes = vote_command(&current, c, &pending["proposal"], "approve").await;
    let no = vote_command(&current, c, &pending["proposal"], "reject").await;
    let (reviewer, other) = voters(f);
    let human = reviewer.casefile().await.unwrap();
    let alternate = other.casefile().await.unwrap();
    let http = Client::new(&f.base, "other-key".into()).unwrap();
    let delegate = http.casefile().await.unwrap();
    let before = raw_audit(&mut f.admin, c).await;
    let entries = before["events"].as_array().unwrap().len();
    let reconfigure = policy(c, false, &base);
    assert!(
        current
            .guarded("configure-policy", "withdraw", &reconfigure)
            .await
            .is_err()
    );
    assert!(
        delegate
            .guarded("decide-plan", "submitter", &yes)
            .await
            .is_err()
    );
    assert!(
        f.agent
            .casefile()
            .await
            .unwrap()
            .guarded("decide-plan", "actor", &yes)
            .await
            .is_err()
    );
    assert!(current.guarded("decide-plan", "owner", &yes).await.is_err());
    assert_eq!(before, raw_audit(&mut f.admin, c).await);
    let mut block = Contention::block(&mut f.admin, c).await;
    let first = if yes_first {
        human.guarded("decide-plan", "positive", &yes)
    } else {
        alternate.guarded("decide-plan", "negative", &no)
    };
    let last = if yes_first {
        alternate.guarded("decide-plan", "negative", &no)
    } else {
        human.guarded("decide-plan", "positive", &yes)
    };
    let accept = delegate.guarded("complete", "amended", &amendment_request);
    tokio::pin!(first, last, accept);
    // Each request has entered its own locked database transaction before starting the next.
    if complete_first {
        tokio::select! { _=&mut accept=>panic!("completion avoided the lock"),()=block.waiters(1)=>{} }
    }
    tokio::select! { _=&mut first=>panic!("first voter bypassed lock"),()=block.waiters(if complete_first{2}else{1})=>{} }
    if !complete_first {
        tokio::select! {_=&mut accept=>panic!("submitter bypassed lock"),()=block.waiters(2)=>{} }
    }
    let (winner, loser, finish, ()) =
        tokio::join!(first, last, accept, block.observe_then_commit(3));
    f.require_guard(
        "decide-plan",
        if yes_first { "second" } else { "reviewer" },
        loser.as_ref().unwrap_err(),
    );
    let win = winner.unwrap();
    let value = &win.value;
    let expected_actor = if yes_first { "reviewer" } else { "second" };
    let choice = if yes_first { "approve" } else { "reject" };
    let decision_cut = observe(&mut f.admin, c).await;
    let fact = view(&current, c, "decision", &value["decision"]).await;
    let wrong_kind: Reference = serde_json::from_value(pending["proposal"].clone()).unwrap();
    assert!(matches!(
        current.decision_record(c, "decision", &wrong_kind).await,
        Err(Error::Missing)
    ));
    let mut stale = c.clone();
    stale.generation += 1;
    let actual: Reference = serde_json::from_value(value["decision"].clone()).unwrap();
    assert!(matches!(
        current.decision_record(&stale, "decision", &actual).await,
        Err(Error::Guard("stale-generation"))
    ));
    assert_eq!(decision_cut, observe(&mut f.admin, c).await);
    assert_eq!(fact["decision"], choice);
    assert_eq!(fact["principal"], expected_actor);
    assert_eq!(fact["proposal"], pending["proposal"]);
    assert_eq!(fact["base"], base["active"]);
    assert_eq!(head(&current, c, ACTIVE).await, value["active"]);
    assert_eq!(value["active"] == base["active"], !yes_first);
    assert_eq!(finish.is_ok(), complete_first || !yes_first, "{finish:?}");
    let observed = raw_audit(&mut f.admin, c).await;
    let added = &observed["events"].as_array().unwrap()[entries..];
    assert_eq!(added.len(), 1 + usize::from(finish.is_ok()));
    assert_eq!(added[usize::from(complete_first)]["who"], expected_actor);
    assert_eq!(observed["leases"], usize::from(finish.is_err()));
    let saved = observed["rows"].as_array().unwrap();
    assert_eq!(saved.iter().filter(|r|r["kind"]=="bpim/decision"&&r["body"]["proposal"]==pending["proposal"]).count(),1);
    assert_eq!(
        saved.iter().filter(|r| r["kind"] == "bpim/outcome").count(),
        usize::from(finish.is_ok())
    );
    if let Ok(committed) = finish {
        let read_cut = observe(&mut f.admin, c).await;
        let accepted = view(&current, c, "outcome", &committed.value["outcome"]).await;
        assert_eq!(accepted["worker"], "worker");
        assert_eq!(accepted["submitter"], "outsider");
        assert_eq!(accepted["actor"], "outsider");
        assert_eq!(accepted["evidence"], committed.value["evidence"]);
        assert_eq!(accepted["proposal"], committed.value["proposal"]);
        assert_eq!(
            accepted["commit"],
            amendment_request.input["submission"]["commit"]
        );
        assert!(
            saved
                .iter()
                .any(|r| r["kind"] == "bpim/outcome" && r["body"] == accepted)
        );
        assert_eq!(
            view(
                &current,
                c,
                "failed-submissions",
                &committed.value["submission"]
            )
            .await["submission"],
            amendment_request.input["submission"]
        );
        assert_eq!(
            view(&current, c, "evidence", &committed.value["evidence"]).await["attempt"],
            lease["attempt"]
        );
        assert_eq!(
            view(&current, c, "audit", &committed.value["audit"]).await["actor"],
            "outsider"
        );
        // Resolve a real, visible decision pin through each wrong member. A
        // client-side schema rejection would never reach the service.
        let decision_pin = &actual;
        for member in ["outcome", "failed-submissions", "evidence", "audit"] {
            assert!(
                matches!(
                    current.decision_record(c, member, decision_pin).await,
                    Err(Error::Missing)
                ),
                "{member}"
            );
            let subject = if member == "failed-submissions" {
                "submission"
            } else {
                member
            };
            let correct: Reference =
                serde_json::from_value(committed.value[subject].clone()).unwrap();
            assert!(
                matches!(
                    current.decision_record(&stale, member, &correct).await,
                    Err(Error::Guard("stale-generation"))
                ),
                "{member}"
            );
        }
        assert_eq!(read_cut, observe(&mut f.admin, c).await);
        f.require_reads(&["outcome", "failed-submissions", "evidence", "audit"]);
    } else {
        assert!(observed["heads"].get("correct").is_none());
        assert!(observed["heads"].get("check").is_none());
    }
    let restart = Provider::connect(Setup::config(&f.app, &f.base))
        .await
        .unwrap();
    let recovered = restart.authenticate("owner-key").unwrap();
    let seen = recovered
        .decision_record(
            c,
            "decision",
            &serde_json::from_value(value["decision"].clone()).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(seen.body, fact);
    restart.close().await;
    assert_eq!(raw_audit(&mut f.admin, c).await, observed);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn installed_case_and_revision_reads_preserve_state() {
    let mut s = Setup::decision_fixture().await;
    let owner = s.http.casefile().await.unwrap();
    let worker = s.agent.casefile().await.unwrap();
    let visitor = Client::new(&s.base, "other-key".into()).unwrap();
    let hidden = visitor.casefile().await.unwrap();
    let before = observe(&mut s.admin, &s.case).await;
    let catalog = owner.reflect().await.unwrap();
    assert!(!catalog.is_empty());
    assert_eq!(owner.list().await.unwrap(), vec![s.case.clone()]);
    assert_eq!(owner.open(&s.case.id).await.unwrap(), s.case);
    assert!(hidden.list().await.unwrap().is_empty());
    assert!(matches!(hidden.open(&s.case.id).await, Err(Error::Missing)));
    assert!(worker.candidates().await.unwrap().is_empty());
    assert!(worker.ready(&s.case).await.unwrap().ready.is_empty());
    assert_eq!(before, observe(&mut s.admin, &s.case).await);

    let base = activate(&s, false).await;
    let row = new_task(&s, &base, "work").await;
    let original = s.head("work").await;
    assert_eq!(json!(original.id), row);
    let prior = observe(&mut s.admin, &s.case).await;
    let available = worker.ready(&s.case).await.unwrap();
    assert_eq!(available.ready, vec![original.id.clone()]);
    assert_eq!(worker.candidates().await.unwrap(), vec![available]);
    assert_eq!(prior, observe(&mut s.admin, &s.case).await);

    let (assignment, lease) = acquire(&s, &row).await;
    assert_eq!(s.head("work").await, original);
    let locked = observe(&mut s.admin, &s.case).await;
    assert!(worker.ready(&s.case).await.unwrap().ready.is_empty());
    assert!(worker.candidates().await.unwrap().is_empty());
    assert_eq!(locked, observe(&mut s.admin, &s.case).await);
    let finish_request = finish(&assignment, &lease, &base, "passed", Value::Null);
    let submitter = Client::new(&s.base, "other-key".into()).unwrap();
    submitter
        .casefile()
        .await
        .unwrap()
        .guarded("complete", "catalog-finish", &finish_request)
        .await
        .unwrap();
    let current = s.head("work").await;
    assert_ne!(current.id, original.id);
    let cut = observe(&mut s.admin, &s.case).await;
    assert!(worker.ready(&s.case).await.unwrap().ready.is_empty());
    assert!(worker.candidates().await.unwrap().is_empty());
    assert_eq!(owner.show(&s.case, "work", None).await.unwrap(), current);
    let pin = Reference {
        id: "work".into(),
        scope: Some(s.case.address.clone()),
        rev: Some(original.id.rev),
    };
    assert_eq!(owner.resolve_pin(&s.case, &pin).await.unwrap(), original);
    assert_eq!(worker.resolve_pin(&s.case, &pin).await.unwrap(), original);
    assert_eq!(worker.show(&s.case, "work", None).await.unwrap(), current);
    assert!(matches!(
        worker.history(&s.case, "work").await,
        Err(Error::Refused("forbidden"))
    ));
    let history = owner.history(&s.case, "work").await.unwrap();
    assert!(history.contains(&original) && history.contains(&current));
    let revisions: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT rev::uuid FROM bpim.revisions WHERE scope=$1 AND id='work' ORDER BY rev::uuid",
    )
    .bind(s.scope.0.to_string())
    .fetch_all(&mut s.admin)
    .await
    .unwrap();
    let mut returned = history.iter().map(|item| item.id.rev).collect::<Vec<_>>();
    returned.sort();
    assert_eq!(returned, revisions);
    let absent = Reference {
        rev: Some(uuid::Uuid::new_v4()),
        ..pin.clone()
    };
    assert!(matches!(
        owner.resolve_pin(&s.case, &absent).await,
        Err(Error::Missing)
    ));
    assert!(matches!(
        owner.show(&s.case, "work", absent.rev).await,
        Err(Error::Missing)
    ));
    let missing = owner.history(&s.case, "absent").await.unwrap_err();
    assert!(matches!(missing, Error::Guard("unknown-head")));
    s.require_guard("history", "owner", &missing);
    assert_eq!(cut["heads"]["work"], json!(current.id.rev));
    assert_eq!(cut, observe(&mut s.admin, &s.case).await);
    s.require_dispatch(
        "catalog-and-pins",
        &[
            ("reflect", "200", "read"),
            ("list", "200", "read"),
            ("open", "200", "read"),
            ("ready", "200", "read"),
            ("candidates", "200", "read"),
            ("show", "200", "read"),
            ("resolve-pin", "200", "read"),
            ("history", "200", "read"),
        ],
    );
    s.stop().await;
}

#[tokio::test]
async fn human_and_amendment_serial_orders() {
    for yes in [true, false] {
        for complete in [true, false] {
            let mut f = Setup::decision_fixture().await;
            coordinated(&mut f, yes, complete).await;
            f.require_dispatch(
                &format!("vote-{yes}-{complete}"),
                &[
                    ("decide-plan", "200", "receipt"),
                    ("decide-plan", "409", "guard"),
                    ("decision", "200", "read"),
                    ("decision", "409", "guard"),
                ],
            );
            f.stop().await;
        }
    }
}

async fn crash_gate(admin: &mut sqlx::PgConnection, fail: bool) {
    let sql = if fail {
        "CREATE FUNCTION public.fail_decisions() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'injected commit failure'; END$$;CREATE CONSTRAINT TRIGGER cancel_settlement AFTER INSERT ON bpim.receipts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.fail_decisions()"
    } else {
        "DROP TRIGGER cancel_settlement ON bpim.receipts;DROP FUNCTION public.fail_decisions()"
    };
    sqlx::raw_sql(sql).execute(admin).await.unwrap();
}
#[tokio::test]
async fn failed_submission_approval_and_exact_commit_retest() {
    let mut s = Setup::decision_fixture().await;
    let base = activate(&s, true).await;
    let c = &s.case;
    let next = put(&s, "next", "plan").await;
    let target = new_task(&s, &base, "failure").await;
    let (a, grant) = acquire(&s, &target).await;
    let submitted = finish(&a, &grant, &base, "failed", amendment(&next));
    let caller = Client::new(&s.base, "other-key".into()).unwrap();
    let delegate = caller.casefile().await.unwrap();
    let service = s.http.casefile().await.unwrap();
    let (reviewer, other) = voters(&s);
    let human = reviewer.casefile().await.unwrap();
    let prior = observe(&mut s.admin, c).await;
    crash_gate(&mut s.admin, true).await;
    assert!(
        delegate
            .guarded("complete", "submit", &submitted)
            .await
            .is_err()
    );
    crash_gate(&mut s.admin, false).await;
    assert_eq!(observe(&mut s.admin, c).await, prior);
    let accepted = delegate
        .guarded("complete", "submit", &submitted)
        .await
        .unwrap();
    let after = observe(&mut s.admin, c).await;
    assert_ne!(prior, after);
    let pending = &accepted.value["proposal"];
    let record = view(&service, c, "proposal", pending).await;
    assert_eq!(record["state"], "pending");
    assert_eq!(record["generation"], c.generation);
    assert_eq!(record["worker"], "worker");
    assert_eq!(record["submitter"], "outsider");
    assert_eq!(record["evidence"], accepted.value["evidence"]);
    assert_eq!(record["base"], base["active"]);
    assert_eq!(record["gate"]["required"], true);
    assert_eq!(record["eligible"], json!(["reviewer", "second"]));
    assert_eq!(record["obligations"].as_array().unwrap().len(), 2);
    assert!(
        s.agent
            .casefile()
            .await
            .unwrap()
            .ready(c)
            .await
            .unwrap()
            .ready
            .is_empty()
    );
    assert!(
        service
            .guarded("configure-policy", "remove", &policy(c, false, &base))
            .await
            .is_err()
    );
    let ballot = vote_command(&service, c, pending, "approve").await;
    let mut wrong = ballot.clone();
    wrong.input["decision"] = json!("reject");
    crash_gate(&mut s.admin, true).await;
    assert!(human.guarded("decide-plan", "yes", &ballot).await.is_err());
    crash_gate(&mut s.admin, false).await;
    assert_eq!(observe(&mut s.admin, c).await, after);
    let mut forged = ballot.clone();
    forged.expected["correct"] = json!(Uuid::new_v4());
    assert!(
        human
            .guarded("decide-plan", "wrong-head", &forged)
            .await
            .is_err()
    );
    let accepted_vote = human.guarded("decide-plan", "yes", &ballot).await.unwrap();
    assert_eq!(
        view(&service, c, "decision", &accepted_vote.value["decision"]).await["subject"],
        record["subject"]
    );
    assert_eq!(
        view(&service, c, "audit", &accepted_vote.value["audit"]).await["actor"],
        "reviewer"
    );
    let committed = raw_audit(&mut s.admin, c).await;
    assert!(
        other
            .casefile()
            .await
            .unwrap()
            .guarded("decide-plan", "yes", &ballot)
            .await
            .is_err()
    );
    assert_eq!(
        human.guarded("decide-plan", "yes", &ballot).await.unwrap(),
        accepted_vote
    );
    assert!(human.guarded("decide-plan", "yes", &wrong).await.is_err());
    assert!(
        human
            .guarded("decide-plan", "opposite", &wrong)
            .await
            .is_err()
    );
    assert_eq!(
        delegate
            .guarded("complete", "recover", &submitted)
            .await
            .unwrap(),
        accepted
    );
    let mut edited = submitted.clone();
    edited.input["submission"]["evidence"]["opaque"]["scope"] = json!("another");
    for key in ["submit", "retry-changed"] {
        assert!(delegate.guarded("complete", key, &edited).await.is_err());
    }
    assert_eq!(raw_audit(&mut s.admin, c).await, committed);
    let current =
        json!({"policy":base["policy"],"active":accepted_vote.value["active"],"plan":next});
    let worker = s.agent.casefile().await.unwrap();
    let visible = worker.ready(c).await.unwrap().ready;
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].id, "correct");
    let (fix, fix_grant) = acquire(&s, &json!(visible[0])).await;
    let mut repair = finish(&fix, &fix_grant, &current, "passed", Value::Null);
    repair.input["submission"]["commit"] = json!("a".repeat(40));
    delegate
        .guarded("complete", "repair", &repair)
        .await
        .unwrap();
    let retest = worker.ready(c).await.unwrap().ready;
    assert_eq!(retest.len(), 1);
    assert_eq!(retest[0].id, "check");
    let (r, renewed) = acquire(&s, &json!(retest[0])).await;
    let mut attempted = finish(&r, &renewed, &current, "passed", Value::Null);
    let prev = observe(&mut s.admin, c).await;
    assert!(
        delegate
            .guarded("complete", "old-code", &attempted)
            .await
            .is_err()
    );
    assert_eq!(prev, observe(&mut s.admin, c).await);
    attempted.input["submission"]["commit"] = repair.input["submission"]["commit"].clone();
    delegate
        .guarded("complete", "exact-code", &attempted)
        .await
        .unwrap();
    assert!(worker.ready(c).await.unwrap().ready.is_empty());
    s.require_dispatch(
        "submission-recovery",
        &[
            ("complete", "200", "receipt"),
            ("complete", "409", "conflict"),
            ("proposal", "200", "read"),
            ("decision", "200", "read"),
        ],
    );
    s.stop().await;
}
