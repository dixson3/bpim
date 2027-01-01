use super::*;
use definitions::{Definition, portable};

#[path = "casefile_cycles.rs"]
mod shared;

async fn call(s: &Setup, key: &str, name: &str, expected: Value, input: Value) -> Value {
    s.http
        .casefile()
        .await
        .unwrap()
        .guarded(name, key, &cmd(&s.case, expected, input))
        .await
        .unwrap_or_else(|e| panic!("{name} {key}: {e:?}"))
        .value
}
async fn policy_revision(s: &Setup, prior: &Value, id: &str, definitions: &Value) -> Value {
    let revision=call(s,id,"put-revision",json!({(id):null}),json!({"id":id,"kind":"plan","body":{"formula_pins":[definitions["review"],definitions["approval"]],"closure":definitions,"subject":"parent","hook":"work"}})).await;
    let decision = call(
        s,
        &format!("set-{id}"),
        "propose-plan",
        json!({(ACTIVE):prior["active"]["rev"],(POLICY):prior["policy"]["rev"]}),
        json!({"plan":revision,"base":prior["active"]}),
    )
    .await;
    json!({"plan":revision,"active":decision["active"],"policy":prior["policy"]})
}
fn gate(c: &Case, previous: &Value, extra: Value) -> GuardedCommand {
    let mut input = json!({"guard":previous["guard"],"cycle":previous["state"]["cycle"]});
    input
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let mut observed =
        json!({(previous["guard"]["id"].as_str().unwrap()):previous["guard"]["rev"]});
    if extra == json!({}) || (previous["state"]["state"] == "closed" && extra.get("plan").is_some())
    {
        for field in ["owner", "dependent"] {
            let p = &previous["state"][field];
            observed[p["id"].as_str().unwrap()] = p["rev"].clone();
        }
    }
    if let Some(result) = input.get("result") {
        for name in ["occurrence", "run"] {
            let r = &result["context"][name];
            observed[r["id"].as_str().unwrap()] = r["rev"].clone();
        }
    }
    cmd(c, observed, input)
}
async fn prepare(s: &Setup) -> (Value, Value, Value) {
    let setup = stage(s, false).await;
    let mut rules = json!({"reviewer":"reviewer"});
    for (role, source) in [
        (
            "review",
            include_str!("../fixtures/definitions/momotron-original.edn"),
        ),
        (
            "approval",
            include_str!("../fixtures/definitions/approval.edn"),
        ),
    ] {
        let data = Definition {
            name: role.into(),
            source_id: format!("gates/{role}.edn"),
            format: portable::FORMAT.into(),
            source: source.into(),
        };
        rules[role] = call(
            s,
            role,
            "publish-definition",
            json!({(format!("definition/{role}")):null}),
            json!(data),
        )
        .await;
    }
    let base = policy_revision(s, &setup, "edition-A", &rules).await;
    let owner = new_task(s, &base, "parent").await;
    let dependent = new_task(s, &base, "child").await;
    call(
        s,
        "edge",
        "add-dependency",
        json!({"parent":owner["rev"],"child":dependent["rev"]}),
        json!({"dependent":"child","prerequisite":"parent"}),
    )
    .await;
    let api = s.http.casefile().await.unwrap();
    let child = head(&api, &s.case, "child").await;
    let enabled = call(
        s,
        "enable",
        "enable-guard",
        json!({"parent":owner["rev"],"child":child["rev"],"workflow/guard/parent":null}),
        json!({"owner":owner,"dependent":child}),
    )
    .await;
    let sealed = begin(&api, &s.case, &enabled, &base, "seal-guard", "issue-A").await;
    (base, rules, sealed)
}
async fn begin(
    api: &CasefileClient<'_>,
    c: &Case,
    previous: &Value,
    installed: &Value,
    op: &str,
    key: &str,
) -> Value {
    let mut action = gate(c, previous, json!({"plan":installed["plan"]}));
    action.expected[ACTIVE] = installed["active"]["rev"].clone();
    api.guarded(op, key, &action).await.unwrap().value
}
async fn human_answer(s: &Setup, start: &Value, choice: &str, tag: &str) -> Value {
    let c = &s.case;
    let request = &start["state"]["request"];
    let human = s.human.casefile().await.unwrap();
    let answer = gate(c, start, json!({"request":request,"choice":choice}));
    let decided = human
        .guarded("answer-request", &format!("decision-{tag}"), &answer)
        .await
        .unwrap()
        .value;
    let ticket = gate(
        c,
        &decided,
        json!({"request":request,"decision":decided["state"]["decision"]}),
    );
    let held = human
        .guarded("claim-observer", &format!("grant-{tag}"), &ticket)
        .await
        .unwrap()
        .value;
    let submitted = gate(
        c,
        &held,
        json!({"request":request,"grant":held["state"]["grant"],"result":held["result"]}),
    );
    human
        .guarded("submit-observer", &format!("observation-{tag}"), &submitted)
        .await
        .unwrap()
        .value
}
async fn settle_review(s: &Setup, installed: &Value, g: &Value, verdict: &str) -> Value {
    let review = &g["state"]["review"];
    let task = &review["steps"]["do"]["occurrence"];
    let client = s.http.casefile().await.unwrap();
    let producer = client
        .show(&s.case, task["id"].as_str().unwrap(), None)
        .await
        .unwrap()
        .body["dispatch"]
        .clone();
    let (a, grant) = acquire(s, task).await;
    let mut request = finish(&a, &grant, installed, verdict, Value::Null);
    request.expected[review["run"]["id"].as_str().unwrap()] = review["run"]["rev"].clone();
    if verdict == "passed" {
        request.input["submission"]["evidence"]["result"] = json!({"producer":producer,"attempt":grant["attempt"],"digest":producer["digest"],"outputs":{"summary":"accepted"}});
    }
    let http = Client::new(&s.base, "other-key".into()).unwrap();
    http.casefile()
        .await
        .unwrap()
        .guarded("complete", &format!("settle-{}", a.run), &request)
        .await
        .unwrap()
        .value
}
#[tokio::test]
async fn two_revisions() {
    for approval_first in [true, false] {
        let mut s = Setup::start().await;
        let api = s.http.casefile().await.unwrap();
        let c = &s.case;
        let (a, policy, first) = prepare(&s).await;
        let stale = gate(
            c,
            &first,
            json!({"request":first["state"]["request"],"choice":"approve"}),
        );
        let observed = human_answer(&s, &first, "approve", "a").await;
        settle_review(&s, &a, &first, "passed").await;
        let closed = api
            .guarded(
                "close-occurrence",
                "close-a",
                &gate(c, &observed, json!({})),
            )
            .await
            .unwrap()
            .value;
        let b = policy_revision(&s, &a, "edition-B", &policy).await;
        let fresh = begin(&api, c, &closed, &b, "reopen-occurrence", "reopen").await;
        assert_eq!(fresh["state"]["cycle"], 2);
        assert_ne!(fresh["state"]["subject"], first["state"]["subject"]);
        assert_eq!(first["state"]["owner"]["id"], fresh["state"]["owner"]["id"]);
        let historical = api
            .show(
                c,
                "parent",
                serde_json::from_value(closed["state"]["owner"]["rev"].clone()).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(historical.body["closure"], closed["state"]["closure"]);
        if approval_first {
            let human = s.human.casefile().await.unwrap();
            assert!(
                human
                    .guarded("answer-request", "stale-answer", &stale)
                    .await
                    .is_err()
            );
            let mut transplant = gate(
                c,
                &fresh,
                json!({"request":first["state"]["request"],"choice":"approve"}),
            );
            assert!(
                human
                    .guarded("answer-request", "old-request", &transplant)
                    .await
                    .is_err()
            );
            transplant.input["request"] = fresh["state"]["request"].clone();
            transplant.input["cycle"] = json!(1);
            assert!(
                human
                    .guarded("answer-request", "old-cycle", &transplant)
                    .await
                    .is_err()
            );
            transplant.input["cycle"] = json!(2);
            transplant.case.generation += 1;
            assert!(
                human
                    .guarded("answer-request", "old-case", &transplant)
                    .await
                    .is_err()
            );
            let mut altered = gate(c, &fresh, json!({}));
            altered.input["decision"] = observed["state"]["decision"].clone();
            altered.input["verdict"] = json!("passed");
            assert!(
                api.guarded("close-occurrence", "invented", &altered)
                    .await
                    .is_err()
            );
        }
        let partial = if approval_first {
            human_answer(&s, &fresh, "approve", "b").await
        } else {
            settle_review(&s, &b, &fresh, "passed").await;
            fresh.clone()
        };
        let before = observe(&mut s.admin, c).await;
        assert!(
            api.guarded("close-occurrence", "close-b", &gate(c, &partial, json!({})))
                .await
                .is_err()
        );
        assert_eq!(before, observe(&mut s.admin, c).await);
        let status = api.owner_status(c, "parent").await.unwrap();
        assert!(
            status["blockers"]
                .as_array()
                .unwrap()
                .contains(&json!(if approval_first { "review" } else { "answer" }))
        );
        let all = if approval_first {
            settle_review(&s, &b, &partial, "passed").await;
            partial
        } else {
            human_answer(&s, &partial, "approve", "b").await
        };
        let accepted = api
            .guarded("close-occurrence", "close-b", &gate(c, &all, json!({})))
            .await
            .unwrap();
        assert_eq!(accepted.value["state"]["state"], "closed");
        assert_eq!(
            s.agent
                .casefile()
                .await
                .unwrap()
                .ready(c)
                .await
                .unwrap()
                .ready[0]
                .id,
            "child"
        );
        let export = api.case_evidence(c).await.unwrap();
        let view = case_evidence::Reader::verify(export.bytes(), export.anchor()).unwrap();
        assert_eq!(
            view.current("parent").unwrap().body["closure"],
            accepted.value["state"]["closure"]
        );
        assert_eq!(
            view.history("parent").unwrap(),
            api.history(c, "parent").await.unwrap()
        );
        s.stop().await;
    }
}

#[tokio::test]
async fn rejection_is_an_observed_answer_but_keeps_the_gate_closed() {
    let mut s = Setup::decision_fixture().await;
    let (plan, _, question) = prepare(&s).await;
    let no = human_answer(&s, &question, "reject", "refusal").await;
    settle_review(&s, &plan, &question, "passed").await;
    let client = s.http.casefile().await.unwrap();
    let prior = observe(&mut s.admin, &s.case).await;
    let status = client.owner_status(&s.case, "parent").await.unwrap();
    assert_eq!(status["blockers"], json!(["rejected"]));
    assert_eq!(
        status["runs"]["approval"]["body"]["outputs"]["choice"]["value"],
        "reject"
    );
    let cut = observe(&mut s.admin, &s.case).await;
    assert_eq!(prior, cut);
    s.require_guard(
        "close-occurrence",
        "owner",
        &client
            .guarded(
                "close-occurrence",
                "despite-refusal",
                &gate(&s.case, &no, json!({})),
            )
            .await
            .unwrap_err(),
    );
    assert_eq!(cut, observe(&mut s.admin, &s.case).await);
    assert!(
        s.agent
            .casefile()
            .await
            .unwrap()
            .ready(&s.case)
            .await
            .unwrap()
            .ready
            .is_empty()
    );
    assert_eq!(cut, observe(&mut s.admin, &s.case).await);
    s.require_dispatch(
        "rejected-review",
        &[
            ("owner-status", "200", "read"),
            ("close-occurrence", "409", "guard"),
            ("ready", "200", "read"),
        ],
    );
    s.stop().await;
}
#[tokio::test]
async fn only_the_answering_human_can_project_the_decision() {
    observer_authority(false).await;
}

#[tokio::test]
async fn shared_edition_actor_and_proof_are_checked_after_restart() {
    observer_authority(true).await;
}

async fn observer_authority(shared_source: bool) {
    assert!(projection_history(shared_source, false).await.is_none());
}

pub(super) async fn projection_history(shared_source: bool, retain: bool) -> Option<Setup> {
    observed_history(shared_source, retain)
        .await
        .map(|(s, _)| s)
}

pub(super) async fn observed_history(
    shared_source: bool,
    retain: bool,
) -> Option<(Setup, [GuardedCommand; 3])> {
    let (owner_id, dependent_id, observer_step, agent_step) = if shared_source {
        ("ticket", "publish", "decide", "audit")
    } else {
        ("parent", "child", "observe", "do")
    };
    let mut s = Setup::start().await;
    let (first_plan, policy, initial) = if shared_source {
        shared::shared(&s).await
    } else {
        prepare(&s).await
    };
    let first_ack = human_answer(&s, &initial, "approve", "prior").await;
    if shared_source {
        shared::review_result(&s, &first_plan, &initial, "passed").await;
    } else {
        settle_review(&s, &first_plan, &initial, "passed").await;
    }
    let client = s.http.casefile().await.unwrap();
    let closed = client
        .guarded(
            "close-occurrence",
            "base",
            &gate(&s.case, &first_ack, json!({})),
        )
        .await
        .unwrap()
        .value;
    let installed = if shared_source {
        shared::install(&s, &first_plan, "edition-B", policy).await
    } else {
        policy_revision(&s, &first_plan, "edition-B", &policy).await
    };
    let start = begin(
        &client,
        &s.case,
        &closed,
        &installed,
        "reopen-occurrence",
        "next",
    )
    .await;
    assert_eq!(start["state"]["cycle"], 2);
    let c = &s.case;
    let owner = s.http.casefile().await.unwrap();
    let human = s.human.casefile().await.unwrap();
    let stranger = Client::new(&s.base, "second-key".into()).unwrap();
    let second = stranger.casefile().await.unwrap();
    let request = &start["state"]["request"];
    assert_eq!(
        human.owner_status(c, owner_id).await.unwrap()["state"]["request"],
        *request
    );
    let before = observe(&mut s.admin, c).await;
    let answer = gate(c, &start, json!({"request":request,"choice":"approve"}));
    let borrowed = gate(
        c,
        &start,
        json!({"request":request,"decision":first_ack["state"]["decision"]}),
    );
    assert!(
        human
            .guarded("claim-observer", "old-conclusion", &borrowed)
            .await
            .is_err()
    );
    let premature = gate(c, &start, json!({"request":request,"decision":request}));
    assert!(
        human
            .guarded("claim-observer", "early", &premature)
            .await
            .is_err()
    );
    let mut false_submission = gate(c, &start, json!({"request":request,"grant":request}));
    false_submission.input["result"] = json!({"context":{"occurrence":start["state"]["approval"]["steps"][observer_step]["occurrence"],"run":start["state"]["approval"]["run"]}});
    assert!(
        human
            .guarded("submit-observer", "early-result", &false_submission)
            .await
            .is_err()
    );
    assert!(
        second
            .guarded("answer-request", "alien", &answer)
            .await
            .is_err()
    );
    assert!(
        owner
            .guarded("answer-request", "wrong-role", &answer)
            .await
            .is_err()
    );
    let old_grant = &first_ack["state"]["grant"];
    let old_packet: Pin =
        serde_json::from_value(first_ack["state"]["observation"].clone()).unwrap();
    let proof = owner
        .show(c, &old_packet.id, Some(old_packet.rev))
        .await
        .unwrap();
    let mut restored = proof.body["submission"].clone();
    restored["context"]["occurrence"] =
        start["state"]["approval"]["steps"][observer_step]["occurrence"].clone();
    restored["context"]["run"] = start["state"]["approval"]["run"].clone();
    assert!(
        human
            .guarded(
                "submit-observer",
                "imported",
                &gate(
                    c,
                    &start,
                    json!({"request":request,"grant":old_grant,"result":restored})
                )
            )
            .await
            .is_err()
    );
    let mut invalid = answer.clone();
    invalid.input["choice"] = json!("omit");
    assert!(
        human
            .guarded("answer-request", "invalid", &invalid)
            .await
            .is_err()
    );
    assert_eq!(before, observe(&mut s.admin, c).await);
    let decision = human
        .guarded("answer-request", "yes", &answer)
        .await
        .unwrap();
    assert_eq!(
        human
            .guarded("answer-request", "yes", &answer)
            .await
            .unwrap(),
        decision
    );
    let chosen = decision.value;
    let ticket = gate(
        c,
        &chosen,
        json!({"request":request,"decision":chosen["state"]["decision"]}),
    );
    assert!(
        second
            .guarded("claim-observer", "alien", &ticket)
            .await
            .is_err()
    );
    assert!(
        human
            .guarded(
                "answer-request",
                "duplicate",
                &gate(c, &chosen, json!({"request":request,"choice":"approve"}))
            )
            .await
            .is_err()
    );
    let held = human
        .guarded("claim-observer", "grant", &ticket)
        .await
        .unwrap()
        .value;
    s.restart_with(Setup::config(&s.app, &s.base)).await;
    let c = &s.case;
    let human = s.human.casefile().await.unwrap();
    let owner = s.http.casefile().await.unwrap();
    let second = stranger.casefile().await.unwrap();
    let held_again = human
        .guarded(
            "claim-observer",
            "rotate",
            &gate(
                c,
                &held,
                json!({"request":request,"decision":chosen["state"]["decision"]}),
            ),
        )
        .await
        .unwrap()
        .value;
    let packet = |lease: &Value| {
        gate(
            c,
            &held_again,
            json!({"request":request,"grant":lease["state"]["grant"],"result":lease["result"]}),
        )
    };
    let valid = packet(&held_again);
    if shared_source {
        let decided = owner
            .show(c, chosen["state"]["decision"]["id"].as_str().unwrap(), None)
            .await
            .unwrap();
        let subject = &start["state"]["consumer_subject"];
        let expected = json!({"choice":decided.body["choice"],"subject":subject,"request":request["id"],"actor":decided.body["actor"]});
        assert_eq!(held_again["result"]["outputs"], expected);
        let before = observe(&mut s.admin, c).await;
        for (field, replacement) in [
            ("choice", json!("reject")),
            ("actor", json!("someone-else")),
            ("request", initial["state"]["request"]["id"].clone()),
            ("subject", initial["state"]["consumer_subject"].clone()),
        ] {
            let mut altered = valid.clone();
            let result = &mut altered.input["result"];
            result["outputs"][field] = replacement;
            result.as_object_mut().unwrap().remove("digest");
            result["digest"] = json!(format!(
                "{:x}",
                <sha2::Sha256 as sha2::Digest>::digest(result.to_string().as_bytes())
            ));
            assert!(
                human
                    .guarded("submit-observer", &format!("substitute-{field}"), &altered)
                    .await
                    .is_err(),
                "{field}"
            );
            assert_eq!(before, observe(&mut s.admin, c).await);
        }
    }
    let after = observe(&mut s.admin, c).await;
    assert!(
        human
            .guarded("submit-observer", "old", &packet(&held))
            .await
            .is_err()
    );
    for role in [&owner, &second, &s.agent.casefile().await.unwrap()] {
        assert!(
            role.guarded("submit-observer", "fake", &valid)
                .await
                .is_err()
        );
    }
    for (field, value) in [
        ("outputs", json!({"choice":"reject"})),
        ("decision", request.clone()),
        ("digest", json!("0".repeat(64))),
        ("actor", json!("second")),
        (
            "context",
            json!({"cycle":9,"occurrence":valid.input["result"]["context"]["occurrence"],"run":valid.input["result"]["context"]["run"]}),
        ),
    ] {
        let mut wrong = valid.clone();
        wrong.input["result"][field] = value;
        assert!(
            human
                .guarded("submit-observer", field, &wrong)
                .await
                .is_err()
        );
    }
    assert_eq!(after, observe(&mut s.admin, c).await);
    let row = &start["state"]["review"]["steps"][agent_step]["occurrence"];
    let assignment = Assignment::allow(&owner, c, row, "worker", "outsider").await;
    let claim = assignment.cmd(None, json!({"duration_seconds":120}));
    assert!(human.guarded("claim", "ordinary", &claim).await.is_err());
    let mut bypass = claim.clone();
    bypass.input["occurrence"] =
        start["state"]["approval"]["steps"][observer_step]["occurrence"].clone();
    assert!(human.guarded("claim", "bypass", &bypass).await.is_err());
    let lease = s
        .agent
        .casefile()
        .await
        .unwrap()
        .guarded("claim", "work", &claim)
        .await
        .unwrap()
        .value;
    let mut finish_request = finish(&assignment, &lease, &installed, "failed", Value::Null);
    let run = &start["state"]["review"]["run"];
    finish_request.expected[run["id"].as_str().unwrap()] = run["rev"].clone();
    assert!(
        human
            .guarded("complete", "wrong-run", &finish_request)
            .await
            .is_err()
    );
    s.restart_with(Setup::config(&s.app, &s.base)).await;
    let h = s.human.casefile().await.unwrap();
    let own = s.http.casefile().await.unwrap();
    assert!(
        h.guarded("complete", "ordinary", &finish_request)
            .await
            .is_err()
    );
    assert!(
        stranger
            .casefile()
            .await
            .unwrap()
            .guarded("submit-observer", "forged", &valid)
            .await
            .is_err()
    );
    let ack = h
        .guarded("submit-observer", "observed", &valid)
        .await
        .unwrap();
    assert_eq!(
        h.guarded("submit-observer", "observed", &valid)
            .await
            .unwrap(),
        ack
    );
    assert!(
        h.guarded("submit-observer", "duplicate", &valid)
            .await
            .is_err()
    );
    let outsider = Client::new(&s.base, "other-key".into()).unwrap();
    let producer = outsider.casefile().await.unwrap();
    let failed = producer
        .guarded("complete", "failed-check", &finish_request)
        .await
        .unwrap();
    let state = own.owner_status(&s.case, owner_id).await.unwrap();
    assert_eq!(state["state"]["state"], "sealed");
    assert_eq!(state["blockers"], json!(["review"]));
    if shared_source {
        assert_eq!(state["states"]["review"], "exhausted");
    }
    assert!(
        own.guarded(
            "close-occurrence",
            "unsafe",
            &gate(&s.case, &ack.value, json!({}))
        )
        .await
        .is_err()
    );
    assert!(
        s.agent
            .casefile()
            .await
            .unwrap()
            .ready(&s.case)
            .await
            .unwrap()
            .ready
            .iter()
            .all(|task| task.id != dependent_id)
    );
    let score = own.case_evidence(&s.case).await.unwrap();
    let public = score.view();
    assert_eq!(public.owner_status(owner_id).unwrap(), state);
    assert_eq!(
        public
            .resolve(&serde_json::from_value(closed["state"]["owner"].clone()).unwrap())
            .unwrap()
            .body["closure"],
        closed["state"]["closure"]
    );
    assert_eq!(
        public.history(owner_id).unwrap(),
        own.history(&s.case, owner_id).await.unwrap()
    );
    assert_eq!(
        public.history(dependent_id).unwrap(),
        own.history(&s.case, dependent_id).await.unwrap()
    );
    assert_eq!(
        own.process_checkpoint(&s.case).await.unwrap()["cursor"],
        score.anchor().cursor
    );
    let reject: Pin = serde_json::from_value(failed.value["submission"].clone()).unwrap();
    assert_eq!(
        public.resolve(&reject).unwrap().body["submission"]["verdict"],
        "failed"
    );
    let observer: Pin = serde_json::from_value(ack.value["state"]["observation"].clone()).unwrap();
    let persisted = public.resolve(&observer).unwrap();
    assert_eq!(persisted.body["actor"], "reviewer");
    assert_eq!(persisted.body["submission"], held_again["result"]);
    assert_eq!(
        public
            .resolve(&serde_json::from_value(chosen["state"]["decision"].clone()).unwrap())
            .unwrap()
            .body["actor"],
        "reviewer"
    );
    assert!(h.case_evidence(&s.case).await.is_err());
    let tmp = tempfile::tempdir().unwrap();
    let relocated = tmp.path().join("elsewhere");
    std::fs::write(&relocated, score.bytes()).unwrap();
    let trust = score.anchor().clone();
    assert!(case_evidence::Reader::open(&tmp.path().join("absent"), &trust).is_err());
    assert!(case_evidence::Reader::verify(b"{}", &trust).is_err());
    assert!(public.artifact("../../relative").is_err());
    let mut poisoned = score.bytes().to_owned();
    poisoned[10] ^= 1;
    assert!(case_evidence::Reader::verify(&poisoned, &trust).is_err());
    let mut foreign = trust.clone();
    foreign.generation += 1;
    assert!(case_evidence::Reader::verify(score.bytes(), &foreign).is_err());
    let mut another = trust.clone();
    another.store.push_str("substituted/");
    assert!(case_evidence::Reader::verify(score.bytes(), &another).is_err());
    let mut stale = trust.clone();
    stale.cursor += 1;
    assert!(case_evidence::Reader::verify(score.bytes(), &stale).is_err());
    let mut switched = trust.clone();
    switched.issuer = String::new();
    assert!(case_evidence::Reader::verify(score.bytes(), &switched).is_err());
    let mut swapped = trust.clone();
    swapped.discovery_digest.clear();
    assert!(case_evidence::Reader::verify(score.bytes(), &swapped).is_err());
    let mount = state["state"]["approval"]["invocation"].clone();
    let document = public
        .resolve(&serde_json::from_value(mount).unwrap())
        .unwrap();
    let path = format!(
        "editions/{}",
        document.body["definition"]["rev"].as_str().unwrap()
    );
    let live = own
        .show(
            &s.case,
            document.body["definition"]["id"].as_str().unwrap(),
            serde_json::from_value(document.body["definition"]["rev"].clone()).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        public.artifact(&path).unwrap(),
        live.body["source"].as_str().unwrap().as_bytes()
    );
    // Keep the original disconnected-reader check after shutdown. Archive callers
    // additionally need the live provider to create the subsequent frozen cut.
    let retained = if retain {
        Some((s, [answer, ticket, valid]))
    } else {
        s.stop().await;
        None
    };
    let copy = case_evidence::Reader::open(&relocated, &trust).unwrap();
    assert_eq!(copy.document(), public.document());
    let local: Case = serde_json::from_value(copy.document()["case"].clone()).unwrap();
    let close = gate(&local, &ack.value, json!({}));
    assert!(matches!(
        copy.guarded("close-occurrence", "forbidden", &close),
        Err(Error::Refused("read-only-evidence"))
    ));
    let schema = &copy.document()["discovery"]["schemas"];
    assert_ne!(
        schema["owner-status"]["parameters"],
        schema["case-evidence"]["parameters"]
    );
    assert_ne!(
        schema["claim-observer"]["parameters"],
        schema["submit-observer"]["parameters"]
    );
    assert_eq!(copy.owner_status(owner_id).unwrap(), state);
    assert_eq!(
        copy.artifact(&path).unwrap(),
        if shared_source {
            crate::processes::casefile_mounts::REVIEW.as_bytes()
        } else {
            include_bytes!("../fixtures/definitions/approval.edn").as_slice()
        }
    );
    assert_eq!(std::fs::read(&relocated).unwrap(), score.bytes());
    retained
}
