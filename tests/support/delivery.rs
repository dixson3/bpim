//! Reusable client scenario for binding, settlement and relocated cases.
use super::*;
use bpim::definitions::{Definition, portable};
pub const PARENT: &str = include_str!("../fixtures/definitions/delivery/parent.edn");
pub const CHILD: &str = include_str!("../fixtures/definitions/delivery/child.edn");

pub fn fingerprint(bindings: &Value) -> String {
    format!(
        "{:x}",
        <sha2::Sha256 as sha2::Digest>::digest(bindings.to_string().as_bytes())
    )
}
async fn edition(api: &CasefileClient<'_>, c: &Case, name: &str, source: &str) -> (Value, Value) {
    let data = Definition {
        name: name.into(),
        source_id: format!("delivery/{name}.edn"),
        format: portable::FORMAT.into(),
        source: source.into(),
    };
    let info = api
        .validate_definition(c, &data)
        .await
        .unwrap_or_else(|e| panic!("describe {name}: {e:?}"));
    let proof = api
        .guarded(
            "publish-definition",
            name,
            &cmd(c, json!({(format!("definition/{name}")):null}), json!(data)),
        )
        .await
        .unwrap()
        .value;
    (proof, info)
}

pub struct Delivery {
    pub installed: Value,
    pub process: Value,
    pub child: Value,
    pub proposal: Value,
    pub run: Value,
    pub command: GuardedCommand,
}
impl Delivery {
    pub async fn prepare(s: &Setup, ttl: i64) -> Self {
        Self::with_parent(s, ttl, PARENT).await
    }
    async fn with_parent(s: &Setup, ttl: i64, parent: &str) -> Self {
        let c = &s.case;
        let base = stage(s, false).await;
        let owner = s.http.casefile().await.unwrap();
        let (process, _) = edition(&owner, c, "delivery", parent).await;
        let (child, checked) = edition(&owner, c, "build", CHILD).await;
        let subject = format!(
            "{:x}",
            <sha2::Sha256 as sha2::Digest>::digest(b"proposed delivery")
        );
        let definition = json!({"id":"plan","kind":"plan","body":{"formula_pins":[process,child],"subject":"delivery","owner":"controller","hook":"work","child_hooks":{"implementation":{"parent":process,"step":"implementation","child":child,"selector":"build","digest":checked["digest"],"subject":subject,"cycle":1}}}});
        let plan = owner
            .guarded(
                "put-revision",
                "plan",
                &cmd(c, json!({"plan":null}), definition),
            )
            .await
            .unwrap()
            .value;
        let active = owner
            .guarded(
                "propose-plan",
                "active",
                &cmd(
                    c,
                    json!({(ACTIVE):base["active"]["rev"],(POLICY):base["policy"]["rev"]}),
                    json!({"base":base["active"],"plan":plan}),
                ),
            )
            .await
            .unwrap()
            .value;
        let installed = json!({"active":active["active"],"policy":base["policy"],"plan":plan});
        let config = owner
            .guarded(
                "configure-policy",
                "require-review",
                &policy(c, true, &installed),
            )
            .await
            .unwrap()
            .value;
        let proposal = propose(
            s,
            &json!({"active":installed["active"],"policy":config["policy"]}),
            "candidate",
        )
        .await;
        assert!(proposal["decision"].is_null());
        let mut scenario = Self {
            installed,
            process,
            child,
            proposal,
            run: Value::Null,
            command: cmd(c, json!({}), json!({})),
        };
        let (run, command) = scenario.parent(s, "delivery-one", ttl).await;
        scenario.run = run;
        scenario.command = command;
        scenario
    }
    pub async fn parent(&self, s: &Setup, key: &str, ttl: i64) -> (Value, GuardedCommand) {
        let c = &s.case;
        let owner = s.http.casefile().await.unwrap();
        let plan = &self.installed["plan"];
        let parent = owner
            .guarded(
                "invoke-definition",
                key,
                &cmd(
                    c,
                    json!({(ACTIVE):self.installed["active"]["rev"]}),
                    json!({"definition":self.process,"plan":plan,"target":"process","bindings":{}}),
                ),
            )
            .await
            .unwrap()
            .value;
        let row = &parent["steps"]["implementation"]["occurrence"];
        let assignment = Assignment::allow(&owner, c, row, "worker", "outsider").await;
        let worker = s.agent.casefile().await.unwrap();
        let lease = worker
            .guarded(
                "claim",
                &format!("get-{}", assignment.run),
                &assignment.cmd(None, json!({"duration_seconds":ttl})),
            )
            .await
            .unwrap()
            .value;
        let subject = format!(
            "{:x}",
            <sha2::Sha256 as sha2::Digest>::digest(b"proposed delivery")
        );
        let input = json!({"subject":subject});
        let head = &lease["head"];
        let request = cmd(
            c,
            json!({(ACTIVE):self.installed["active"]["rev"],(row["id"].as_str().unwrap()):row["rev"],(head["id"].as_str().unwrap()):head["rev"]}),
            json!({"parent":parent["invocation"],"occurrence":row,"head":head,"run":assignment.pin,"attempt":lease["attempt"],"plan":plan,"definition":self.child,"hook":"implementation","cycle":1,"subject":subject,"bindings":input,"input_digest":fingerprint(&input),"token":lease["token"]}),
        );
        (parent, request)
    }
}

#[tokio::test]
async fn invalid_hook_shape_allocates_nothing() {
    let leaf = PARENT
        .lines()
        .filter(|l| !l.contains("(task ") || l.contains("(task implementation "))
        .take_while(|l| !l.contains("(sequence-flow f2 implementation integrate)"))
        .collect::<Vec<_>>()
        .join("\n")
        .replace(":from :cleanup", ":from :implementation")
        + "\n      (sequence-flow f2 implementation done))))";
    {
        let mut s = Setup::start().await;
        let delivery = Delivery::with_parent(&s, 240, &leaf).await;
        let worker = s.agent.casefile().await.unwrap();
        let before = observe(&mut s.admin, &s.case).await;
        assert!(matches!(
            worker.start_child("unusable", &delivery.command).await,
            Err(Error::Guard("formula-not-authorized"))
        ));
        assert_eq!(before, observe(&mut s.admin, &s.case).await);
        assert!(matches!(
            worker.recover_starts(&s.case.id).await,
            Err(Error::Missing)
        ));
        s.stop().await;
    }
}

/// Accept the real success headers and intentionally drop the HTTP body before
/// decoding the outcome. Never save the operation key, attempt or process handles.
async fn lose_reply(s: &Setup, initial: &Delivery) {
    let api = s.agent.casefile().await.unwrap();
    api.reflect().await.unwrap();
    let response = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .post(format!(
            "{}/casefile/sys/packages/bpim.casefile/start-child/-/call",
            s.base
        ))
        .bearer_auth("worker-key")
        .json(&json!({"arguments":initial.command,"idempotencyKey":"launch-once"}))
        .send()
        .await
        .unwrap();
    assert!(response.status().is_success());
    assert!(response.headers().contains_key("bdp-call-id"));
    drop(response);
}

fn fresh_actor(origin: &str) -> Client {
    Client::new(origin, "worker-key".into()).unwrap()
}

#[tokio::test]
async fn contention_and_substitution_are_effect_free() {
    let mut s = Setup::start().await;
    s.op("grant-worker", json!({"worker":"outsider"})).await;
    let delivery = Delivery::prepare(&s, 180).await;
    let actor = s.agent.casefile().await.unwrap();
    let other = fresh_actor(&s.base);
    let contender = other.casefile().await.unwrap();
    let c = &s.case;
    let a = &delivery.command;
    let prior = s
        .http
        .casefile()
        .await
        .unwrap()
        .process_checkpoint(c)
        .await
        .unwrap();
    let block = Contention::block(&mut s.admin, c).await;
    // Both requests must be waiting on the same case in independent database sessions.
    let (x, y, ()) = tokio::join!(
        actor.start_child("race-one", a),
        contender.start_child("race-two", a),
        block.observe_then_commit(2),
    );
    let (winner, winning, losing) = match (x, y) {
        (Ok(call), Err(_)) => (call, "race-one", "race-two"),
        (Err(_), Ok(call)) => (call, "race-two", "race-one"),
        _ => panic!("the start transaction must have a single winner"),
    };
    let recovered = actor.recover_starts(&c.id).await.unwrap();
    let cursor = recovered["cursor"].as_i64().unwrap();
    assert_eq!(cursor, prior["cursor"].as_i64().unwrap() + 1);
    let rows = recovered["bindings"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["private"]["key"], winning);
    assert_eq!(rows[0]["private"]["value"], winner.value);
    assert_eq!(rows[0]["parent"]["id"], delivery.run["invocation"]);
    let secondary = Client::new(&s.base, "other-key".into()).unwrap();
    let foreign = secondary.casefile().await.unwrap();
    assert!(foreign.recover_case(&c.id).await.is_err());
    assert!(foreign.recover_starts(&c.id).await.is_err());
    assert!(foreign.start_child(winning, a).await.is_err());
    let original = observe(&mut s.admin, c).await;
    assert_eq!(actor.start_child(winning, a).await.unwrap(), winner);
    assert!(actor.start_child(losing, a).await.is_err());
    assert!(
        s.http
            .casefile()
            .await
            .unwrap()
            .start_child(winning, a)
            .await
            .is_err()
    );
    assert!(
        s.human
            .casefile()
            .await
            .unwrap()
            .start_child(winning, a)
            .await
            .is_err()
    );
    for field in [
        "occurrence",
        "definition",
        "plan",
        "parent",
        "attempt",
        "run",
        "head",
        "bindings",
        "input_digest",
        "hook",
        "subject",
        "cycle",
        "generation",
        "target",
    ] {
        let mut altered = a.clone();
        match field {
            "generation" => altered.case.generation += 1,
            "cycle" => altered.input[field] = json!(2),
            "bindings" => {
                altered.input["bindings"]["subject"] = json!("b".repeat(64));
                altered.input["input_digest"] = json!(fingerprint(&altered.input["bindings"]));
            }
            "input_digest" | "subject" => altered.input[field] = json!("a".repeat(64)),
            "hook" => altered.input[field] = json!("cleanup"),
            "target" => altered.input[field] = json!("issue-graph"),
            _ => altered.input[field]["rev"] = json!(Uuid::new_v4()),
        }
        assert!(
            actor.start_child(winning, &altered).await.is_err(),
            "{field}"
        );
        assert!(
            actor
                .start_child(&format!("rejected-{field}"), &altered)
                .await
                .is_err(),
            "{field}"
        );
        assert_eq!(original, observe(&mut s.admin, c).await);
    }
    let (distinct, command) = delivery.parent(&s, "delivery-two", 180).await;
    let mut substitute = command.clone();
    substitute.input["bindings"]["subject"] = json!("c".repeat(64));
    substitute.input["input_digest"] = json!(fingerprint(&substitute.input["bindings"]));
    let unchanged = observe(&mut s.admin, c).await;
    assert!(
        actor
            .start_child("different-subject", &substitute)
            .await
            .is_err()
    );
    assert_eq!(unchanged, observe(&mut s.admin, c).await);
    assert!(actor.start_child("different-replay", a).await.is_err());
    assert_eq!(unchanged, observe(&mut s.admin, c).await);
    let accepted = actor.start_child("second-parent", &command).await.unwrap();
    assert_ne!(distinct["invocation"], delivery.run["invocation"]);
    for field in ["binding", "invocation", "child"] {
        assert_ne!(winner.value[field], accepted.value[field]);
    }
    let recovered = actor.recover_case(&c.id).await.unwrap();
    let all = recovered["bindings"].as_array().unwrap();
    assert_eq!(all.len(), 2);
    for receipt in [winner.value, accepted.value] {
        assert_eq!(
            all.iter()
                .filter(|b| b["binding"]["id"] == receipt["binding"]
                    && b["invocation"]["id"] == receipt["invocation"])
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn expiry_retains_the_start_but_never_renews_the_attempt() {
    let s = Setup::start().await;
    let fixture = Delivery::prepare(&s, 7).await;
    let actor = s.agent.casefile().await.unwrap();
    let (_, unstarted) = fixture.parent(&s, "other", 6).await;
    let receipt = actor
        .start_child("first-start", &fixture.command)
        .await
        .unwrap();
    settlement::submit_child(&s, &receipt.value, "passed").await;
    let id = &s.case.id;
    let cut = actor.recover_case(id).await.unwrap();
    let live = &cut["bindings"][0];
    assert_eq!(live["ownership"]["current"]["effective"], "active");
    let intent = settlement::recover(&s.base, id).await;
    settlement::resolve(&s, &fixture).await;
    let cutoff: chrono::DateTime<chrono::Utc> =
        serde_json::from_value(live["ownership"]["current"]["deadline"].clone()).unwrap();
    let now: chrono::DateTime<chrono::Utc> = serde_json::from_value(cut["at"].clone()).unwrap();
    let remaining = (cutoff - now).num_milliseconds().max(0) as u64;
    tokio::time::sleep(std::time::Duration::from_millis(remaining + 350)).await;
    let fresh = fresh_actor(&s.base);
    let api = fresh.casefile().await.unwrap();
    let expired = api.recover_case(id).await.unwrap();
    let row = &expired["bindings"][0];
    assert_eq!(row["binding"], live["binding"]);
    assert_eq!(row["ownership"]["current"]["effective"], "expired");
    assert_eq!(row["ownership"]["current"]["original_active"], false);
    assert_eq!(
        row["ownership"]["current"]["deadline"],
        live["ownership"]["current"]["deadline"]
    );
    assert_eq!(row["delivery"]["state"], "open");
    assert_eq!(row["run"]["body"]["state"], "completed");
    assert_eq!(row["run"], live["run"]);
    assert_eq!(row["delivery"]["hold"], true);
    assert_eq!(row["delivery"]["ready"], false);
    let caller = Client::new(&s.base, "other-key".into()).unwrap();
    let submitter = caller.casefile().await.unwrap();
    assert!(
        submitter
            .guarded("complete", "expired", &intent)
            .await
            .is_err()
    );
    let secret = api.recover_starts(id).await.unwrap();
    assert_eq!(
        api.replay_child_start(&secret["bindings"][0])
            .await
            .unwrap(),
        receipt
    );
    assert!(
        api.start_child("stale-duplicate", &fixture.command)
            .await
            .is_err()
    );
    assert!(api.start_child("stale-parent", &unstarted).await.is_err());
    let final_cut = api.recover_case(id).await.unwrap();
    assert_eq!(expired["cursor"], final_cut["cursor"]);
    assert_eq!(expired["bindings"], final_cut["bindings"]);
    let replacement = Assignment::allow(
        &s.http.casefile().await.unwrap(),
        &s.case,
        &fixture.command.input["occurrence"],
        "worker",
        "outsider",
    )
    .await;
    let claim = api
        .guarded(
            "claim",
            "replacement-claim",
            &replacement.cmd(
                Some(&fixture.command.input["head"]),
                json!({"duration_seconds":90}),
            ),
        )
        .await
        .unwrap()
        .value;
    let mut alternate = fixture.command.clone();
    alternate.input["run"] = replacement.pin.clone();
    alternate.input["attempt"] = claim["attempt"].clone();
    alternate.input["token"] = claim["token"].clone();
    alternate.input["head"] = claim["head"].clone();
    alternate.expected[claim["head"]["id"].as_str().unwrap()] = claim["head"]["rev"].clone();
    assert!(api.start_child("relaunch", &alternate).await.is_err());
    let mut changed = finish(
        &replacement,
        &claim,
        &fixture.installed,
        "passed",
        Value::Null,
    );
    changed.expected[fixture.run["run"]["id"].as_str().unwrap()] =
        fixture.run["run"]["rev"].clone();
    changed.input["submission"] = intent.input["submission"].clone();
    assert!(
        submitter
            .guarded("complete", "replacement", &changed)
            .await
            .is_err()
    );
    assert!(
        submitter
            .guarded("complete", "superseded", &intent)
            .await
            .is_err()
    );
    let held = api.recover_case(id).await.unwrap();
    assert_eq!(held["bindings"][0]["delivery"]["hold"], true);
    assert_eq!(held["bindings"][0]["run"], live["run"]);
    assert_eq!(held["bindings"][0]["binding"], live["binding"]);
    let ready = api.ready(&s.case).await.unwrap();
    assert_eq!(json!(ready.ready), json!([unstarted.input["occurrence"]]));
    s.stop().await;
}

fn assert_safe(value: &Value) {
    match value {
        Value::Object(map) => {
            for (name, child) in map {
                assert!(!matches!(
                    name.as_str(),
                    "token"
                        | "private"
                        | "secret"
                        | "operation_key"
                        | "_casefile"
                        | "proof"
                        | "idempotencyKey"
                ));
                assert_safe(child);
            }
        }
        Value::Array(rows) => {
            for item in rows {
                assert_safe(item);
            }
        }
        _ => {}
    }
}

#[tokio::test]
async fn recover_lost_start() {
    let mut s = Setup::start().await;
    let id = s.case.id.clone();
    {
        let scenario = Delivery::prepare(&s, 180).await;
        assert!(scenario.proposal["proposal"].is_object());
        lose_reply(&s, &scenario).await;
    }
    s.restart_with(Setup::config(&s.app, &s.base)).await;
    let fresh = fresh_actor(&s.base);
    let worker = fresh.casefile().await.unwrap();
    let view = worker.recover_case(&id).await.unwrap();
    assert_safe(&view);
    assert_eq!(view["bindings"].as_array().unwrap().len(), 1);
    let row = &view["bindings"][0];
    assert_eq!(row["ownership"]["current"]["effective"], "active");
    assert_eq!(row["ownership"]["current"]["original_active"], true);
    assert!(row["ownership"]["current"]["deadline"].is_string());
    assert_eq!(row["owner"]["body"]["state"], "open");
    assert_eq!(row["pending"].as_array().unwrap().len(), 1);
    assert_eq!(row["pending"][0]["body"]["state"], "pending");
    assert_eq!(row["pending"][0]["body"]["gate"]["required"], true);
    assert_eq!(row["definition"]["body"]["source"], CHILD);
    assert_eq!(
        row["definition"]["body"]["digest"],
        row["binding"]["body"]["digest"]
    );
    assert_eq!(row["owner"]["body"]["dispatch"]["step"], "implementation");
    assert_eq!(
        row["invocation"]["body"]["parent_link"],
        row["binding"]["body"]["parent"]
    );
    assert_eq!(row["run"]["body"]["state"], "open");
    assert_eq!(row["run"]["body"]["outputs"], json!({}));
    assert_eq!(row["run"]["body"]["steps"]["verify"]["state"], "open");
    let public = s
        .http
        .casefile()
        .await
        .unwrap()
        .recover_case(&id)
        .await
        .unwrap();
    assert_safe(&public);
    assert_eq!(view["bindings"], public["bindings"]);
    assert!(
        s.http
            .casefile()
            .await
            .unwrap()
            .recover_starts(&id)
            .await
            .is_err()
    );
    assert!(
        s.human
            .casefile()
            .await
            .unwrap()
            .recover_case(&id)
            .await
            .is_err()
    );
    let sealed = worker.recover_starts(&id).await.unwrap();
    let start = &sealed["bindings"][0];
    assert_eq!(
        start["private"]["input"]["attempt"],
        row["ownership"]["original"]["id"]
    );
    assert_eq!(
        start["private"]["input"]["input_digest"],
        row["binding"]["body"]["parent"]["input_digest"]
    );
    assert_eq!(
        start["private"]["input"]["bindings"],
        row["invocation"]["body"]["bindings"]["resolved"]
    );
    assert!(
        !view
            .to_string()
            .contains(start["private"]["key"].as_str().unwrap())
    );
    assert!(
        !public
            .to_string()
            .contains(start["private"]["input"]["token"].as_str().unwrap())
    );
    let mut mixed = start.clone();
    mixed["private"]["input"]["parent"]["rev"] = json!(Uuid::new_v4());
    assert!(worker.replay_child_start(&mixed).await.is_err());
    let mut mismatch = start.clone();
    mismatch["private"]["receipt"]["callId"] = json!(Uuid::new_v4());
    assert!(worker.replay_child_start(&mismatch).await.is_err());
    let known = worker.replay_child_start(start).await.unwrap();
    assert_eq!(known.value["binding"], row["binding"]["id"]);
    assert_eq!(known.value["child"]["id"], row["run"]["id"]["id"]);
    assert_eq!(known.value["invocation"], row["invocation"]["id"]);
    assert_eq!(
        json!(known.call_id),
        row["binding"]["body"]["receipt"]["callId"]
    );
    assert_eq!(
        json!(known.transaction),
        row["binding"]["body"]["receipt"]["transaction"]
    );
    assert_eq!(
        worker.recover_case(&id).await.unwrap()["cursor"],
        view["cursor"]
    );
}
