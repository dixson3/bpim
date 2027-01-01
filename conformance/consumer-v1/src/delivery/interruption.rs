//! Synthetic consumer boundary. Only public, authenticated Casefile calls cross it.
use super::*;

fn load(path: &Path) -> R {
    serde_json::from_slice(&fs::read(path).map_err(|_| "no_journal")?).map_err(|_| "bad_journal")
}
fn save(path: &Path, state: &Value) -> Result<(), &'static str> {
    let tmp = path.with_extension(Uuid::new_v4().to_string());
    let mut out = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|_| "journal_create")?;
    out.write_all(state.to_string().as_bytes())
        .and_then(|_| out.sync_all())
        .and_then(|_| fs::rename(&tmp, path))
        .and_then(|_| fs::File::open(path.parent().unwrap()).and_then(|d| d.sync_all()))
        .map_err(|_| "journal_commit")
}
fn fingerprint_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn check_delivery(folder: &Path, state: &Value) -> Result<Value, &'static str> {
    let original = &state["launch"];
    let stamp = load(&folder.join("launch")).map_err(|_| "missing launch")?;
    if stamp != *original {
        return Err("different launch");
    }
    let envelope = load(&folder.join("reply")).map_err(|_| "missing reply")?;
    if envelope["link"] != *original {
        return Err("wrong launch, run, attempt, session or turn");
    }
    let files = json!(["delivery.txt"]);
    let expected = json!({"link":original,"status":"succeeded","ownership":original["ownership"],"outputs":{"summary":"Checked synthetic delivery","artifacts":files}});
    if envelope != expected {
        return Err("invalid result envelope");
    }
    let release = load(&folder.join("release")).map_err(|_| "positive writer release absent")?;
    if release["worker"] != original["session"]
        || release["turn"] != original["turn"]
        || release["launch"] != original["id"]
        || release["worker_closed"] != true
    {
        return Err("worker not released");
    }
    if release["writer"] != original["writer"]
        || release["writer_closed"] != true
        || release["exclusive"] != true
    {
        return Err("writer active or ambiguous");
    }
    for key in ["answered", "released"] {
        let at = envelope["link"]["deadline"]
            .as_u64()
            .ok_or("missing deadline")?;
        if state[key].as_u64().is_none_or(|event| event > at) {
            return Err("original deadline expired");
        }
    }
    if state["release_seen"] != release || state["reply_seen"] != envelope {
        return Err("staged evidence changed");
    }
    if release["reply"] != fingerprint_bytes(envelope.to_string().as_bytes()) {
        return Err("released reply changed");
    }
    let path = folder.join("delivery.txt");
    if !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
        return Err("regular artifact absent");
    }
    let digest = fingerprint_bytes(&fs::read(path).map_err(|_| "artifact unreadable")?);
    if release["artifact"] != digest {
        return Err("post-format artifact changed");
    }
    Ok(json!({"launch":original,"reply":envelope,"release":release,"artifact":digest}))
}

async fn start(s: &Setup<'_>) -> Step<Value> {
    let case = &s.case;
    let delivery = Delivery::prepare(s, 900).await?;
    let owner = s.http.casefile().await?;
    let worker = s.agent.casefile().await?;
    let opened = worker.start_child("original", &delivery.command).await?;
    let vote = vote_command(&owner, case, &delivery.proposal["proposal"], "reject").await?;
    s.human
        .casefile()
        .await?
        .guarded("decide-plan", "resolve", &vote)
        .await?;
    let (key, packet, lease) = child_packet(s, case, &opened.value, "passed").await?;
    Ok(
        json!({"parent":delivery.run["invocation"]["id"],"start":opened,"packet":packet,"key":key,"lease":lease}),
    )
}

fn public_status(mut state: Value) -> Value {
    if let Some(fields) = state.as_object_mut() {
        fields.remove("lease");
    }
    state
}
fn now() -> Result<u64, &'static str> {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "clock")?;
    elapsed.as_millis().try_into().map_err(|_| "clock")
}

// Only the explicit supersession exercise releases the original lease. A
// recovery invocation cannot create an assignment, claim, or writer.
async fn replacement(s: &Setup<'_>, mut old: Value) -> Step<Value> {
    let api = s.agent.casefile().await?;
    let case = &s.case;
    let input = &old["packet"]["input"];
    let run = &input["run"];
    let grant = Assignment {
        case: case.clone(),
        run: run["id"]
            .as_str()
            .and_then(|x| x.strip_prefix("workflow/run/"))
            .ok_or(Error::Invalid)?
            .into(),
        pin: run.clone(),
        task: input["occurrence"].clone(),
    };
    let lease = &old["lease"];
    let mut release = grant.cmd(
        Some(&lease["head"]),
        json!({"token":lease["token"],"attempt_id":lease["attempt"]["id"]}),
    )?;
    release.expected[lease["attempt"]["id"].as_str().ok_or(Error::Invalid)?] =
        lease["attempt"]["rev"].clone();
    api.guarded("release", "yield-original", &release).await?;
    let head = api
        .show(
            case,
            lease["head"]["id"].as_str().ok_or(Error::Invalid)?,
            None,
        )
        .await?;
    let next = api
        .guarded(
            "claim",
            "replacement",
            &grant.cmd(Some(&json!(head.id)), json!({"duration_seconds":300}))?,
        )
        .await?
        .value;
    let mut command: GuardedCommand =
        serde_json::from_value(old["packet"].clone()).map_err(|_| Error::Invalid)?;
    command
        .expected
        .as_object_mut()
        .ok_or(Error::Invalid)?
        .remove(lease["attempt"]["id"].as_str().ok_or(Error::Invalid)?);
    for field in ["attempt", "head"] {
        command.input[field] = next[field].clone();
        command.expected[next[field]["id"].as_str().ok_or(Error::Invalid)?] =
            next[field]["rev"].clone();
    }
    command.input["submission"]["evidence"]["result"]["attempt"] = next["attempt"].clone();
    old["packet"] = json!(command);
    old["lease"] = next;
    old["key"] = json!("replacement-answer");
    Ok(old)
}
impl Live {
    pub async fn interruption(&self, op: &str, a: &Value) -> R {
        let root = self
            .locator
            .as_ref()
            .ok_or("not_open")?
            .with_extension("consumer");
        let guard = root.with_extension("consumer.lock");
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(guard)
            .map_err(|_| "consumer_lock")?;
        lock.try_lock().map_err(|_| "consumer_busy")?;
        let journal = root.join("journal");
        let c = self.case.as_ref().ok_or("not_open")?;
        let s = Setup {
            case: c.clone(),
            http: &self.http,
            agent: &self.worker,
            human: &self.human,
            submitter: &self.submitter,
        };
        if matches!(op, "interrupt_prepare" | "interrupt_next") {
            check(
                matches!(a["ownership"].as_str(), Some("direct" | "delegated")),
                "bad_ownership",
            )?;
            let mut state = if op == "interrupt_prepare" {
                fs::create_dir(&root).map_err(|_| "already_launched")?;
                start(&s).await.map_err(refusal)?
            } else {
                let mut prior = load(&journal)?;
                check(
                    prior["state"] == "pending"
                        && prior["launch"]["store"] == json!(c.id)
                        && prior["launch"]["generation"] == json!(c.generation),
                    "no_pending",
                )?;
                prior["previous"] = check_delivery(&root, &prior)?;
                replacement(&s, prior).await.map_err(refusal)?
            };
            let input = &state["packet"]["input"];
            let id = Uuid::new_v4();
            let who = Uuid::new_v4();
            let writer = if a["ownership"] == "delegated" {
                Uuid::new_v4()
            } else {
                who
            };
            let launch = json!({"id":id,"store":c.id,"generation":c.generation,"run":input["run"],"attempt":input["attempt"],"occurrence":input["occurrence"],"session":who,"turn":Uuid::new_v4(),"ownership":a["ownership"],"writer":writer,"deadline":now()?.checked_add(a["window_ms"].as_u64().unwrap_or(240000)).ok_or("deadline")?});
            state["launch"] = launch.clone();
            state["state"] = json!("launched");
            save(&journal, &state)?;
            save(&root.join("launch"), &launch)?;
            return Ok(json!({"launch":launch,"parent":state["parent"],"start":state["start"]}));
        }
        let mut state = load(&journal)?;
        check(
            state["launch"]["store"] == json!(c.id)
                && state["launch"]["generation"] == json!(c.generation),
            "wrong_store",
        )?;

        if op == "interrupt_status" {
            return Ok(public_status(state));
        }
        if op == "interrupt_summary" {
            return Ok(
                json!({"launch":state["launch"],"state":state["state"],"refusal":state["refusal"],"receipt":state["receipt"]}),
            );
        }
        if state["state"] == "refused" {
            return Ok(public_status(state));
        }
        if op == "interrupt_stage" {
            check(state["state"] == "launched", "already_staged")?;
            state["answered"] = json!(now()?);
            state["release_seen"] = load(&root.join("release")).unwrap_or(Value::Null);
            state["reply_seen"] = load(&root.join("reply")).unwrap_or(Value::Null);
            state["released"] = json!(now()?);
            state["state"] = json!("pending");
            save(&journal, &state)?;
            return Ok(public_status(state));
        }
        let worker = self.worker.casefile().await.map_err(refusal)?;
        let submitter = self.submitter.casefile().await.map_err(refusal)?;
        if op == "interrupt_close" {
            check(state["state"] == "accepted", "not_accepted")?;
            let command = worker
                .settlement_command(&c.id, word(&state["parent"])?)
                .await
                .map_err(refusal)?;
            let ack = submitter
                .guarded("complete", "guarded-close", &command)
                .await
                .map_err(refusal)?;
            return Ok(json!({"ack":ack,"command":command}));
        }
        if op == "interrupt_advance" {
            let phase = word(&a["step"])?;
            check(
                matches!(phase, "integrate" | "retain" | "cleanup"),
                "bad_phase",
            )?;
            let rows = worker.recover_case(&c.id).await.map_err(refusal)?;
            let task = &rows["bindings"][0]["parent"]["body"]["steps"][phase]["occurrence"];
            advance(&s, c, task).await.map_err(refusal)?;
            return worker.recover_case(&c.id).await.map_err(refusal);
        }
        // A lost response is distinct from a never-sent pending intent. Only
        // authenticated provider evidence for this exact acquisition permits
        // replay from frozen bytes once the mutable files have drifted.
        let mut durable = false;
        if state["state"] == "submitting" {
            let records = worker.recover_case(&c.id).await.map_err(refusal)?;
            let rows = records["bindings"].as_array().ok_or("no_bindings")?;
            durable = rows
                .iter()
                .filter_map(|row| row["submissions"].as_array())
                .flatten()
                .any(|entry| {
                    let body = &entry["body"];
                    body["acquisition"] == state["launch"]["attempt"]
                        && body["run"] == state["launch"]["run"]
                        && body["submission"] == state["packet"]["input"]["submission"]
                });
        }
        if state["state"] != "accepted" && !durable {
            check(op == "interrupt_resume", "bad_resume")?;
            let proof = match check_delivery(&root, &state) {
                Ok(proof) => proof,
                Err(reason) => {
                    state["state"] = json!("refused");
                    state["refusal"] = json!({"original":state["launch"],"missing":reason,"action":"Hold this attempt. Inspect the original launch and writer evidence before any authorized repair."});
                    save(&journal, &state)?;
                    return Ok(public_status(state));
                }
            };
            state["packet"]["input"]["submission"]["evidence"]["report"] = json!(proof.to_string());
            state["proof"] = proof;
            state["state"] = json!("submitting");
            save(&journal, &state)?;
        }
        let mut command: GuardedCommand =
            serde_json::from_value(state["packet"].clone()).map_err(|_| "bad_intent")?;
        if a["conflict"] == true {
            command.input["submission"]["evidence"]["report"] = json!("different")
        }
        let client = if a["principal"] == "owner" {
            self.http.casefile().await.map_err(refusal)?
        } else {
            submitter
        };
        let reply = client
            .guarded("complete", word(&state["key"])?, &command)
            .await
            .map_err(refusal)?;
        if a["lose"] == true {
            return Ok(json!(reply));
        }
        let receipt = json!(reply);
        if state["state"] == "accepted" {
            check(state["receipt"] == receipt, "different_receipt")?
        } else {
            state["receipt"] = receipt;
            state["state"] = json!("accepted");
            save(&journal, &state)?;
        }
        Ok(public_status(state))
    }
}
