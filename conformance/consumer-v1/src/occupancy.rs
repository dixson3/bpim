//! Synthetic two-role handoffs checked through the installed Rust Client.
use super::*;
use bpim::GuardedCommand;
struct Lane<'a> {
    case: &'a Case,
    occurrence: &'a V,
    run: String,
    pin: V,
}
impl<'a> Lane<'a> {
    async fn assign(
        api: &CasefileClient<'_>,
        c: &'a Case,
        occurrence: &'a V,
        who: &str,
    ) -> R<Self> {
        let run = Uuid::new_v4().to_string();
        let pin=write(api,c,"authorize-run",&run,
            json!({(word(&occurrence["id"])?):occurrence["rev"],(format!("workflow/run/{run}")):null}),
            json!({"run":run,"worker":who,"submitter":"outsider","occurrence":occurrence})).await.map_err(|_|"phase_a")?;
        Ok(Self {
            case: c,
            occurrence,
            run,
            pin,
        })
    }
    fn command(&self, head: Option<&V>, extra: V) -> R<GuardedCommand> {
        let id = word(&self.occurrence["id"])?;
        let mut data = json!({"run":self.run,"occurrence":self.occurrence});
        data.as_object_mut()
            .ok_or("command")?
            .extend(extra.as_object().ok_or("extra")?.clone());
        Ok(cmd(
            self.case,
            json!({(word(&self.pin["id"])?):self.pin["rev"],(id):self.occurrence["rev"],(format!("workflow/ownership/{id}")):head.map(|h|h["rev"].clone())}),
            data,
        ))
    }
    fn active(&self, grant: &V) -> R<GuardedCommand> {
        let attempt = &grant["attempt"];
        let mut command = self.command(
            Some(&grant["head"]),
            json!({"token":grant["token"],"attempt_id":attempt["id"]}),
        )?;
        command.expected[word(&attempt["id"])?] = attempt["rev"].clone();
        Ok(command)
    }
    fn pass(&self, grant: &V, to: &Self) -> R<GuardedCommand> {
        let mut handoff = self.active(grant)?;
        handoff.expected[word(&to.pin["id"])?] = to.pin["rev"].clone();
        handoff.input["target_run"] = json!(to.run);
        handoff.input["duration_seconds"] = json!(120);
        Ok(handoff)
    }
}

impl Live {
    pub(super) async fn installed_ownership(&self) -> R {
        let api = self.http.casefile().await.map_err(|_| "phase_b")?;
        let primary = self.worker.casefile().await.map_err(refusal)?;
        let secondary = self.submitter.casefile().await.map_err(refusal)?;
        let c = self
            .http
            .provision(&Provision {
                key: Uuid::new_v4().to_string(),
                title: "Synthetic responsibility boundary".into(),
            })
            .await
            .map_err(|_| "phase_c")?;
        let who = env::var("STORY_ACTOR").unwrap_or_else(|_| "worker".to_string());
        self.http
            .workflow(&c, "grant-worker", "worker", json!({"worker":who}))
            .await
            .map_err(|_| "phase_d")?;
        let same = api.guard_state(&c).await.map_err(|_| "phase_e")?;
        write(&api, &c, "enroll", "enroll", same, json!({}))
            .await
            .map_err(|_| "phase_f")?;
        write(
            &api,
            &c,
            "grant-worker",
            "second-worker",
            json!({"assigned":false}),
            json!({"worker":"outsider"}),
        )
        .await
        .map_err(|_| "second_worker")?;
        let plan = write(
            &api,
            &c,
            "put-revision",
            "plan",
            json!({"plan":null}),
            json!({"id":"plan","kind":"plan","body":{"title":"exercise"}}),
        )
        .await
        .map_err(|_| "phase_g")?;
        let item = "paired-task";
        let task = write(
            &api,
            &c,
            "create-occurrence",
            "occurrence",
            json!({(item):null,(ACTIVE):null}),
            json!({"id":item,"plan":plan,"inputs":[],"guidance":[]}),
        )
        .await
        .map_err(|_| "phase_h")?;
        let a = Lane::assign(&api, &c, &task, &who)
            .await
            .map_err(|_| "phase_i")?;
        let b = Lane::assign(&api, &c, &task, "outsider")
            .await
            .map_err(|_| "phase_j")?;
        let claim = a.command(None, json!({"duration_seconds":120}))?;
        check(
            matches!(
                api.guarded("claim", "holder", &claim).await,
                Err(bpim::Error::Refused(_) | bpim::Error::Guard(_))
            ),
            "wrong_role",
        )?;
        let leased = primary
            .guarded("claim", "holder", &claim)
            .await
            .map_err(|_| "worker_claim")?;
        let mut pulse = a.active(&leased.value)?;
        pulse.input["duration_seconds"] = json!(600);
        let extended = primary
            .guarded("heartbeat", "pulse", &pulse)
            .await
            .map_err(|_| "pulse")?;
        check(
            extended
                == primary
                    .guarded("heartbeat", "pulse", &pulse)
                    .await
                    .map_err(refusal)?
                && extended.value["head"] != leased.value["head"],
            "pulse_replay",
        )?;
        let mut current = leased.value.clone();
        current["head"] = extended.value["head"].clone();
        let first = a.pass(&current, &b)?;
        let offer = primary
            .guarded("handoff", "offer", &first)
            .await
            .map_err(|_| "first_offer")?;
        let row = &offer.value;
        check(
            row.get("token").is_none() && row["reservation"]["id"].is_string(),
            "handoff_shape",
        )?;
        let take = b.command(
            Some(&row["head"]),
            json!({"reservation_id":row["reservation"]["id"],"duration_seconds":120}),
        )?;
        check(
            matches!(
                primary.guarded("redeem", "ordinary", &take).await,
                Err(bpim::Error::Refused(_) | bpim::Error::Guard(_))
            ),
            "recipient_only",
        )?;
        let received = secondary
            .guarded("redeem", "receive", &take)
            .await
            .map_err(|_| "take")?;
        check(
            received
                == secondary
                    .guarded("redeem", "receive", &take)
                    .await
                    .map_err(refusal)?
                && received.value["attempt"] != leased.value["attempt"],
            "take_replay",
        )?;
        let released = secondary
            .guarded("release", "yield", &b.active(&received.value)?)
            .await
            .map_err(|_| "yield")?;
        check(
            released.value["ended"] == received.value["attempt"]["id"],
            "ended_receipt",
        )?;
        let again = a.command(
            Some(&released.value["head"]),
            json!({"duration_seconds":120}),
        )?;
        let fresh = primary
            .guarded("claim", "again", &again)
            .await
            .map_err(|_| "again")?;
        let successor = primary
            .guarded("handoff", "second", &a.pass(&fresh.value, &b)?)
            .await
            .map_err(|_| "second_offer")?;
        let reserved = &successor.value;
        let cancel = b.command(
            Some(&reserved["head"]),
            json!({"reservation_id":reserved["reservation"]["id"]}),
        )?;
        let end = api
            .guarded("cancel-handoff", "cancel", &cancel)
            .await
            .map_err(|_| "cancel")?;
        check(
            end == api
                .guarded("cancel-handoff", "cancel", &cancel)
                .await
                .map_err(refusal)?,
            "cancel_replay",
        )?;
        let short = a.command(Some(&end.value["head"]), json!({"duration_seconds":3}))?;
        let expiring = primary
            .guarded("claim", "short", &short)
            .await
            .map_err(|_| "bounded_claim")?;
        let deadline = a.command(Some(&expiring.value["head"]), json!({}))?;
        let control = api.guarded("expire", "deadline", &deadline).await;
        check(
            matches!(
                control,
                Err(bpim::Error::Refused(_) | bpim::Error::Guard(_))
            ),
            "premature_expiry",
        )?;
        // The server clock determines eligibility. The committed response must
        // identify this attempt, and identical delivery must not advance twice.
        tokio::time::sleep(Duration::from_secs(4)).await;
        let ended = api
            .guarded("expire", "deadline", &deadline)
            .await
            .map_err(|_| "expired")?;
        check(
            ended.value["ended"] == expiring.value["attempt"]["id"]
                && ended
                    == api
                        .guarded("expire", "deadline", &deadline)
                        .await
                        .map_err(refusal)?,
            "expiry_receipt",
        )?;
        let revoke = b.command(Some(&ended.value["head"]), json!({}))?;
        let removed = api
            .guarded("revoke-run", "revoke", &revoke)
            .await
            .map_err(|_| "revocation")?;
        check(
            removed
                == api
                    .guarded("revoke-run", "revoke", &revoke)
                    .await
                    .map_err(refusal)?,
            "revocation_replay",
        )?;
        Ok(
            json!({"role_refused":true,"ownership":"released","changed_attempt":true,"cancelled":true,"revoked":true}),
        )
    }
}
