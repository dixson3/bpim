//! Installed synthetic archive boundary. Keep addresses, storage facts, keys,
//! and evidence private to this invocation. Publish only verified relations.
use super::*;

impl Live {
    pub(super) async fn installed_move(&self, activate: bool) -> R {
        let api = self.http.casefile().await.map_err(refusal)?;
        let dir = PathBuf::from(env::var_os("STORY_CUT_DIR").ok_or("staging")?);
        let read_doc = |name: &str| -> R {
            serde_json::from_slice(&fs::read(dir.join(name)).map_err(|_| "media_absent")?)
                .map_err(|_| "media_type")
        };
        let c: Case =
            serde_json::from_value(read_doc("synthetic-case")?).map_err(|_| "wrong_case")?;
        let report = read_doc("approval")?;
        check(
            report["state"] == "restore-verified" && report["case_id"] == json!(c.id),
            "not_verified",
        )?;
        let opened = api.open(&c.id).await.map_err(|_| "installed_open")?;
        let state = api
            .restore_status(&opened)
            .await
            .map_err(|_| "status_check")?;
        let expected = if activate {
            "replay-only"
        } else {
            "restore-verified"
        };
        check(
            state["state"] == expected
                && state["cut"] == report["cut"]
                && state["private_digest"] == report["private_digest"],
            "not_staged",
        )?;
        if activate {
            let commit = api
                .activate(&opened, "advance", &report)
                .await
                .map_err(|_| "activation")?;
            check(
                commit
                    == api
                        .activate(&opened, "advance", &report)
                        .await
                        .map_err(refusal)?,
                "second_activation",
            )?;
            let live = api.open(&c.id).await.map_err(refusal)?;
            check(
                live.generation == opened.generation + 1
                    && live.address == opened.address
                    && live.state == "active",
                "activation_readback",
            )?;
            // Use the installed Rust decoder as well as the independent HTTP
            // probes. A schema rejection or a generic transport error is a failure.
            check(
                matches!(
                    api.archive_status(&opened, 1).await,
                    Err(bpim::Error::Guard("archive-integrity"))
                ),
                "archive_guard_shape",
            )?;
            // A different key with the old, valid proof is a replay conflict.
            // Change just the cut so the request exercises the integrity guard.
            let mut changed = report.clone();
            let cut = report["cut"].as_i64().ok_or("restore_cut")?;
            changed["cut"] = json!(cut.checked_add(1).ok_or("restore_cut")?);
            check(
                matches!(
                    api.activate(&opened, "previous-generation", &changed).await,
                    Err(bpim::Error::Guard("restore-integrity"))
                ),
                "restore_guard_shape",
            )?;
            check(
                api.history(&live, "retained-note")
                    .await
                    .map_err(refusal)?
                    .len()
                    == 3,
                "history_loss",
            )?;
        } else {
            let ticket: bpim::archive::restore::Ticket =
                serde_json::from_value(read_doc("pinned")?).map_err(|_| "cut_spec")?;
            let terminal = api
                .retire(&c, "retire", &ticket.entry, &report)
                .await
                .map_err(|_| "retirement")?;
            check(
                terminal
                    == api
                        .retire(&c, "retire", &ticket.entry, &report)
                        .await
                        .map_err(refusal)?,
                "second_retirement",
            )?;
            check(
                api.restore_status(&c).await.map_err(refusal)?["state"] == "retired",
                "retirement_readback",
            )?;
        }
        Ok(json!({"active":activate,"replayed":true}))
    }
    pub(super) async fn installed_cut(&self) -> R {
        let api = self.http.casefile().await.map_err(|_| "cut_api")?;
        let c = api
            .provision(&Provision {
                key: Uuid::new_v4().to_string(),
                title: "Synthetic archive exercise".into(),
            })
            .await
            .map_err(|_| "cut_c")?;
        let second = self.worker.casefile().await.map_err(|_| "cut_second")?;
        let before = api.list().await.map_err(|_| "cut_before")?;
        check(
            before.iter().filter(|x| x.id == c.id).count() == 1,
            "registry_count",
        )?;
        let head = api.guard_state(&c).await.map_err(|_| "guard_read")?;
        check(head.is_object(), "profile_enrolled")?;
        let worker_cases = second.candidates().await.map_err(|_| "cut_worker_cases")?;
        check(
            !worker_cases.iter().any(|x| x.case.id == c.id),
            "empty_assignment",
        )?;
        let item = "retained-note";
        let draft = json!({"id":item,"kind":"input","body":{"title":"first"}});
        let one = write(
            &api,
            &c,
            "put-revision",
            "note",
            json!({(item):null}),
            draft.clone(),
        )
        .await?;
        let first = show(&api, &c, item).await?;
        check(
            json!(first.id) == one && first.body == draft["body"],
            "first_head",
        )?;
        let stored = api.history(&c, item).await.map_err(|_| "cut_stored")?;
        check(
            stored.len() == 1 && stored[0].id == first.id,
            "first_revision",
        )?;
        let conflicting = api
            .guarded(
                "put-revision",
                "note",
                &cmd(
                    &c,
                    json!({(item):null}),
                    json!({"id":item,"kind":"input","body":{"title":"changed"}}),
                ),
            )
            .await;
        check(
            matches!(conflicting, Err(bpim::Error::Conflict)),
            "revision_conflict",
        )?;
        check(
            api.history(&c, item).await.map_err(refusal)?.len() == 1
                && show(&api, &c, item).await?.id == first.id,
            "duplicate_effect",
        )?;
        let second_body = json!({"title":"second"});
        let two = write(
            &api,
            &c,
            "put-revision",
            "note-2",
            json!({(item):first.id.rev}),
            json!({"id":item,"kind":"input","body":second_body}),
        )
        .await?;
        let next = show(&api, &c, item).await?;
        check(
            json!(next.id) == two && next.body == second_body && first.id != next.id,
            "next_revision",
        )?;
        let old = api.tombstone(&c, "stale", &first.id).await;
        check(
            matches!(
                old,
                Err(bpim::Error::Guard(_) | bpim::Error::Conflict | bpim::Error::Refused(_))
            ),
            "stale_refusal",
        )?;
        check(
            show(&api, &c, item).await?.id == next.id
                && api.history(&c, item).await.map_err(refusal)?.len() == 2,
            "stale_effect",
        )?;
        let dropped = api
            .tombstone(&c, "drop", &next.id)
            .await
            .map_err(|_| "cut_dropped")?;
        let replay = api
            .tombstone(&c, "drop", &next.id)
            .await
            .map_err(|_| "cut_replay")?;
        check(
            dropped.call_id == replay.call_id
                && dropped.transaction == replay.transaction
                && dropped.value == replay.value,
            "tombstone_replay",
        )?;
        let history = api.history(&c, item).await.map_err(|_| "cut_history")?;
        check(
            history.len() == 3
                && history.iter().any(|x| x.id == first.id)
                && history.iter().any(|x| x.id == next.id),
            "tombstone_effect",
        )?;
        let bytes = b"public synthetic fixture";
        let blob = api
            .register_blob(&c, "bytes", bytes)
            .await
            .map_err(|_| "cut_blob")?;
        let repeated = api
            .register_blob(&c, "bytes", bytes)
            .await
            .map_err(|_| "cut_repeated")?;
        check(
            blob.call_id == repeated.call_id
                && blob.transaction == repeated.transaction
                && blob.value == repeated.value,
            "blob_replay",
        )?;
        check(
            matches!(
                api.register_blob(&c, "bytes", b"second fixture").await,
                Err(bpim::Error::Conflict)
            ),
            "changed_blob",
        )?;
        let closed = api
            .close_case(&c, "finish", "done")
            .await
            .map_err(|_| "cut_closed")?;
        let sealed = api.seal(&c, "sealed").await.map_err(|_| "cut_sealed")?;
        let cut = sealed.value["cut"].as_i64().ok_or("cut_absent")?;
        let replay = api
            .close_case(&c, "finish", "done")
            .await
            .map_err(|_| "cut_replay")?;
        check(
            closed.transaction == replay.transaction
                && closed.call_id == replay.call_id
                && closed.value == replay.value,
            "close_replay",
        )?;
        let again = api.seal(&c, "sealed").await.map_err(|_| "cut_again")?;
        check(
            again.transaction == sealed.transaction
                && again.value == sealed.value
                && again.call_id == sealed.call_id,
            "seal_replay",
        )?;
        let prior = api.archive_status(&c, cut).await.map_err(|_| "cut_prior")?;
        check(
            prior["state"] == "sealed-unexported" && prior["cut"] == cut,
            "incorrect_cut",
        )?;
        check(
            matches!(
                api.verify_archive(&c, "verify", cut).await,
                Err(bpim::Error::Missing)
            ),
            "absent_export",
        )?;
        check(
            prior == api.archive_status(&c, cut).await.map_err(refusal)?,
            "phantom_export",
        )?;
        let out = api
            .export(&c, "publication", cut)
            .await
            .map_err(|_| "cut_out")?;
        let done = api.archive_status(&c, cut).await.map_err(|_| "cut_done")?;
        check(
            prior != done
                && out.value["state"] == "exported"
                && done["state"] == "integrity-verified"
                && done["public_digest"].is_string()
                && out.value["public_digest"] == done["public_digest"],
            "missing_publication",
        )?;
        let proof = api
            .verify_archive(&c, "verify", cut)
            .await
            .map_err(|_| "cut_proof")?;
        let retry = api
            .export(&c, "publication", cut)
            .await
            .map_err(|_| "cut_retry")?;
        check(
            retry.value == out.value
                && retry.call_id == out.call_id
                && retry.transaction == out.transaction,
            "export_replay",
        )?;
        let repeated = api
            .verify_archive(&c, "verify", cut)
            .await
            .map_err(|_| "cut_repeated")?;
        check(
            proof.value == repeated.value
                && proof.transaction == repeated.transaction
                && proof.call_id == repeated.call_id,
            "verification_replay",
        )?;
        check(
            api.archive_status(&c, cut).await.map_err(refusal)? == done
                && proof.value["public_digest"] == out.value["public_digest"]
                && proof.value["state"] == "integrity-verified",
            "publication_changed",
        )?;
        let root = PathBuf::from(env::var_os("STORY_CUT_DIR").ok_or("comparison_home")?);
        private(&root.join("pinned"), &proof.value["ticket"])?;
        private(&root.join("synthetic-case"), &json!(c))?;
        Ok(json!({"history":history.len(),"sealed":cut>0,"unchanged":true}))
    }
}
