//! Reconcile published historical views against a verified live export. The
//! reference always comes from the same admitted case and immutable revision.
use super::*;
impl Live {
    pub(super) async fn installed_decisions(api: &CasefileClient<'_>, c: &Case, doc: &V) -> R<()> {
        let mut seen = std::collections::BTreeSet::new();
        for row in doc["resources"]
            .as_object()
            .ok_or("view_resources")?
            .values()
        {
            let member = match row["type"].as_str() {
                Some("bpim/submission") if row["body"]["submission"]["verdict"] == "failed" => {
                    "failed-submissions"
                }
                Some("bpim/submission") => "submission",
                Some("bpim/audit") => "audit",
                Some("bpim/outcome") => "outcome",
                Some("bpim/evidence") => "evidence",
                Some("bpim/decision") => "decision",
                _ => continue,
            };
            if !seen.insert(member) {
                continue;
            }
            let pin: bpim::Pin =
                serde_json::from_value(row["id"].clone()).map_err(|_| "installed_pin")?;
            let reference = bpim::Reference {
                id: pin.id.clone(),
                rev: Some(pin.rev),
                scope: Some(c.address.clone()),
            };
            let result = api
                .decision_record(c, member, &reference)
                .await
                .map_err(|_| "installed_record")?;
            check(
                result.id == pin && result.body == row["body"] && result.kind == row["type"],
                "decision_history",
            )?;
            if member == "submission" {
                check(
                    matches!(
                        api.decision_record(c, "failed-submissions", &reference)
                            .await,
                        Err(bpim::Error::Missing)
                    ),
                    "false_failure",
                )?;
            }
        }
        Ok(())
    }
}
