//! Admission checks for private attempts, submissions and frozen gate decisions.
//! A valid AEAD envelope authenticates the sender, not the consistency of its rows.
use super::*;

fn revision<'a>(
    index: &BTreeMap<(&str, &str), &'a Value>,
    reference: &Value,
    kind: &str,
) -> Result<&'a Value> {
    let pin = (string(&reference["id"])?, string(&reference["rev"])?);
    let row = index.get(&pin).ok_or(Error::Guard("missing-receipt-pin"))?;
    guard(row["kind"] == format!("bpim/{kind}"))?;
    Ok(&row["body"])
}
pub(super) fn validate(history: &Value) -> Result<()> {
    let mut index = BTreeMap::new();
    let mut evidence = BTreeSet::new();
    let mut attempts = BTreeSet::new();
    let mut outcomes = BTreeSet::new();
    for row in list(&history["revisions"])? {
        let k = (string(&row["id"])?, string(&row["rev"])?);
        guard(index.insert(k, row).is_none())?;
        match string(&row["kind"])? {
            "bpim/evidence" => {
                evidence.insert(k);
            }
            "bpim/outcome" => {
                outcomes.insert(k);
            }
            "bpim/attempt" => {
                attempts.insert(k);
            }
            _ => {}
        }
    }
    let mut claims = BTreeMap::new();
    let mut completed = BTreeMap::new();
    let mut proofs = BTreeSet::new();
    let mut admitted_evidence = BTreeSet::new();
    let mut admitted_attempts = BTreeSet::new();
    let mut admitted_outcomes = BTreeSet::new();
    for r in list(&history["receipts"])? {
        let args = &r["args"];
        let reply = &r["result"];
        let actor = string(&r["principal"])?;
        if r["operation"] == "claim" {
            let attempt = &reply["attempt"];
            let record = revision(&index, attempt, "attempt")?;
            let secret = string(&reply["token"])?;
            let proof = digest(secret.as_bytes());
            let id = string(&attempt["id"])?;
            guard(
                !secret.is_empty()
                    && proofs.insert(proof.clone())
                    && record["worker"] == actor
                    && record["occurrence"] == args["occurrence"]
                    && record["generation"] == r["generation"],
            )?;
            guard(claims.insert(id, (actor, proof, attempt)).is_none())?;
            admitted_attempts.insert((id, string(&attempt["rev"])?));
        }
    }
    for r in list(&history["receipts"])? {
        let args = &r["args"];
        let reply = &r["result"];
        let actor = string(&r["principal"])?;
        if matches!(
            string(&r["operation"])?,
            "complete" | "heartbeat" | "release"
        ) {
            let id = string(&args["attempt_id"])?;
            let (worker, proof, attempt) = claims.get(id).ok_or(Error::Invalid)?;
            guard(actor == *worker && args["token"] == *proof)?;
            let snapshot = revision(&index, attempt, "attempt")?;
            guard(args["occurrence_id"] == snapshot["occurrence"]["id"])?;
            if r["operation"] == "complete" {
                let outcome = revision(&index, &reply["outcome"], "outcome")?;
                let data = revision(&index, &reply["evidence"], "evidence")?;
                let head = revision(&index, &reply["occurrence"], "occurrence")?;
                let submission = &args["submission"];
                guard(
                    outcome["attempt"] == **attempt
                        && data["attempt"] == **attempt
                        && outcome["evidence"] == reply["evidence"]
                        && head["outcome"] == reply["outcome"]
                        && reply["occurrence"]["id"] == args["occurrence_id"],
                )?;
                guard(
                    data["data"] == submission["evidence"]
                        && data["refs"] == submission["refs"]
                        && outcome["commit"] == submission["commit"]
                        && data["commit"] == submission["commit"]
                        && data["verdict"] == submission["verdict"]
                        && outcome["verdict"] == submission["verdict"],
                )?;
                if let Some(prior) = completed.insert(id, reply) {
                    guard(prior == reply)?;
                }
                for (role, set) in [
                    ("outcome", &mut admitted_outcomes),
                    ("evidence", &mut admitted_evidence),
                ] {
                    let x = &reply[role];
                    set.insert((string(&x["id"])?, string(&x["rev"])?));
                }
            } else {
                guard(reply["attempt_id"] == id)?;
            }
        }
        if r["operation"] == "decide-plan" {
            let proposal = revision(&index, &args["proposal"], "proposal")?;
            let verdict = revision(&index, &reply["decision"], "decision")?;
            guard(
                proposal["generation"] == r["generation"]
                    && proposal["gate"]["required"] == true
                    && list(&proposal["gate"]["approvers"])?
                        .iter()
                        .any(|v| v == actor)
                    && verdict["proposal"] == args["proposal"]
                    && verdict["decision"] == args["decision"],
            )?;
        }
    }
    guard(
        evidence == admitted_evidence
            && outcomes == admitted_outcomes
            && attempts == admitted_attempts,
    )?;
    for inert in list(&history["leases"])? {
        let k = string(&inert["attempt_id"])?;
        guard(!completed.contains_key(k))?;
    }
    Ok(())
}
