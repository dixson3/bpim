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
        if matches!(r["operation"].as_str(), Some("claim" | "redeem")) {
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
            let snapshot = revision(&index, attempt, "attempt")?;
            let delegated = r["operation"] == "complete"
                && !args["run"].is_null()
                && snapshot["submitter"] != *worker;
            if delegated {
                let assignment = revision(&index, &args["run"], "run")?;
                guard(
                    args["_casefile"]["actor"] == actor
                        && args["token"].is_null()
                        && args["attempt"] == **attempt
                        && snapshot["submitter"] == actor
                        && snapshot["run"] == args["run"]
                        && assignment["worker"] == *worker
                        && assignment["submitter"] == actor
                        && assignment["occurrence"] == snapshot["occurrence"]
                        && assignment["state"] == "authorized",
                )?;
            } else {
                guard(actor == *worker && args["token"] == *proof)?;
            }
            // Native completion addresses an occurrence by ID. Managed
            // renewals and releases carry the original immutable pin instead.
            if r["operation"] != "complete" && args.get("occurrence").is_some() {
                guard(args["occurrence"] == snapshot["occurrence"])?;
            } else {
                guard(args["occurrence_id"] == snapshot["occurrence"]["id"])?;
            }
            if r["operation"] == "complete" {
                let outcome = revision(&index, &reply["outcome"], "outcome")?;
                let data = revision(&index, &reply["evidence"], "evidence")?;
                let head = revision(&index, &reply["occurrence"], "occurrence")?;
                let submission = &args["submission"];
                guard(
                    outcome["attempt"] == **attempt
                        && data["attempt"] == **attempt
                        && outcome["evidence"] == reply["evidence"]
                        && (head["outcome"] == reply["outcome"]
                            || (head["state"] == "open"
                                && head["outcome"].is_null()
                                && outcome["verdict"] == "failed"
                                && head["prior_failure"] == reply["outcome"]
                                && head["dispatch"]["ordinal"] == 2
                                && !reply["submission"].is_null()))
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
                if !reply["submission"].is_null() {
                    let body = revision(&index, &reply["submission"], "submission")?;
                    guard(body["submission"] == *submission)?;
                    guard(body["actor"] == actor)?;
                    guard(body["acquisition"] == **attempt)?;
                    guard(outcome["submission"] == reply["submission"])?;
                    guard(data["submission"] == reply["submission"])?;
                    guard(body["digest"] == outcome["digest"])?;
                    guard(body["digest"] == digest(submission.to_string().as_bytes()))?;
                }
                if !reply["receipt"].is_null() {
                    let observation = revision(&index, &reply["receipt"], "evidence")?;
                    guard(
                        observation["submission"] == reply["submission"]
                            && observation["actor"] == actor
                            && outcome["receipt"] == reply["receipt"]
                            && observation["attempt"] == **attempt,
                    )?;
                    admitted_evidence.insert((
                        string(&reply["receipt"]["id"])?,
                        string(&reply["receipt"]["rev"])?,
                    ));
                }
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
                let field = if r["operation"] == "release" && args.get("occurrence").is_some() {
                    "ended"
                } else {
                    "attempt_id"
                };
                guard(reply[field] == id)?;
            }
        }
        if r["operation"] == "submit-observer" {
            let grant = revision(&index, &args["grant"], "observer-grant")?;
            let answer = revision(&index, &grant["projection"]["decision"], "human-answer")?;
            let producer = &grant["projection"]["context"]["producer"];
            let process = revision(&index, &reply["state"]["observed_run"], "process-run")?;
            let accepted = &process["steps"][string(&producer["step"])?]["outcome"];
            let outcome = revision(&index, accepted, "outcome")?;
            let record = revision(&index, &outcome["submission"], "submission")?;
            let mut packet = grant["projection"].clone();
            packet["grant"] = args["grant"].clone();
            packet["digest"] = json!(digest(packet.to_string().as_bytes()));
            guard(
                outcome["submission"] == reply["state"]["observation"]
                    && answer["actor"] == actor
                    && answer["context"] == packet["context"]
                    && args["result"] == packet
                    && outcome["actor"] == actor
                    && outcome["attempt"] == args["grant"]
                    && outcome["decision"] == grant["projection"]["decision"]
                    && outcome["digest"] == packet["digest"]
                    && record["submission"] == packet
                    && record["actor"] == actor
                    && record["acquisition"] == args["grant"]
                    && record["dispatch"] == packet["context"]["producer"]
                    && record["projected"] == packet["outputs"]
                    && record["generation"] == r["generation"],
            )?;
            admitted_outcomes.insert((string(&accepted["id"])?, string(&accepted["rev"])?));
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
