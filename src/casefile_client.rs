//! Origin-bound, fail-closed negotiation. Never derive a request URL from peer data.
use super::*;
use crate::{casefile::*, wire, wire_ops::fingerprint};
use serde::de::DeserializeOwned;

pub struct CasefileClient<'a> {
    client: &'a Client,
    catalog: Value,
}

fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Installation) }
}
fn read<T: DeserializeOwned>(value: Value) -> Result<T> {
    serde_json::from_value(value).map_err(|_| Error::Installation)
}
fn validate_assignment_reply(
    name: &str,
    args: &Value,
    expected: &Value,
    value: &Value,
) -> Result<()> {
    use crate::workflow::ownership::{run_id, slot_id};
    let task = args["occurrence"]["id"].as_str().ok_or(Error::Invalid)?;
    let run = run_id(args["run"].as_str().ok_or(Error::Invalid)?);
    let slot = slot_id(task);
    if let Some(h) = value.get("head") {
        check(h["id"] == slot && h["rev"] != expected[&slot])?;
    }
    match name {
        "authorize-run" => check(value["id"] == run),
        "revoke-run" => {
            check(value["revoked"]["id"] == run && value["revoked"]["rev"] != expected[&run])
        }
        "claim" | "redeem" => {
            let token = value["token"].as_str().ok_or(Error::Installation)?;
            check(
                value["occurrence"] == args["occurrence"]
                    && value["run"]["id"] == run
                    && value["run"]["rev"] == expected[&run]
                    && value["attempt"]["id"]
                        .as_str()
                        .is_some_and(|s| s.starts_with("attempt/"))
                    && token.len() == 43
                    && token
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            )
        }
        "heartbeat" => check(value["attempt_id"] == args["attempt_id"]),
        "handoff" => check(
            value["reservation"]["id"]
                .as_str()
                .is_some_and(|s| s.starts_with("reservation/")),
        ),
        "release" => check(value["ended"] == args["attempt_id"]),
        "cancel-handoff" => check(value["ended"] == args["reservation_id"]),
        _ => Ok(()),
    }
}
fn single_header<'a>(response: &'a reqwest::Response, key: &str) -> Result<&'a str> {
    let mut values = response.headers().get_all(key).iter();
    let value = values.next().ok_or(Error::Installation)?;
    check(values.next().is_none())?;
    value.to_str().map_err(|_| Error::Installation)
}
async fn receive(response: reqwest::Response) -> Result<Value> {
    check(single_header(&response, "bdp-revision")? == BDP_REVISION)?;
    check(single_header(&response, "content-type")? == "application/json")?;
    let bytes = response.bytes().await.map_err(|_| Error::Unavailable)?;
    wire::parse_unique(&bytes).map_err(|_| Error::Installation)
}
impl Client {
    /// Follow only the fixed same-origin relation from a known data scope.
    pub async fn casefile_from_scope(&self, address: &str) -> Result<CasefileClient<'_>> {
        self.scope(address)?;
        let signpost = self
            .http
            .get(address)
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        check(
            signpost.status() == 200 && single_header(&signpost, "link")? == wire::CASEFILE_LINK,
        )?;
        check(receive(signpost).await? == wire::discovery(address))?;
        self.casefile().await
    }

    /// Check all required declarations at the configured origin before obtaining a call handle.
    pub async fn casefile(&self) -> Result<CasefileClient<'_>> {
        let service = CasefileClient {
            client: self,
            catalog: catalog_body(),
        };
        service.verify().await?;
        Ok(service)
    }
}
impl CasefileClient<'_> {
    pub fn catalog(&self) -> &Value {
        &self.catalog
    }
    fn url(&self, id: &str) -> String {
        format!("{}/casefile/{id}", self.client.origin)
    }
    async fn verify(&self) -> Result<()> {
        let root = self.url("");
        let response = self
            .client
            .http
            .get(&root)
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        check(
            response.status() == 200 && single_header(&response, "link")? == wire::CASEFILE_LINK,
        )?;
        check(receive(response).await? == wire::discovery(&root))?;
        self.expect("sys/capabilities", wire::capabilities(&root, None))
            .await?;
        self.expect(CATALOG, representation(CATALOG).ok_or(Error::Installation)?)
            .await?;
        for name in MEMBERS {
            let id = path(name);
            self.expect(&id, representation(&id).ok_or(Error::Installation)?)
                .await?;
        }
        Ok(())
    }
    async fn expect(&self, id: &str, expected: Value) -> Result<()> {
        let response = self
            .client
            .http
            .get(self.url(id))
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        check(response.status() == 200)?;
        if id == "sys/capabilities" {
            check(single_header(&response, "link")? == wire::catalog_link())?;
        }
        let tag = format!("\"{}\"", fingerprint(&expected["body"]));
        check(single_header(&response, "etag")? == tag)?;
        check(receive(response).await? == expected)
    }
    async fn invoke<T: DeserializeOwned>(
        &self,
        name: &str,
        args: Value,
        key: Option<&str>,
    ) -> Result<T> {
        read(self.exchange(name, args, key).await?["outcome"]["value"].clone())
    }
    async fn exchange(&self, name: &str, args: Value, key: Option<&str>) -> Result<Value> {
        if name == "provision" || crate::workflow::guards::WRITES.contains(&name) {
            self.verify().await?;
        }
        let (input_schema, output_schema, _) = schema(name);
        if !conforms(&input_schema, &args) {
            return Err(Error::Invalid);
        }
        if key.is_some_and(|k| {
            !(1..=200).contains(&k.len())
                || !k
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        }) {
            return Err(Error::Invalid);
        }
        let generated = Uuid::new_v4().to_string();
        let input = json!({"arguments":args,"idempotencyKey":key.unwrap_or(&generated)});
        let response = self
            .client
            .http
            .post(self.url(&format!("{}/-/call", path(name))))
            .bearer_auth(&self.client.token)
            .json(&input)
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        decode_reply(response, &output_schema).await
    }
}
async fn decode_reply(response: reqwest::Response, output_schema: &Value) -> Result<Value> {
    let status = response.status().as_u16();
    if status != 200 && status != 409 {
        return Err(match status {
            400 => Error::Invalid,
            401 => Error::Unauthorized,
            403 => Error::Refused("forbidden"),
            404 => Error::Missing,
            503 => Error::Unavailable,
            _ => Error::Installation,
        });
    }
    let call = single_header(&response, "bdp-call-id")?.to_owned();
    let cause = single_header(&response, "bdp-cause")?.to_owned();
    let transaction = response
        .headers()
        .get("bdp-transaction")
        .map(|_| single_header(&response, "bdp-transaction").map(str::to_owned))
        .transpose()?;
    let result = receive(response).await?;
    check(result.get("transaction").and_then(Value::as_str) == transaction.as_deref())?;
    check(
        call.parse::<Uuid>().is_ok()
            && result["callId"] == call
            && result["cause"] == cause
            && cause == call,
    )?;
    let outcome = &result["outcome"];
    check(outcome.as_object().is_some_and(|fields| fields.len() == 2))?;
    if status == 409 {
        check(outcome["kind"] == "failure" && conforms(&failure_schema(), &outcome["error"]))?;
        return Err(match outcome["error"]["code"].as_str() {
            Some("request-conflict") => Error::Conflict,
            Some("stale-generation") => Error::Guard("stale-generation"),
            Some("stale-acquisition") => Error::Guard("stale-acquisition"),
            Some("stale-reservation") => Error::Guard("stale-reservation"),
            Some("run-ineligible") => Error::Guard("run-ineligible"),
            Some("run-conflict") => Error::Guard("run-conflict"),
            Some("lease-live") => Error::Guard("lease-live"),
            Some("not-ready") => Error::Guard("not-ready"),
            Some("wrong-recipient") => Error::Guard("wrong-recipient"),
            Some("occurrence-closed") => Error::Guard("occurrence-closed"),
            Some("generated-topology-locked") => Error::Guard("generated-topology-locked"),
            Some("stale-base") => Error::Guard("stale-base"),
            Some("stale-policy") => Error::Guard("stale-policy"),
            Some("duplicate-proposal") => Error::Guard("duplicate-proposal"),
            Some("pending-proposal") => Error::Guard("pending-proposal"),
            Some("no-eligible-approver") => Error::Guard("no-eligible-approver"),
            Some("plan-already-active") => Error::Guard("plan-already-active"),
            Some("proposal-closed") => Error::Guard("proposal-closed"),
            Some("stale-proposal") => Error::Guard("stale-proposal"),
            Some("obligation-conflict") => Error::Guard("obligation-conflict"),
            Some("invalid-legacy-base") => Error::Guard("invalid-legacy-base"),
            Some("commit-mismatch") => Error::Guard("commit-mismatch"),
            Some("stale-dispatch") => Error::Guard("stale-dispatch"),
            Some("guard-conflict") => Error::Guard("guard-conflict"),
            Some("request-resolved") => Error::Guard("request-resolved"),
            Some("observer-required") => Error::Guard("observer-required"),
            Some("stale-subject") => Error::Guard("stale-subject"),
            Some("approval-required") => Error::Guard("approval-required"),
            Some("hook-incomplete") => Error::Guard("hook-incomplete"),
            Some("plan-not-active") => Error::Guard("plan-not-active"),
            Some("invalid-outcome") => Error::Guard("invalid-outcome"),
            Some("stale-head") => Error::Guard("stale-head"),
            Some("enrollment-required") => Error::Guard("enrollment-required"),
            Some("case-immutable") => Error::Guard("case-immutable"),
            Some("decision-required") => Error::Guard("decision-required"),
            Some("dependency-cycle") => Error::Guard("dependency-cycle"),
            Some("duplicate-dependency") => Error::Guard("duplicate-dependency"),
            Some("formula-not-authorized") => Error::Guard("formula-not-authorized"),
            Some("guard-required") => Error::Guard("guard-required"),
            Some("managed-required") => Error::Guard("managed-required"),
            Some("resource-conflict") => Error::Guard("resource-conflict"),
            Some("stale-plan") => Error::Guard("stale-plan"),
            Some("unknown-head") => Error::Guard("unknown-head"),
            Some("archive-integrity") => Error::Guard("archive-integrity"),
            Some("restore-integrity") => Error::Guard("restore-integrity"),
            _ => Error::Installation,
        });
    }
    check(outcome["kind"] == "success" && conforms(output_schema, &outcome["value"]))?;
    Ok(result)
}
impl CasefileClient<'_> {
    fn verify_case(&self, case: &Case) -> Result<()> {
        parse_scope(&self.client.origin, &case.address).map_err(|_| Error::Installation)?;
        check(
            !case.id.0.is_nil()
                && case.generation > 0
                && !case.state.is_empty()
                && case.address.ends_with('/'),
        )
    }
    /// Observe the submitter at an exact head. Acceptance checks authority again under lock.
    /// Re-negotiate the authenticated live contract before trusting the signed cut.
    pub async fn case_evidence(&self, case: &Case) -> Result<case_evidence::Export> {
        self.verify_case(case)?;
        self.verify().await?;
        let authority: Value = self
            .invoke("evidence-authority", json!({"case":case}), None)
            .await?;
        check(authority["case"] == json!(case) && authority["format"] == case_evidence::FORMAT)?;
        let issuer = authority["issuer"].as_str().ok_or(Error::Installation)?;
        let message: Value = self
            .invoke("case-evidence", json!({"case":case}), None)
            .await?;
        case_evidence::Export::receive(message, issuer, case, &self.client.origin)
    }
    pub async fn owner_status(&self, case: &Case, owner: &str) -> Result<Value> {
        self.verify_case(case)?;
        validate_id(owner)?;
        let status: Value = self
            .invoke("owner-status", json!({"case":case,"owner":owner}), None)
            .await?;
        check(
            status["state"]["owner"]["id"] == owner
                && status["state"]["generation"] == case.generation
                && status["blockers"].is_array(),
        )?;
        Ok(status)
    }
    pub async fn process_checkpoint(&self, case: &Case) -> Result<Value> {
        self.verify_case(case)?;
        let state: Value = self
            .invoke("process-checkpoint", json!({"case":case}), None)
            .await?;
        check(
            state["store"] == case.address
                && state["case"] == json!(case.id)
                && state["generation"] == case.generation,
        )?;
        Ok(state)
    }
    pub async fn definition_profile(&self, case: &Case) -> Result<Value> {
        self.verify_case(case)?;
        self.invoke("definition-profile", json!({"case":case}), None)
            .await
    }
    async fn process_support(&self, case: &Case, format: &str, target: Option<&str>) -> Result<()> {
        use crate::definitions::{self, portable};
        let profile = self.definition_profile(case).await?;
        let installed = if matches!(format, portable::CASEFILE | portable::CASEFILE_PLAN) {
            portable::supports_casefile(&profile["casefile"], &case.address)
                && target.is_none_or(|t| t == "process" && format == portable::CASEFILE)
        } else if matches!(format, portable::FORMAT | portable::PLAN) {
            portable::supports(&profile["mounted"], &case.address)
                && target.is_none_or(|t| t == "process" && format == portable::FORMAT)
        } else {
            definitions::supports(&profile["native"], &case.address, format, target)
        };
        check(installed)
    }
    pub async fn validate_definition(
        &self,
        case: &Case,
        definition: &crate::definitions::Definition,
    ) -> Result<Value> {
        self.process_support(case, &definition.format, None).await?;
        let checked: Value = self
            .invoke(
                "validate-definition",
                json!({"case":case,"definition":definition}),
                None,
            )
            .await?;
        check(checked == crate::definitions::portable::validate(definition)?)?;
        Ok(checked)
    }
    /// Resolve the negotiated mounts at one checkpoint, even if a later
    /// publication moves a head during the individual revision reads.
    pub async fn casefile_mounts(&self, case: &Case) -> Result<Vec<Resource>> {
        use crate::definitions::portable;
        self.process_support(case, portable::CASEFILE, None).await?;
        let checkpoint = self.process_checkpoint(case).await?;
        let mut mounts = Vec::new();
        for item in checkpoint["heads"].as_array().ok_or(Error::Installation)? {
            let pin: Reference = read(item.clone())?;
            let Some(name) = pin.id.strip_prefix("definition/") else {
                continue;
            };
            check(
                pin.rev.is_some()
                    && pin
                        .scope
                        .as_ref()
                        .is_none_or(|address| address == &case.address),
            )?;
            let stored = self.show(case, &pin.id, pin.rev).await?;
            if stored.body["profile"] == portable::CASEFILE_PROFILE {
                Self::check_mount(name, &stored)?;
                mounts.push(stored);
            }
        }
        Ok(mounts)
    }
    fn check_mount(name: &str, stored: &Resource) -> Result<()> {
        use crate::definitions::portable;
        let source = &stored.body;
        let definition = read(
            json!({"name":name,"source_id":source["source_id"],"source":source["source"],"format":source["format"]}),
        )?;
        check(
            source["profile"] == portable::CASEFILE_PROFILE
                && portable::validate(&definition)? == *source,
        )
    }

    /// Select within a pinned edition. A shared source requires an explicit selector.
    pub async fn describe_casefile_process(
        &self,
        case: &Case,
        pin: &Reference,
        selector: &str,
    ) -> Result<Value> {
        use crate::definitions::portable;
        self.process_support(case, portable::CASEFILE, Some("process"))
            .await?;
        let name = pin.id.strip_prefix("definition/").ok_or(Error::Invalid)?;
        let stored = self.resolve_pin(case, pin).await?;
        Self::check_mount(name, &stored)?;
        let graph = portable::select_process(&stored.body, selector)?;
        Ok(
            json!({"definition":pin,"selector":selector,"digest":stored.body["digest"],"source_id":stored.body["source_id"],"graph":graph}),
        )
    }
    pub async fn process_result(&self, case: &Case, pin: &Reference) -> Result<Resource> {
        self.verify_case(case)?;
        check(
            pin.rev.is_some()
                && pin
                    .scope
                    .as_ref()
                    .is_none_or(|scope| scope == &case.address),
        )?;
        let resource: Resource = self
            .invoke(
                "process-result",
                json!({"case":case,"reference":{"id":pin.id,"rev":pin.rev}}),
                None,
            )
            .await?;
        check(
            resource.id.id == pin.id
                && Some(resource.id.rev) == pin.rev
                && resource.kind == "bpim/submission"
                && !resource.body["dispatch"].is_null(),
        )?;
        Ok(resource)
    }
    pub async fn submission_context(
        &self,
        case: &Case,
        attempt: &Pin,
        head: &Pin,
    ) -> Result<Value> {
        self.verify_case(case)?;
        let result: Value = self
            .invoke(
                "submission-context",
                json!({"case":case,"attempt":attempt,"head":head}),
                None,
            )
            .await?;
        check(
            result["attempt"] == json!(attempt)
                && result["head"] == json!(head)
                && result["generation"] == case.generation,
        )?;
        Ok(result)
    }
    /// Resolve a specific immutable revision through a negotiated decision read.
    pub async fn decision_record(
        &self,
        case: &Case,
        name: &str,
        reference: &Reference,
    ) -> Result<Resource> {
        self.verify_case(case)?;
        if !crate::workflow::decisions::READS.contains(&name)
            || reference.rev.is_none()
            || reference.scope.as_ref().is_some_and(|s| s != &case.address)
        {
            return Err(Error::Invalid);
        }
        let resource: Resource = self
            .invoke(name, json!({"case":case,"reference":reference}), None)
            .await?;
        let ty = if name == "failed-submissions" {
            "submission"
        } else {
            name
        };
        check(
            resource.id.id == reference.id
                && Some(resource.id.rev) == reference.rev
                && resource.kind == format!("bpim/{ty}"),
        )?;
        Ok(resource)
    }
    pub async fn guard_state(&self, case: &Case) -> Result<Value> {
        self.verify_case(case)?;
        self.invoke("guard-state", json!({"case":case}), None).await
    }
    pub async fn history(&self, case: &Case, id: &str) -> Result<Vec<Resource>> {
        self.verify_case(case)?;
        validate_id(id)?;
        let items: Vec<Resource> = self
            .invoke("history", json!({"case":case,"id":id}), None)
            .await?;
        check(!items.is_empty() && items.iter().all(|r| r.id.id == id && !r.id.rev.is_nil()))?;
        Ok(items)
    }
    /// Start one authorized child as the holder of a live managed acquisition.
    pub async fn start_child(&self, key: &str, command: &GuardedCommand) -> Result<CommittedCall> {
        self.guarded("start-child", key, command).await
    }

    /// Obtain a committed cut without supplying an address, run ID or key.
    /// Each record names its binding. The order has no selection semantics.
    pub async fn recover_case(&self, id: &CaseId) -> Result<Value> {
        self.recovery_cut(id, false).await
    }

    /// Private replay material for starts by this principal only. Treat this
    /// response like a claim. It contains a capability and cannot renew it.
    pub async fn recover_starts(&self, id: &CaseId) -> Result<Value> {
        self.recovery_cut(id, true).await
    }

    async fn recovery_cut(&self, id: &CaseId, private: bool) -> Result<Value> {
        let case = self.open(id).await?;
        let name = if private {
            "recover-start"
        } else {
            "case-recovery"
        };
        let cut: Value = self.invoke(name, json!({"case":case}), None).await?;
        check(
            cut["case"] == json!(case)
                && cut["store"] == case.address
                && cut["generation"] == case.generation
                && cut["cursor"].as_i64().is_some_and(|n| n >= 0),
        )?;
        let mut known = std::collections::BTreeSet::new();
        for item in cut["bindings"].as_array().ok_or(Error::Installation)? {
            let saved = &item["binding"]["body"];
            let parent = &saved["parent"];
            let child = &item["invocation"]["body"];
            check(
                item["binding"]["type"] == "bpim/child-start"
                    && known.insert(parent["id"].as_str().ok_or(Error::Installation)?)
                    && parent["id"] == item["binding"]["id"]["id"]
                    && item["parent"]["id"] == parent["parent"]
                    && item["owner"]["id"]["id"] == parent["owner"]["id"]
                    && item["definition"]["id"] == saved["definition"]
                    && child["parent_link"] == *parent
                    && child["definition"] == saved["definition"]
                    && child["run"] == saved["child"]["run"]
                    && item["run"]["id"]["id"] == child["run"]["id"]
                    && item["invocation"]["id"] == saved["child"]["invocation"]
                    && item["plan"]["id"] == parent["plan"]
                    && item["definition"]["body"]["digest"] == saved["digest"]
                    && item["ownership"]["original"]["id"] == parent["attempt"]
                    && item["subject"] == parent["subject"]
                    && item["delivery"]["hold"].is_boolean()
                    && item["delivery"]["ready"].is_boolean()
                    && item["delivery"]["state"] == item["owner"]["body"]["state"]
                    && item["delivery"]["run"]["id"] == item["owner"]["body"]["dispatch"]["run"]
                    && (item.get("private").is_some()
                        == (private && saved["generation"] == case.generation))
                    && (item.get("replay_case").is_some() == item.get("private").is_some()),
            )?;
        }
        Ok(cut)
    }
    /// Select a unique child invocation within a recovered case cut.
    pub fn lookup_child<'a>(
        cut: &'a Value,
        parent_id: &str,
        hook: &str,
        plan: &Value,
        generation: i32,
    ) -> Result<&'a Value> {
        let mut rows = cut["bindings"]
            .as_array()
            .ok_or(Error::Invalid)?
            .iter()
            .filter(|row| {
                let origin = &row["binding"]["body"]["parent"];
                origin["parent"]["id"] == parent_id
                    && origin["hook"] == hook
                    && origin["plan"] == *plan
                    && origin["generation"] == generation
            });
        let row = rows.next().ok_or(Error::Missing)?;
        check(rows.next().is_none())?;
        Ok(row)
    }

    /// Bind a named reviewer's explicit choice to the exact public request
    /// they inspected. The provider rechecks authority and time on delivery.
    pub fn continuation_decision(
        case: &Case,
        row: &Value,
        reviewed_subject: &str,
        choice: &str,
    ) -> Result<GuardedCommand> {
        let request = &row["continuation"]["request"];
        let body = &request["body"];
        let pin = &request["id"];
        let facts = &body["continuation"];
        let vote = match choice {
            "continue" => "approve",
            "stop" => "reject",
            _ => return Err(Error::Invalid),
        };
        check(
            body["case"] == json!(case.id)
                && body["generation"] == case.generation
                && body["state"] == "pending"
                && body["subject"] == reviewed_subject
                && facts["binding"] == row["binding"]["id"]
                && facts["child"] == row["invocation"]["id"]
                && facts["parent"] == row["binding"]["body"]["parent"]
                && facts["choices"]
                    .as_array()
                    .is_some_and(|options| options.contains(&json!(choice))),
        )?;
        let proposal = pin["id"].as_str().ok_or(Error::Invalid)?;
        let active = body["base"]["id"].as_str().ok_or(Error::Invalid)?;
        Ok(GuardedCommand {
            case: case.clone(),
            expected: json!({(active):body["base"]["rev"],(proposal):pin["rev"]}),
            input: json!({"base":body["base"],"proposal":pin,"decision":vote,"continuation":reviewed_subject}),
        })
    }

    /// Reconstruct the original delivery intent. Only the designated submitter
    /// can commit it, subject to renewed checks under the case lock.
    pub async fn settlement_command(&self, id: &CaseId, parent_id: &str) -> Result<GuardedCommand> {
        let cut = self.recover_starts(id).await?;
        let case: Case = serde_json::from_value(cut["case"].clone()).map_err(|_| Error::Invalid)?;
        let mut rows = cut["bindings"]
            .as_array()
            .ok_or(Error::Invalid)?
            .iter()
            .filter(|r| r["parent"]["id"]["id"] == parent_id);
        let row = rows.next().ok_or(Error::Missing)?;
        let replacement = &row["continuation"];
        let (run, invocation, outcome) = if replacement.is_object() {
            check(
                replacement["release"]["body"]["choice"] == "continue"
                    && replacement["decision"]["body"]["decision"] == "approve",
            )?;
            (
                &replacement["run"],
                &replacement["invocation"]["id"],
                &replacement["child_outcome"],
            )
        } else {
            (
                &row["run"],
                &row["binding"]["body"]["child"]["invocation"],
                &row["delivery"]["child_outcome"],
            )
        };
        check(
            rows.next().is_none()
                && run["body"]["state"] == "completed"
                && row["private"].is_object()
                && row["delivery"]["hold"] == false
                && (row["ownership"]["current"]["original_active"] == true
                    || row["delivery"]["settlement"].is_object()),
        )?;
        let original = &row["ownership"]["original"]["body"];
        let token = if original["worker"] == original["submitter"] {
            row["private"]["claim"]["token"].clone()
        } else {
            Value::Null
        };
        let start = &row["binding"]["body"];
        let parent = &start["parent"];
        let delivery = &row["delivery"];
        let head = if delivery["settlement"].is_object() {
            // Before renewable settlement, the initial fence was mandatory.
            delivery
                .get("observed_head")
                .filter(|p| p.is_object())
                .unwrap_or(&start["head"])
        } else {
            &row["ownership"]["head"]
        };
        let dispatch = &row["owner"]["body"]["dispatch"];
        let output = &run["body"]["outputs"]["commit"];
        let step = output["producer"]["step"].as_str().ok_or(Error::Invalid)?;
        check(
            run["body"]["steps"][step]["outcome"] == outcome["id"]
                && outcome["body"]["digest"] == output["digest"]
                && output["value"] == outcome["body"]["commit"],
        )?;
        let mut proof = json!({"binding":row["binding"]["id"],"parent_run":row["delivery"]["observed_run"],"child":run["id"],"invocation":invocation,"output":output,"evidence":outcome["body"]["evidence"],"subject":parent["subject"]});
        if replacement.is_object() {
            proof["release"] = replacement["release"]["id"].clone();
            proof["decision"] = replacement["decision"]["id"].clone();
            proof["held"] = replacement["held"]["id"].clone();
        }
        let mut expected = json!({("workflow/active-plan"):start["approved"]["rev"]});
        for pin in [
            &parent["owner"],
            &parent["attempt"],
            head,
            &start["run"],
            &row["delivery"]["observed_run"],
        ] {
            expected[pin["id"].as_str().ok_or(Error::Invalid)?] = pin["rev"].clone();
        }
        Ok(GuardedCommand {
            case,
            expected,
            input: json!({"occurrence":parent["owner"],"attempt":parent["attempt"],"head":head,"run":start["run"],"base":start["approved"],"token":token,"submission":{"commit":output["value"],"refs":[],"verdict":"passed","amendment":null,"evidence":{"settlement":proof,"result":{"producer":dispatch,"attempt":parent["attempt"],"digest":dispatch["digest"],"outputs":{"evidence":outcome["body"]["evidence"]["id"]}}}}}),
        })
    }

    pub async fn replay_child_start(&self, row: &Value) -> Result<CommittedCall> {
        let data = &row["private"];
        let binding = &row["binding"];
        let saved = &binding["body"];
        let input = &data["input"];
        check(
            data["value"]["binding"] == binding["id"]
                && data["value"]["invocation"] == saved["child"]["invocation"]
                && data["value"]["child"] == saved["child"]["run"]
                && data["receipt"]["callId"] == saved["receipt"]["callId"]
                && data["receipt"]["transaction"] == saved["receipt"]["transaction"]
                && row["replay_case"]["generation"] == saved["generation"]
                && input["parent"] == saved["parent"]["parent"]
                && input["occurrence"] == saved["parent"]["owner"]
                && input["hook"] == saved["parent"]["hook"]
                && input["cycle"] == saved["parent"]["cycle"]
                && input["subject"] == saved["parent"]["subject"]
                && input["plan"] == saved["parent"]["plan"]
                && input["attempt"] == saved["parent"]["attempt"]
                && input["definition"] == saved["definition"]
                && input["head"] == saved["head"]
                && input["run"] == saved["run"],
        )?;
        let command: GuardedCommand = read(
            json!({"case":row["replay_case"],"expected":data["expected"],"input":data["input"]}),
        )?;
        let result = self
            .start_child(data["key"].as_str().ok_or(Error::Invalid)?, &command)
            .await?;
        check(
            result.value == data["value"]
                && json!(result.call_id) == data["receipt"]["callId"]
                && json!(result.transaction) == data["receipt"]["transaction"],
        )?;
        Ok(result)
    }
    pub async fn guarded(
        &self,
        name: &str,
        key: &str,
        request: &GuardedCommand,
    ) -> Result<CommittedCall> {
        self.verify_case(&request.case)?;
        let normalized = request.normalize(name)?;
        if name == "start-child" {
            self.process_support(
                &request.case,
                crate::definitions::portable::FORMAT,
                Some("process"),
            )
            .await?;
        } else if name == "publish-definition" {
            check(normalized["format"] != crate::definitions::portable::PLAN)?;
            self.process_support(
                &request.case,
                normalized["format"].as_str().ok_or(Error::Invalid)?,
                None,
            )
            .await?;
        } else if name == "invoke-definition" {
            let mut reference: Reference = read(normalized["definition"].clone())?;
            reference.scope = Some(request.case.address.clone());
            let edition = self.resolve_pin(&request.case, &reference).await?;
            self.process_support(
                &request.case,
                edition.body["format"].as_str().ok_or(Error::Invalid)?,
                Some(normalized["target"].as_str().ok_or(Error::Invalid)?),
            )
            .await?;
        }
        let reply = self.exchange(name, json!(request), Some(key)).await?;
        let committed: CommittedCall = read(
            json!({"callId":reply["callId"],"cause":reply["cause"],"transaction":reply["transaction"],"value":reply["outcome"]["value"]}),
        )?;
        check(!committed.transaction.is_nil())?;
        if crate::workflow::ownership::OPS.contains(&name) {
            validate_assignment_reply(name, &normalized, &request.expected, &committed.value)?;
        }
        Ok(committed)
    }
    pub async fn restore_status(&self, case: &Case) -> Result<Value> {
        self.verify_case(case)?;
        let result: Value = self
            .invoke("restore-status", json!({"case":case}), None)
            .await?;
        if result.get("case_id").is_some() {
            check(
                result["case_id"] == json!(case.id)
                    && result["address"] == case.address
                    && result["generation"] == case.generation
                    && result["source_generation"] == 1,
            )?;
        }
        Ok(result)
    }
    /// Use the restricted verifier's post-commit report and the original replay-only case.
    pub async fn activate(&self, case: &Case, key: &str, report: &Value) -> Result<CommittedCall> {
        check(
            report["state"] == "restore-verified"
                && report["case_id"] == json!(case.id)
                && case.generation == 1
                && case.state == "replay-only",
        )?;
        let response=self.guarded("activate",key,&GuardedCommand{case:case.clone(),expected:json!({}),input:json!({"cut":report["cut"],"private_digest":report["private_digest"],"permit":report["activation_permit"]})}).await?;
        check(
            response.value["case_id"] == json!(case.id)
                && response.value["scope_id"] == report["scope_id"]
                && response.value["previous_cut"] == report["cut"]
                && response.value["generation"] == case.generation + 1
                && response.value["address"] == case.address,
        )?;
        Ok(response)
    }

    pub async fn archive_status(&self, case: &Case, cut: i64) -> Result<Value> {
        self.verify_case(case)?;
        self.invoke("status", json!({"case":case,"cut":cut}), None)
            .await
    }
    pub async fn reflect(&self) -> Result<Vec<Value>> {
        let result: Vec<Value> = self.invoke("reflect", json!({}), None).await?;
        check(result == MEMBERS.iter().map(|name| member(name)).collect::<Vec<_>>())?;
        Ok(result)
    }
    pub async fn provision(&self, request: &Provision) -> Result<Case> {
        let case = self
            .invoke(
                "provision",
                json!({"title":request.title}),
                Some(&request.key),
            )
            .await?;
        self.verify_case(&case)?;
        Ok(case)
    }
    pub async fn list(&self) -> Result<Vec<Case>> {
        let cases: Vec<Case> = self.invoke("list", json!({}), None).await?;
        for case in &cases {
            self.verify_case(case)?;
        }
        check(cases.windows(2).all(|pair| pair[0].id.0 < pair[1].id.0))?;
        Ok(cases)
    }
    pub async fn open(&self, id: &CaseId) -> Result<Case> {
        let case: Case = self.invoke("open", json!({"id":id}), None).await?;
        self.verify_case(&case)?;
        check(case.id == *id)?;
        Ok(case)
    }
    fn verify_ready(&self, d: &Discovery) -> Result<()> {
        self.verify_case(&d.case)?;
        for pin in &d.ready {
            validate_id(&pin.id)?;
            check(!pin.rev.is_nil())?;
        }
        Ok(())
    }
    pub async fn candidates(&self) -> Result<Vec<Discovery>> {
        let entries: Vec<Discovery> = self.invoke("candidates", json!({}), None).await?;
        for d in &entries {
            self.verify_ready(d)?;
            check(!d.ready.is_empty())?;
        }
        Ok(entries)
    }
    pub async fn ready(&self, case: &Case) -> Result<Discovery> {
        self.verify_case(case)?;
        let d: Discovery = self.invoke("ready", json!({"case":case}), None).await?;
        self.verify_ready(&d)?;
        check(d.case == *case)?;
        Ok(d)
    }
    async fn resource(&self, name: &str, case: &Case, reference: &Reference) -> Result<Resource> {
        self.verify_case(case)?;
        validate_id(&reference.id)?;
        if reference
            .scope
            .as_ref()
            .is_some_and(|scope| scope != &case.address)
        {
            return Err(Error::Invalid);
        }
        let value: Value = self
            .invoke(name, json!({"case":case,"reference":reference}), None)
            .await?;
        check(value["case"] == json!(case))?;
        let value = &value["resource"];
        let resource: Resource = read(value.clone())?;
        check(
            &json!(resource) == value
                && resource.id.id == reference.id
                && !resource.id.rev.is_nil()
                && reference.rev.is_none_or(|rev| rev == resource.id.rev)
                && !resource.kind.is_empty(),
        )?;
        Ok(resource)
    }
    pub async fn resolve_pin(&self, case: &Case, reference: &Reference) -> Result<Resource> {
        if reference.rev.is_none() || reference.scope.is_none() {
            return Err(Error::Invalid);
        }
        self.resource("resolve-pin", case, reference).await
    }
    pub async fn show(&self, case: &Case, id: &str, rev: Option<Uuid>) -> Result<Resource> {
        self.resource(
            "show",
            case,
            &Reference {
                id: id.into(),
                scope: Some(case.address.clone()),
                rev,
            },
        )
        .await
    }
}
