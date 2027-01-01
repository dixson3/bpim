use super::*;
impl Live {
    pub async fn lifecycle(&self, op: &str, a: &V) -> R {
        let api = self.http.casefile().await.map_err(refusal)?;
        let c = self.case.as_ref().ok_or("not_open")?;
        match op {
            "export" | "inspect" | "evidence" => self.capture(op, a).await,
            "install_edition" => {
                let current = show(&api, c, "plan").await?;
                let name = word(&a["edition"])?;
                let edition = show(&api, c, &format!("definition/{name}")).await?;
                let mut body = current.body;
                body["plan_pin"] = json!(edition.id);
                let source = &mut body["mounted_plan"];
                source["name"] = json!(name);
                for k in ["format", "source_id", "source"] {
                    source[k] = edition.body[k].clone();
                }
                let id = word(&a["id"])?;
                let pin = write(
                    &api,
                    c,
                    "put-revision",
                    id,
                    json!({(id):null}),
                    json!({"id":id,"kind":"plan","body":body}),
                )
                .await?;
                let base = json!(show(&api, c, ACTIVE).await?.id);
                let policy = json!(show(&api, c, POLICY).await?.id);
                let adopted = write(
                    &api,
                    c,
                    "propose-plan",
                    &Uuid::new_v4().to_string(),
                    heads(&[&base, &policy])?,
                    json!({"base":base,"plan":pin}),
                )
                .await?;
                Ok(json!({"plan":pin,"active":adopted["active"],"edition":edition.id}))
            }
            "ready_case" => Ok(json!(
                self.worker
                    .casefile()
                    .await
                    .map_err(refusal)?
                    .ready(c)
                    .await
                    .map_err(refusal)?
                    .ready
            )),
            "owner" => {
                let name = word(&a["owner"])?;
                let details = api.owner_status(c, name).await.map_err(refusal)?;
                let item = show(&api, c, name).await?;
                Ok(
                    json!({"owner":item.id.id,"status":item.body["state"],"generation":c.generation,"details":details}),
                )
            }
            "guard" => api.guard_state(c).await.map_err(refusal),
            "request" => {
                let record = show(&api, c, word(&a["request"])?).await?;
                Ok(json!({"pin":record.id,"body":record.body}))
            }
            "enable_guard" => {
                let owner = show(&api, c, word(&a["owner"])?).await?;
                let dependent = show(&api, c, word(&a["dependent"])?).await?;
                let mut expected = heads(&[&json!(owner.id), &json!(dependent.id)])?;
                expected[format!("workflow/guard/{}", owner.id.id)] = V::Null;
                write(
                    &api,
                    c,
                    "enable-guard",
                    &Uuid::new_v4().to_string(),
                    expected,
                    json!({"owner":owner.id,"dependent":dependent.id}),
                )
                .await
            }
            "answer" | "seal_guard" | "close_occurrence" | "reopen_occurrence"
            | "claim_observer" | "submit_observer" => {
                let guard = show(&api, c, word(&a["guard"])?).await?;
                let mut input = json!({"guard":guard.id,"cycle":a.get("cycle").unwrap_or(&guard.body["cycle"])});
                let mut expected = heads(&[&json!(guard.id)])?;
                if matches!(op, "close_occurrence" | "reopen_occurrence") {
                    for field in ["owner", "dependent"] {
                        let row = show(&api, c, word(&guard.body[field]["id"])?).await?;
                        expected[&row.id.id] = json!(row.id.rev);
                    }
                    if op == "close_occurrence" {
                        return write(
                            &api,
                            c,
                            "close-occurrence",
                            &Uuid::new_v4().to_string(),
                            expected,
                            input,
                        )
                        .await;
                    }
                }
                if matches!(op, "claim_observer" | "submit_observer") {
                    input["request"] = a["request"].clone();
                    if op == "claim_observer" {
                        input["decision"] = a["decision"].clone();
                    } else {
                        input["grant"] = a["grant"].clone();
                        input["result"] = a["result"].clone();
                        for key in ["occurrence", "run"] {
                            let p = &a["result"]["context"][key];
                            expected[word(&p["id"])?] = p["rev"].clone();
                        }
                    }
                    let client = if a["principal"] == "owner" {
                        &self.http
                    } else {
                        &self.human
                    };
                    let human = client.casefile().await.map_err(refusal)?;
                    return write(
                        &human,
                        c,
                        &op.replace('_', "-"),
                        &Uuid::new_v4().to_string(),
                        expected,
                        input,
                    )
                    .await;
                }
                if op == "answer" {
                    check(a["request"] == guard.body["request"]["id"], "wrong_request")?;
                    input["request"] = guard.body["request"].clone();
                    input["choice"] = a["choice"].clone();
                    let human = self.human.casefile().await.map_err(refusal)?;
                    write(
                        &human,
                        c,
                        "answer-request",
                        &Uuid::new_v4().to_string(),
                        expected,
                        input,
                    )
                    .await
                } else {
                    let active = show(&api, c, ACTIVE).await?;
                    expected[ACTIVE] = json!(active.id.rev);
                    input["plan"] = a["plan"].clone();
                    write(
                        &api,
                        c,
                        if op == "seal_guard" {
                            "seal-guard"
                        } else {
                            "reopen-occurrence"
                        },
                        &Uuid::new_v4().to_string(),
                        expected,
                        input,
                    )
                    .await
                }
            }
            _ => Err("unsupported"),
        }
    }
}
