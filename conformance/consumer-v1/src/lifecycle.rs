use super::*;
impl Live {
    pub async fn lifecycle(&self, op: &str, a: &V) -> R {
        let api = self.http.casefile().await.map_err(refusal)?;
        let c = self.case.as_ref().ok_or("not_open")?;
        match op {
            "export" => {
                let evidence = api.case_evidence(c).await.map_err(refusal)?;
                let path = PathBuf::from(word(&a["path"])?);
                private(
                    &path,
                    &json!({"anchor":evidence.anchor(),"document":evidence.view().document()}),
                )?;
                Ok(json!({"path":path,"store":c.id,"sha256":sha(evidence.bytes())}))
            }
            "inspect" => {
                let proof = api.case_evidence(c).await.map_err(refusal)?;
                Ok(
                    json!({"store":c.id,"generation":c.generation,"heads":proof.view().document()["heads"],"cursor":proof.anchor().cursor}),
                )
            }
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
            "answer" | "seal_guard" => {
                let guard = show(&api, c, word(&a["guard"])?).await?;
                let mut input = json!({"guard":guard.id,"cycle":guard.body["cycle"]});
                let mut expected = heads(&[&json!(guard.id)])?;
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
                        "seal-guard",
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
