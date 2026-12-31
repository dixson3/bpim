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
            "answer" => {
                let human = self.human.casefile().await.map_err(refusal)?;
                let record = show(&api, c, word(&a["request"])?).await?;
                let expected = heads(&[&json!(record.id)])?;
                write(
                    &human,
                    c,
                    "answer-request",
                    &Uuid::new_v4().to_string(),
                    expected,
                    json!({"request":record.id,"choice":a["choice"]}),
                )
                .await
            }
            _ => Err("unsupported"),
        }
    }
}
