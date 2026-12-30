//! Publish a formula once and instantiate it as both a graph and a process.
use bpim::{
    Client, Provision,
    definitions::{Definition, FORMATS, TARGETS},
};
use serde_json::json;
use std::env;
use uuid::Uuid;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let owner = Client::new(&env::var("BPIM_BASE_URL")?, env::var("BPIM_TOKEN")?)?;
    let case = owner
        .provision(&Provision {
            key: Uuid::new_v4().to_string(),
            title: "Invocation example".into(),
        })
        .await?;
    let edition = Definition {
        name: "checks".into(),
        source_id: "example".into(),
        format: FORMATS[0].into(),
        source: include_str!("../tests/fixtures/definitions/checks.toml").into(),
    };
    let pin = owner.publish_definition(&case, "publish", &edition).await?;
    let plan = owner
        .workflow(
            &case,
            "put-revision",
            "plan",
            json!({"id":"plan","kind":"plan","body":{"formula_pins":[pin]}}),
        )
        .await?;
    for (target, repo) in TARGETS.into_iter().zip(["frontend", "backend"]) {
        let ack = owner
            .workflow(
                &case,
                "invoke-definition",
                target,
                json!({"definition":pin,"plan":plan,"target":target,"bindings":{"repo":repo}}),
            )
            .await?;
        println!("{}", json!({"case":case,"acknowledgment":ack}));
    }
    Ok(())
}
