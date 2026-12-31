//! Shared public client fixture. Keep native administration out of consumer calls.
use bpim::{CasefileClient, Client};
use serde_json::{Value, json};

pub struct Public {
    pub base: String,
    pub client: Client,
    http: reqwest::Client,
}
impl Public {
    pub fn new(base: &str, credential: &str) -> Self {
        Self {
            base: base.into(),
            client: Client::new(base, credential.into()).unwrap(),
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .build()
                .unwrap(),
        }
    }
    pub async fn negotiate(&self) -> CasefileClient<'_> {
        self.client.casefile().await.unwrap()
    }
    pub fn member(&self, name: &str) -> String {
        format!("{}/casefile/sys/packages/bpim.casefile/{name}", self.base)
    }
    pub fn call(&self, name: &str, args: Value) -> reqwest::RequestBuilder {
        self.http
            .post(format!("{}/-/call", self.member(name)))
            .json(&json!({"arguments":args,"idempotencyKey":"sample"}))
    }
}
