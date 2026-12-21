use crate::llm::JsonChatModel;
use anyhow::Context;
use serde::Deserialize;
use serde_json::{json, Value};
use std::fmt;
use std::time::Duration;

const OPENAI_TIMEOUT_SECS: u64 = 180;

#[derive(Clone)]
pub struct OpenAiModel {
    pub base_url: String,
    pub model: String,
    api_key: String,
}

impl fmt::Debug for OpenAiModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiModel")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct OpenAiEnvelope {
    choices: Vec<OpenAiChoice>,
}

#[derive(Debug, Deserialize)]
struct OpenAiChoice {
    message: OpenAiMessage,
}

#[derive(Debug, Deserialize)]
struct OpenAiMessage {
    content: Option<String>,
}

impl OpenAiModel {
    pub fn new(
        base_url: impl Into<String>,
        model: impl Into<String>,
        api_key: impl Into<String>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            model: model.into(),
            api_key: api_key.into(),
        }
    }
}

impl JsonChatModel for OpenAiModel {
    fn model_name(&self) -> &str {
        &self.model
    }

    fn complete_json(&self, system: &str, user: &str, schema: Value) -> anyhow::Result<Value> {
        let url = format!("{}/chat/completions", self.base_url.trim_end_matches('/'));
        let payload = json!({
            "model": self.model,
            "messages": [
                { "role": "system", "content": system },
                { "role": "user", "content": user }
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "modwarden_output",
                    "strict": true,
                    "schema": schema
                }
            }
        });

        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(OPENAI_TIMEOUT_SECS))
            .build();
        let body = serde_json::to_string(&payload)?;
        let auth_header = format!("Bearer {}", self.api_key);

        let resp = agent
            .post(&url)
            .set("Content-Type", "application/json")
            .set("Authorization", &auth_header)
            .send_string(&body)
            .with_context(|| format!("failed to call OpenAI at {url}"))?;

        let envelope: OpenAiEnvelope = serde_json::from_reader(resp.into_reader())
            .context("failed to parse OpenAI /chat/completions JSON envelope")?;
        let raw_content = envelope
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .context("OpenAI response contained no message content")?;

        serde_json::from_str(&raw_content)
            .with_context(|| format!("OpenAI returned non-JSON content: {raw_content}"))
    }
}
