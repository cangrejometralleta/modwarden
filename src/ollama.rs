use crate::llm::JsonChatModel;
use anyhow::Context;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::time::Duration;

pub const DEFAULT_OLLAMA_URL: &str = "http://localhost:11434";
pub const DEFAULT_OLLAMA_MODEL: &str = "qwen2.5-coder:7b";

#[derive(Debug, Clone)]
pub struct OllamaClient {
    pub base_url: String,
    pub model: String,
}

#[derive(Debug, Deserialize)]
struct ChatResponse {
    message: ChatMessage,
}

#[derive(Debug, Deserialize, Serialize)]
struct ChatMessage {
    content: String,
}

impl OllamaClient {
    pub fn new(base_url: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            model: model.into(),
        }
    }

    /// Calls Ollama `/api/chat` with structured JSON output format and parses `message.content`.
    pub fn chat_json(
        &self,
        system: &str,
        user: &str,
        schema: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        let url = format!("{}/api/chat", self.base_url.trim_end_matches('/'));
        let payload = json!({
            "model": self.model,
            "stream": false,
            "format": schema,
            "messages": [
                { "role": "system", "content": system },
                { "role": "user", "content": user }
            ]
        });

        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(300))
            .build();

        let body = serde_json::to_string(&payload)?;
        let resp = agent
            .post(&url)
            .set("Content-Type", "application/json")
            .send_string(&body)
            .with_context(|| format!("failed to call Ollama at {url}"))?;

        let chat_resp: ChatResponse = serde_json::from_reader(resp.into_reader())
            .context("failed to parse Ollama /api/chat JSON envelope")?;

        let parsed: serde_json::Value = serde_json::from_str(&chat_resp.message.content)
            .with_context(|| {
                format!(
                    "Ollama returned non-JSON message.content: {}",
                    chat_resp.message.content
                )
            })?;

        Ok(parsed)
    }
}

impl JsonChatModel for OllamaClient {
    fn model_name(&self) -> &str {
        &self.model
    }

    fn complete_json(
        &self,
        system: &str,
        user: &str,
        schema: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        self.chat_json(system, user, schema)
    }
}
