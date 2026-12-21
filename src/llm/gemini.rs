use crate::llm::JsonChatModel;
use anyhow::Context;
use serde::Deserialize;
use serde_json::{json, Value};
use std::fmt;
use std::time::Duration;

const GEMINI_TIMEOUT_SECS: u64 = 180;

#[derive(Clone)]
pub struct GeminiModel {
    pub base_url: String,
    pub model: String,
    api_key: String,
}

impl fmt::Debug for GeminiModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeminiModel")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct GeminiEnvelope {
    candidates: Vec<GeminiCandidate>,
}

#[derive(Debug, Deserialize)]
struct GeminiCandidate {
    content: GeminiContent,
}

#[derive(Debug, Deserialize)]
struct GeminiContent {
    parts: Vec<GeminiPart>,
}

#[derive(Debug, Deserialize)]
struct GeminiPart {
    text: Option<String>,
}

impl GeminiModel {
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

impl JsonChatModel for GeminiModel {
    fn model_name(&self) -> &str {
        &self.model
    }

    fn complete_json(&self, system: &str, user: &str, schema: Value) -> anyhow::Result<Value> {
        let url = format!(
            "{}/models/{}:generateContent",
            self.base_url.trim_end_matches('/'),
            self.model
        );
        let payload = json!({
            "systemInstruction": {
                "parts": [{ "text": system }]
            },
            "contents": [
                {
                    "role": "user",
                    "parts": [{ "text": user }]
                }
            ],
            "generationConfig": {
                "responseMimeType": "application/json",
                "responseJsonSchema": schema
            }
        });

        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(GEMINI_TIMEOUT_SECS))
            .build();
        let body = serde_json::to_string(&payload)?;

        let resp = agent
            .post(&url)
            .set("Content-Type", "application/json")
            .set("x-goog-api-key", &self.api_key)
            .send_string(&body)
            .with_context(|| format!("failed to call Gemini at {url}"))?;

        let envelope: GeminiEnvelope = serde_json::from_reader(resp.into_reader())
            .context("failed to parse Gemini generateContent JSON envelope")?;
        let raw_text = envelope
            .candidates
            .into_iter()
            .next()
            .and_then(|c| c.content.parts.into_iter().find_map(|p| p.text))
            .context("Gemini response contained no text candidate")?;

        serde_json::from_str(raw_text.trim())
            .with_context(|| format!("Gemini returned non-JSON content: {raw_text}"))
    }
}
