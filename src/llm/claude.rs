use crate::llm::JsonChatModel;
use anyhow::Context;
use serde::Deserialize;
use serde_json::{json, Value};
use std::fmt;
use std::time::Duration;

const CLAUDE_TIMEOUT_SECS: u64 = 180;
const CLAUDE_API_VERSION: &str = "2023-06-01";
const CLAUDE_MAX_TOKENS: u32 = 4096;
const STRUCTURED_TOOL_NAME: &str = "emit_json";

#[derive(Clone)]
pub struct ClaudeModel {
    pub base_url: String,
    pub model: String,
    api_key: String,
}

impl fmt::Debug for ClaudeModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaudeModel")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct ClaudeEnvelope {
    content: Vec<ClaudeBlock>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClaudeBlock {
    ToolUse {
        name: String,
        input: Value,
    },
    Text {
        text: String,
    },
    #[serde(other)]
    Other,
}

impl ClaudeModel {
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

impl JsonChatModel for ClaudeModel {
    fn model_name(&self) -> &str {
        &self.model
    }

    fn complete_json(&self, system: &str, user: &str, schema: Value) -> anyhow::Result<Value> {
        let url = format!("{}/messages", self.base_url.trim_end_matches('/'));
        let payload = json!({
            "model": self.model,
            "max_tokens": CLAUDE_MAX_TOKENS,
            "system": system,
            "messages": [
                { "role": "user", "content": user }
            ],
            "tools": [
                {
                    "name": STRUCTURED_TOOL_NAME,
                    "description": "Return structured JSON conforming strictly to input_schema.",
                    "input_schema": schema
                }
            ],
            "tool_choice": {
                "type": "tool",
                "name": STRUCTURED_TOOL_NAME
            }
        });

        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(CLAUDE_TIMEOUT_SECS))
            .build();
        let body = serde_json::to_string(&payload)?;

        let resp = agent
            .post(&url)
            .set("Content-Type", "application/json")
            .set("x-api-key", &self.api_key)
            .set("anthropic-version", CLAUDE_API_VERSION)
            .send_string(&body)
            .with_context(|| format!("failed to call Claude at {url}"))?;

        let envelope: ClaudeEnvelope = serde_json::from_reader(resp.into_reader())
            .context("failed to parse Claude /messages JSON envelope")?;

        extract_claude_json(envelope.content)
    }
}

fn extract_claude_json(blocks: Vec<ClaudeBlock>) -> anyhow::Result<Value> {
    let mut fallback_text = None;
    for block in blocks {
        match block {
            ClaudeBlock::ToolUse { name, input } if name == STRUCTURED_TOOL_NAME => {
                return Ok(input);
            }
            ClaudeBlock::Text { text } if fallback_text.is_none() => {
                fallback_text = Some(text);
            }
            _ => {}
        }
    }

    let raw = fallback_text.context("Claude response contained neither tool_use nor text JSON")?;
    serde_json::from_str(raw.trim())
        .with_context(|| format!("Claude returned non-JSON text content: {raw}"))
}
