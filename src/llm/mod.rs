pub mod claude;
pub mod openai;

use crate::ollama::OllamaClient;
use crate::settings::{LlmProvider, LlmSettings};
use claude::ClaudeModel;
use openai::OpenAiModel;
use serde_json::Value;
use std::sync::Arc;

/// Business port for structured JSON completions, decoupling core logic from LLM vendors.
pub trait JsonChatModel: Send + Sync {
    fn model_name(&self) -> &str;

    fn complete_json(&self, system: &str, user: &str, schema: Value) -> anyhow::Result<Value>;
}

/// Builds the configured `JsonChatModel` adapter, requiring an API token for OpenAI and Claude.
pub fn build_chat_model(settings: &LlmSettings) -> anyhow::Result<Arc<dyn JsonChatModel>> {
    match settings.provider {
        LlmProvider::Ollama => Ok(Arc::new(OllamaClient::new(
            settings.base_url.clone(),
            settings.model.clone(),
        ))),
        LlmProvider::OpenAi => {
            let token = settings.api_key.clone().ok_or_else(|| {
                anyhow::anyhow!(
                    "missing OpenAI API token: pass --api-key or set OPENAI_API_KEY"
                )
            })?;
            Ok(Arc::new(OpenAiModel::new(
                settings.base_url.clone(),
                settings.model.clone(),
                token,
            )))
        }
        LlmProvider::Claude => {
            let token = settings.api_key.clone().ok_or_else(|| {
                anyhow::anyhow!(
                    "missing Claude API token: pass --api-key or set ANTHROPIC_API_KEY"
                )
            })?;
            Ok(Arc::new(ClaudeModel::new(
                settings.base_url.clone(),
                settings.model.clone(),
                token,
            )))
        }
    }
}
