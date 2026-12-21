use std::collections::HashMap;
use std::fmt;
use std::path::Path;

pub const DEFAULT_OLLAMA_URL: &str = "http://localhost:11434";
pub const DEFAULT_OLLAMA_MODEL: &str = "qwen2.5-coder:7b";

pub const DEFAULT_OPENAI_URL: &str = "https://api.openai.com/v1";
pub const DEFAULT_OPENAI_MODEL: &str = "gpt-4o-mini";

pub const DEFAULT_CLAUDE_URL: &str = "https://api.anthropic.com/v1";
pub const DEFAULT_CLAUDE_MODEL: &str = "claude-sonnet-4-5";

pub const DEFAULT_GEMINI_URL: &str = "https://generativelanguage.googleapis.com/v1beta";
pub const DEFAULT_GEMINI_MODEL: &str = "gemini-2.5-flash";

/// Supported real LLM providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LlmProvider {
    Ollama,
    OpenAi,
    Claude,
    Gemini,
}

impl LlmProvider {
    pub fn parse_name(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ollama" => Ok(Self::Ollama),
            "openai" => Ok(Self::OpenAi),
            "claude" | "anthropic" => Ok(Self::Claude),
            "gemini" | "google" => Ok(Self::Gemini),
            other => anyhow::bail!(
                "unknown LLM provider '{other}' (expected ollama, openai, claude, or gemini)"
            ),
        }
    }
}

/// CLI-level optional overrides before falling back to environment and `.env`.
#[derive(Default, Clone)]
pub struct LlmOverrides {
    pub provider: Option<LlmProvider>,
    pub model: Option<String>,
    pub api_key: Option<String>,
    pub api_url: Option<String>,
}

/// Resolved LLM configuration with redacted Debug formatting so tokens never leak to logs.
#[derive(Clone, PartialEq, Eq)]
pub struct LlmSettings {
    pub provider: LlmProvider,
    pub model: String,
    pub base_url: String,
    pub api_key: Option<String>,
}

impl fmt::Debug for LlmSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let masked_key = self.api_key.as_ref().map(|_| "[REDACTED]");
        f.debug_struct("LlmSettings")
            .field("provider", &self.provider)
            .field("model", &self.model)
            .field("base_url", &self.base_url)
            .field("api_key", &masked_key)
            .finish()
    }
}

/// Loads `.env` from `dir` (if present), merges with process environment, and resolves `LlmSettings`.
pub fn load_llm_settings(dir: &Path, cli: &LlmOverrides) -> anyhow::Result<LlmSettings> {
    let dotenv_raw = std::fs::read_to_string(dir.join(".env")).unwrap_or_default();
    let dotenv_map = parse_dotenv_str(&dotenv_raw);
    let process_map: HashMap<String, String> = std::env::vars().collect();
    resolve_llm_settings(cli, &process_map, &dotenv_map)
}

/// Resolves settings using strict one-way precedence: `cli` -> `process_env` -> `dotenv` -> default.
pub fn resolve_llm_settings(
    cli: &LlmOverrides,
    process_env: &HashMap<String, String>,
    dotenv: &HashMap<String, String>,
) -> anyhow::Result<LlmSettings> {
    let provider = match cli.provider {
        Some(p) => p,
        None => match lookup_var("MODWARDEN_PROVIDER", process_env, dotenv) {
            Some(val) => LlmProvider::parse_name(&val)?,
            None => LlmProvider::Ollama,
        },
    };

    let (default_model, default_url, url_var, key_vars): (&str, &str, &str, &[&str]) =
        match provider {
            LlmProvider::Ollama => (DEFAULT_OLLAMA_MODEL, DEFAULT_OLLAMA_URL, "OLLAMA_URL", &[]),
            LlmProvider::OpenAi => (
                DEFAULT_OPENAI_MODEL,
                DEFAULT_OPENAI_URL,
                "OPENAI_BASE_URL",
                &["OPENAI_API_KEY"],
            ),
            LlmProvider::Claude => (
                DEFAULT_CLAUDE_MODEL,
                DEFAULT_CLAUDE_URL,
                "ANTHROPIC_BASE_URL",
                &["ANTHROPIC_API_KEY"],
            ),
            LlmProvider::Gemini => (
                DEFAULT_GEMINI_MODEL,
                DEFAULT_GEMINI_URL,
                "GEMINI_BASE_URL",
                &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
            ),
        };

    let model = clean_opt(cli.model.clone())
        .or_else(|| lookup_var("MODWARDEN_MODEL", process_env, dotenv))
        .unwrap_or_else(|| default_model.to_string());

    let base_url = clean_opt(cli.api_url.clone())
        .or_else(|| lookup_var(url_var, process_env, dotenv))
        .unwrap_or_else(|| default_url.to_string());

    let api_key = clean_opt(cli.api_key.clone()).or_else(|| {
        key_vars
            .iter()
            .find_map(|k| lookup_var(k, process_env, dotenv))
    });

    Ok(LlmSettings {
        provider,
        model,
        base_url,
        api_key,
    })
}

/// Parses `KEY=VALUE` lines from a `.env` string, ignoring comments and blank lines.
pub fn parse_dotenv_str(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let stripped = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((k, v)) = stripped.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let val = unquote_env_value(v.trim());
        if !val.is_empty() {
            map.insert(key.to_string(), val);
        }
    }
    map
}

fn unquote_env_value(val: &str) -> String {
    if val.len() >= 2
        && ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
    {
        val[1..val.len() - 1].to_string()
    } else {
        val.to_string()
    }
}

fn lookup_var(
    key: &str,
    process_env: &HashMap<String, String>,
    dotenv: &HashMap<String, String>,
) -> Option<String> {
    clean_opt(process_env.get(key).cloned()).or_else(|| clean_opt(dotenv.get(key).cloned()))
}

fn clean_opt(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}
