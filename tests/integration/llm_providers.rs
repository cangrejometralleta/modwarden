use crate::common;

use assert_cmd::Command;
use httpmock::prelude::*;
use modwarden::admission::admit;
use modwarden::admission::review::{AdmissionDecision, LlmReviewer};
use modwarden::admission::store::AdmissionStore;
use modwarden::llm::build_chat_model;
use modwarden::settings::{
    parse_dotenv_str, resolve_llm_settings, LlmOverrides, LlmProvider, DEFAULT_CLAUDE_MODEL,
    DEFAULT_GEMINI_MODEL, DEFAULT_OLLAMA_MODEL, DEFAULT_OPENAI_MODEL,
};
use serde_json::json;
use std::collections::HashMap;
use std::path::PathBuf;
use tempfile::TempDir;

fn stage_guest(name: &str, dir: &TempDir) -> PathBuf {
    let mod_dir = dir.path().join(name);
    std::fs::create_dir_all(mod_dir.join("src")).unwrap();
    std::fs::write(mod_dir.join("module.wasm"), common::guest_wasm(name)).unwrap();
    std::fs::copy(
        common::guest_dir(name).join("module.toml"),
        mod_dir.join("module.toml"),
    )
    .unwrap();
    std::fs::copy(
        common::guest_dir(name).join("src").join("lib.rs"),
        mod_dir.join("src").join("lib.rs"),
    )
    .unwrap();
    mod_dir
}

#[test]
fn precedence_runs_cli_then_env_then_dotenv_then_default_and_redacts_debug() {
    let dotenv = parse_dotenv_str(
        r#"
        # comment
        MODWARDEN_PROVIDER="openai"
        OPENAI_API_KEY="dotenv-openai-token"
        ANTHROPIC_API_KEY='dotenv-claude-token'
        "#,
    );

    // 1. Empty CLI & empty process env -> reads `.env`
    let empty_env = HashMap::new();
    let s1 = resolve_llm_settings(&LlmOverrides::default(), &empty_env, &dotenv).unwrap();
    assert_eq!(s1.provider, LlmProvider::OpenAi);
    assert_eq!(s1.model, DEFAULT_OPENAI_MODEL);
    assert_eq!(s1.api_key.as_deref(), Some("dotenv-openai-token"));
    assert!(
        !format!("{s1:?}").contains("dotenv-openai-token"),
        "Debug output must redact API tokens"
    );

    // 2. Exported process env beats `.env`
    let mut proc_env = HashMap::new();
    proc_env.insert("MODWARDEN_PROVIDER".to_string(), "claude".to_string());
    proc_env.insert("ANTHROPIC_API_KEY".to_string(), "env-claude-token".to_string());
    let s2 = resolve_llm_settings(&LlmOverrides::default(), &proc_env, &dotenv).unwrap();
    assert_eq!(s2.provider, LlmProvider::Claude);
    assert_eq!(s2.model, DEFAULT_CLAUDE_MODEL);
    assert_eq!(s2.api_key.as_deref(), Some("env-claude-token"));

    // 3. CLI flag beats exported process env and `.env`
    let cli = LlmOverrides {
        provider: Some(LlmProvider::Claude),
        model: Some("claude-opus-4-6".to_string()),
        api_key: Some("cli-claude-token".to_string()),
        api_url: Some("http://127.0.0.1:9999".to_string()),
    };
    let s3 = resolve_llm_settings(&cli, &proc_env, &dotenv).unwrap();
    assert_eq!(s3.model, "claude-opus-4-6");
    assert_eq!(s3.api_key.as_deref(), Some("cli-claude-token"));
    assert_eq!(s3.base_url, "http://127.0.0.1:9999");

    // 4. All empty -> defaults to local Ollama
    let s4 = resolve_llm_settings(&LlmOverrides::default(), &empty_env, &empty_env).unwrap();
    assert_eq!(s4.provider, LlmProvider::Ollama);
    assert_eq!(s4.model, DEFAULT_OLLAMA_MODEL);
}

#[test]
fn openai_and_claude_require_api_tokens() {
    let empty = HashMap::new();
    let openai_no_key = resolve_llm_settings(
        &LlmOverrides {
            provider: Some(LlmProvider::OpenAi),
            ..Default::default()
        },
        &empty,
        &empty,
    )
    .unwrap();
    assert!(build_chat_model(&openai_no_key).is_err());

    let claude_no_key = resolve_llm_settings(
        &LlmOverrides {
            provider: Some(LlmProvider::Claude),
            ..Default::default()
        },
        &empty,
        &empty,
    )
    .unwrap();
    assert!(build_chat_model(&claude_no_key).is_err());

    let gemini_no_key = resolve_llm_settings(
        &LlmOverrides {
            provider: Some(LlmProvider::Gemini),
            ..Default::default()
        },
        &empty,
        &empty,
    )
    .unwrap();
    assert_eq!(gemini_no_key.model, DEFAULT_GEMINI_MODEL);
    assert!(build_chat_model(&gemini_no_key).is_err());
}

#[test]
fn gemini_reviewer_sends_x_goog_api_key_and_parses_structured_verdict() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/models/gemini-2.5-flash:generateContent")
            .header("x-goog-api-key", "test-gemini-token")
            .body_contains("responseJsonSchema");
        then.status(200).json_body(json!({
            "candidates": [
                {
                    "content": {
                        "parts": [
                            { "text": "{\"verdict\":\"approve\",\"risks\":[]}" }
                        ]
                    }
                }
            ]
        }));
    });

    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let hello = stage_guest("hello", &mod_tmp);
    let store = AdmissionStore::open(state.path()).unwrap();

    let mut proc_env = HashMap::new();
    proc_env.insert("GOOGLE_API_KEY".to_string(), "test-gemini-token".to_string());
    let settings = resolve_llm_settings(
        &LlmOverrides {
            provider: Some(LlmProvider::Gemini),
            api_url: Some(server.base_url()),
            ..Default::default()
        },
        &proc_env,
        &HashMap::new(),
    )
    .unwrap();
    let reviewer = LlmReviewer(build_chat_model(&settings).unwrap());

    let decision = admit(&hello, &reviewer, &store, false).unwrap();
    mock.assert_hits(1);
    assert!(matches!(decision, AdmissionDecision::Admit { .. }));
}

#[test]
fn openai_reviewer_sends_bearer_token_and_parses_structured_verdict() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/chat/completions")
            .header("Authorization", "Bearer test-openai-token")
            .body_contains("json_schema");
        then.status(200).json_body(json!({
            "choices": [
                {
                    "message": {
                        "content": "{\"verdict\":\"approve\",\"risks\":[]}"
                    }
                }
            ]
        }));
    });

    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let hello = stage_guest("hello", &mod_tmp);
    let store = AdmissionStore::open(state.path()).unwrap();

    let settings = resolve_llm_settings(
        &LlmOverrides {
            provider: Some(LlmProvider::OpenAi),
            model: Some("gpt-4o-mini".to_string()),
            api_key: Some("test-openai-token".to_string()),
            api_url: Some(server.base_url()),
        },
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let reviewer = LlmReviewer(build_chat_model(&settings).unwrap());

    let decision = admit(&hello, &reviewer, &store, false).unwrap();
    mock.assert_hits(1);
    assert!(matches!(decision, AdmissionDecision::Admit { .. }));
}

#[test]
fn claude_reviewer_sends_x_api_key_and_extracts_tool_use_json() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/messages")
            .header("x-api-key", "test-claude-token")
            .header("anthropic-version", "2023-06-01")
            .body_contains("emit_json");
        then.status(200).json_body(json!({
            "content": [
                {
                    "type": "tool_use",
                    "name": "emit_json",
                    "input": {
                        "verdict": "reject",
                        "risks": ["suspicious template expansion"]
                    }
                }
            ]
        }));
    });

    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let hello = stage_guest("hello", &mod_tmp);
    let store = AdmissionStore::open(state.path()).unwrap();

    let settings = resolve_llm_settings(
        &LlmOverrides {
            provider: Some(LlmProvider::Claude),
            model: Some("claude-sonnet-4-5".to_string()),
            api_key: Some("test-claude-token".to_string()),
            api_url: Some(server.base_url()),
        },
        &HashMap::new(),
        &HashMap::new(),
    )
    .unwrap();
    let reviewer = LlmReviewer(build_chat_model(&settings).unwrap());

    let decision = admit(&hello, &reviewer, &store, false).unwrap();
    mock.assert_hits(1);
    assert!(matches!(
        decision,
        AdmissionDecision::Reject { reasons } if reasons == vec!["suspicious template expansion".to_string()]
    ));
}

#[test]
fn cli_admit_accepts_openai_flag_and_claude_env_token() {
    let openai_server = MockServer::start();
    openai_server.mock(|when, then| {
        when.method(POST)
            .path("/chat/completions")
            .header("Authorization", "Bearer cli-flag-key");
        then.status(200).json_body(json!({
            "choices": [{ "message": { "content": "{\"verdict\":\"approve\",\"risks\":[]}" } }]
        }));
    });

    let claude_server = MockServer::start();
    claude_server.mock(|when, then| {
        when.method(POST)
            .path("/messages")
            .header("x-api-key", "env-var-key");
        then.status(200).json_body(json!({
            "content": [{
                "type": "tool_use",
                "name": "emit_json",
                "input": { "verdict": "approve", "risks": [] }
            }]
        }));
    });

    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let hello = stage_guest("hello", &mod_tmp);

    // 1. OpenAI via --api-key CLI flag
    Command::cargo_bin("modwarden")
        .unwrap()
        .args([
            "--state",
            state.path().to_str().unwrap(),
            "admit",
            hello.to_str().unwrap(),
            "--reviewer",
            "openai",
            "--api-url",
            &openai_server.base_url(),
            "--api-key",
            "cli-flag-key",
        ])
        .assert()
        .success();

    // 2. Claude via ANTHROPIC_API_KEY env var
    Command::cargo_bin("modwarden")
        .unwrap()
        .env("ANTHROPIC_API_KEY", "env-var-key")
        .args([
            "--state",
            state.path().to_str().unwrap(),
            "admit",
            hello.to_str().unwrap(),
            "--reviewer",
            "claude",
            "--api-url",
            &claude_server.base_url(),
        ])
        .assert()
        .success();

    // 3. Gemini via GEMINI_API_KEY env var
    let gemini_server = MockServer::start();
    gemini_server.mock(|when, then| {
        when.method(POST)
            .path("/models/gemini-2.5-flash:generateContent")
            .header("x-goog-api-key", "gemini-env-key");
        then.status(200).json_body(json!({
            "candidates": [{
                "content": { "parts": [{ "text": "{\"verdict\":\"approve\",\"risks\":[]}" }] }
            }]
        }));
    });

    Command::cargo_bin("modwarden")
        .unwrap()
        .env("GEMINI_API_KEY", "gemini-env-key")
        .args([
            "--state",
            state.path().to_str().unwrap(),
            "admit",
            hello.to_str().unwrap(),
            "--reviewer",
            "gemini",
            "--api-url",
            &gemini_server.base_url(),
        ])
        .assert()
        .success();
}
