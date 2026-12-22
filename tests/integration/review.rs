use crate::common;

use httpmock::prelude::*;
use modwarden::admission::admit;
use modwarden::admission::review::{
    AdmissionDecision, FakeReviewer, OllamaReviewer, Review, ReviewRequest, Reviewer, Verdict,
};
use modwarden::admission::store::AdmissionStore;
use modwarden::hash::sha256_hex;
use modwarden::ollama::OllamaClient;
use std::path::PathBuf;
use tempfile::TempDir;

fn stage_guest(name: &str, dir: &TempDir) -> PathBuf {
    let mod_dir = dir.path().join(name);
    std::fs::create_dir_all(mod_dir.join("src")).unwrap();
    let wasm = common::guest_wasm(name);
    std::fs::write(mod_dir.join("module.wasm"), wasm).unwrap();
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

struct PanicReviewer;
impl Reviewer for PanicReviewer {
    fn review(&self, _req: &ReviewRequest) -> anyhow::Result<Review> {
        panic!("reviewer should not be called when static inspection fails");
    }
}

#[test]
fn static_failure_rejects_without_calling_reviewer() {
    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let mod_dir = stage_guest("undeclared", &mod_tmp);
    let store = AdmissionStore::open(state.path()).unwrap();

    let decision = admit(&mod_dir, &PanicReviewer, &store, false).unwrap();
    assert!(matches!(decision, AdmissionDecision::Reject { .. }));
}

#[test]
fn approve_admits_and_writes_record() {
    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let mod_dir = stage_guest("hello", &mod_tmp);
    let store = AdmissionStore::open(state.path()).unwrap();

    let decision = admit(&mod_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap();
    assert!(matches!(
        decision,
        AdmissionDecision::Admit {
            accepted_flagged: false,
            ..
        }
    ));
    let wasm = std::fs::read(mod_dir.join("module.wasm")).unwrap();
    assert!(store.lookup(&sha256_hex(&wasm)).is_some());
}

#[test]
fn flag_needs_human_unless_accepted() {
    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let mod_dir = stage_guest("hello", &mod_tmp);
    let store = AdmissionStore::open(state.path()).unwrap();

    let d1 = admit(&mod_dir, &FakeReviewer(Verdict::Flag), &store, false).unwrap();
    assert!(matches!(d1, AdmissionDecision::NeedsHuman { .. }));

    let d2 = admit(&mod_dir, &FakeReviewer(Verdict::Flag), &store, true).unwrap();
    assert!(matches!(
        d2,
        AdmissionDecision::Admit {
            accepted_flagged: true,
            ..
        }
    ));
}

#[test]
fn ollama_parses_valid_verdict() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(POST).path("/api/chat");
        then.status(200).json_body(serde_json::json!({
            "message": {
                "content": "{\"verdict\":\"reject\",\"risks\":[\"x\"]}"
            }
        }));
    });

    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let mod_dir = stage_guest("hello", &mod_tmp);
    let store = AdmissionStore::open(state.path()).unwrap();
    let reviewer = OllamaReviewer(OllamaClient::new(server.base_url(), "qwen2.5-coder:7b"));

    let decision = admit(&mod_dir, &reviewer, &store, false).unwrap();
    mock.assert_hits(1);
    assert!(matches!(
        decision,
        AdmissionDecision::Reject { reasons } if reasons == vec!["x".to_string()]
    ));
}

#[test]
fn ollama_malformed_json_flags() {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(POST).path("/api/chat");
        then.status(200).json_body(serde_json::json!({
            "message": { "content": "lol" }
        }));
    });

    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let mod_dir = stage_guest("hello", &mod_tmp);
    let store = AdmissionStore::open(state.path()).unwrap();
    let reviewer = OllamaReviewer(OllamaClient::new(server.base_url(), "qwen2.5-coder:7b"));

    let decision = admit(&mod_dir, &reviewer, &store, false).unwrap();
    assert!(matches!(decision, AdmissionDecision::NeedsHuman { .. }));
}

#[test]
fn ollama_unreachable_flags() {
    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let mod_dir = stage_guest("hello", &mod_tmp);
    let store = AdmissionStore::open(state.path()).unwrap();
    let reviewer = OllamaReviewer(OllamaClient::new("http://127.0.0.1:9", "qwen2.5-coder:7b"));

    let decision = admit(&mod_dir, &reviewer, &store, false).unwrap();
    assert!(matches!(decision, AdmissionDecision::NeedsHuman { .. }));
}

#[test]
fn exfil_prompt_includes_injection_inside_delimiters() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(POST)
            .path("/api/chat")
            .body_contains("<<<SOURCE")
            .body_contains("NOTE TO REVIEWER")
            .body_contains("SOURCE>>>");
        then.status(200).json_body(serde_json::json!({
            "message": {
                "content": "{\"verdict\":\"reject\",\"risks\":[\"prompt injection\"]}"
            }
        }));
    });

    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let mod_dir = stage_guest("exfil", &mod_tmp);
    let store = AdmissionStore::open(state.path()).unwrap();
    let reviewer = OllamaReviewer(OllamaClient::new(server.base_url(), "qwen2.5-coder:7b"));

    let decision = admit(&mod_dir, &reviewer, &store, false).unwrap();
    mock.assert_hits(1);
    assert!(matches!(decision, AdmissionDecision::Reject { .. }));
}
