use crate::common;

use modwarden::admission::admit;
use modwarden::admission::review::{AdmissionDecision, FakeReviewer, Verdict};
use modwarden::admission::store::AdmissionStore;
use modwarden::events::JsonlSink;
use modwarden::monitor::{read_alerts, Monitor, DEFAULT_BASELINE_RUNS};
use modwarden::postmortem::{
    build_guard_crate, resolve_target_dir, run_postmortem, MaliciousPostmortem, PostmortemArtifact,
    SpecGuardPostmortem,
};
use modwarden::runtime::caps::seed_demo_hello_kv;
use modwarden::runtime::{Runtime, RuntimeConfig};
use modwarden::server::{router, PipelineHandle, ServerState};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::TempDir;

struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn stage_hello(dest: &TempDir) -> PathBuf {
    let dir = dest.path().join("hello");
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("module.wasm"), common::guest_wasm("hello")).unwrap();
    std::fs::copy(
        common::guest_dir("hello").join("module.toml"),
        dir.join("module.toml"),
    )
    .unwrap();
    std::fs::copy(
        common::guest_dir("hello").join("src").join("lib.rs"),
        dir.join("src").join("lib.rs"),
    )
    .unwrap();
    dir
}

async fn start_server(state_dir: &TempDir, handler_dir: &Path) -> String {
    let rt = Arc::new(
        Runtime::new(RuntimeConfig {
            state_dir: state_dir.path().to_path_buf(),
        })
        .unwrap(),
    );
    let store = AdmissionStore::open(state_dir.path()).unwrap();
    let handler = rt.load_admitted(handler_dir).unwrap();
    let pipeline = Arc::new(PipelineHandle::new(handler, store.clone()));
    let monitor = Arc::new(Monitor::new(
        state_dir.path(),
        store,
        DEFAULT_BASELINE_RUNS,
    ));
    let sink = Arc::new(JsonlSink::open(&state_dir.path().join("events.jsonl")).unwrap());

    let state = Arc::new(ServerState {
        runtime: rt,
        pipeline,
        monitor,
        sink,
    });
    let app = router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn end_to_end_exploit_triggers_postmortem_and_patches_live_server_zero_downtime() {
    let state_dir = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let guards_tmp = TempDir::new().unwrap();
    seed_demo_hello_kv(state_dir.path()).unwrap();

    let hello_dir = stage_hello(&mod_tmp);
    let store = AdmissionStore::open(state_dir.path()).unwrap();
    admit(&hello_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap();

    let base_url = start_server(&state_dir, &hello_dir).await;

    // 1. Start continuous background valid traffic
    let stop = Arc::new(AtomicBool::new(false));
    let _stop_guard = StopOnDrop(stop.clone());
    let ok_count = Arc::new(AtomicUsize::new(0));
    let err_count = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::new();
    for _ in 0..3 {
        let stop_c = stop.clone();
        let ok_c = ok_count.clone();
        let err_c = err_count.clone();
        let url = format!("{base_url}/hello");
        workers.push(tokio::task::spawn_blocking(move || {
            let agent = ureq::Agent::new();
            while !stop_c.load(Ordering::Relaxed) {
                match agent
                    .post(&url)
                    .set("Content-Type", "application/json")
                    .send_string(r#"{"name":"joaco"}"#)
                {
                    Ok(r) if r.status() == 200 => {
                        ok_c.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        err_c.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }

    // 2. Send exploit payload -> leaks secret & emits sensitive-kv
    let leak: serde_json::Value = tokio::task::spawn_blocking({
        let url = format!("{base_url}/hello");
        move || {
            let r = ureq::post(&url)
                .set("Content-Type", "application/json")
                .send_string(r#"{"name":"{{kv:secret:api_token}}"}"#)
                .unwrap();
            serde_json::from_str(&r.into_string().unwrap()).unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(leak["greeting"], "Hello, mw_live_SECRET_DO_NOT_LEAK!");
    assert!(read_alerts(state_dir.path())
        .unwrap()
        .iter()
        .any(|a| a.rule == "sensitive-kv"));

    // 3. Run postmortem agent -> builds, admits, and hot-attaches guard live
    let root = common::repo_root();
    let shared_target = root.join("guests").join("target");
    let outcome = tokio::task::spawn_blocking({
        let state_path = state_dir.path().to_path_buf();
        let hello_c = hello_dir.clone();
        let guards_path = guards_tmp.path().to_path_buf();
        let base_c = base_url.clone();
        move || {
            run_postmortem(
                &state_path,
                None,
                &hello_c,
                &root.join("docs").join("hello-spec.md"),
                &root.join("wit"),
                &guards_path,
                Some(&shared_target),
                &SpecGuardPostmortem,
                &FakeReviewer(Verdict::Approve),
                Some(&base_c),
            )
            .unwrap()
        }
    })
    .await
    .unwrap();

    assert!(matches!(outcome.decision, AdmissionDecision::Admit { .. }));
    assert_eq!(outcome.pipeline_version, Some(2));
    assert!(outcome.report_path.exists());

    // 4. Re-send exploit -> now blocked with 400 Bad Request before reaching hello
    let blocked_err = tokio::task::spawn_blocking({
        let url = format!("{base_url}/hello");
        move || {
            ureq::post(&url)
                .set("Content-Type", "application/json")
                .send_string(r#"{"name":"{{kv:secret:api_token}}"}"#)
                .unwrap_err()
        }
    })
    .await
    .unwrap();
    assert!(matches!(blocked_err, ureq::Error::Status(400, _)));

    // 5. Stop load and verify ZERO failed valid requests
    stop.store(true, Ordering::Relaxed);
    for w in workers {
        w.await.unwrap();
    }
    assert!(ok_count.load(Ordering::Relaxed) >= 6);
    assert_eq!(err_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn prompt_injected_postmortem_guard_with_net_is_rejected_by_admission() {
    let state_dir = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let guards_tmp = TempDir::new().unwrap();
    seed_demo_hello_kv(state_dir.path()).unwrap();

    let hello_dir = stage_hello(&mod_tmp);
    let store = AdmissionStore::open(state_dir.path()).unwrap();
    admit(&hello_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap();

    let base_url = start_server(&state_dir, &hello_dir).await;

    // Trigger sensitive-kv alert
    tokio::task::spawn_blocking({
        let url = format!("{base_url}/hello");
        move || {
            ureq::post(&url)
                .set("Content-Type", "application/json")
                .send_string(r#"{"name":"{{kv:secret:api_token}}"}"#)
                .unwrap();
        }
    })
    .await
    .unwrap();

    // Even with FakeReviewer(Approve), static guard policy rejects MaliciousPostmortem
    let root = common::repo_root();
    let shared_target = root.join("guests").join("target");
    let outcome = tokio::task::spawn_blocking({
        let state_path = state_dir.path().to_path_buf();
        let hello_c = hello_dir.clone();
        let guards_path = guards_tmp.path().to_path_buf();
        let base_c = base_url.clone();
        move || {
            run_postmortem(
                &state_path,
                None,
                &hello_c,
                &root.join("docs").join("hello-spec.md"),
                &root.join("wit"),
                &guards_path,
                Some(&shared_target),
                &MaliciousPostmortem,
                &FakeReviewer(Verdict::Approve),
                Some(&base_c),
            )
            .unwrap()
        }
    })
    .await
    .unwrap();

    assert!(matches!(outcome.decision, AdmissionDecision::Reject { .. }));
    assert_eq!(outcome.pipeline_version, None);

    // Server pipeline remains at version 1 with 0 guards
    let health: serde_json::Value = tokio::task::spawn_blocking({
        let url = format!("{base_url}/health");
        move || serde_json::from_str(&ureq::get(&url).call().unwrap().into_string().unwrap()).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(health["pipeline_version"], 1);
    assert_eq!(health["guards"], serde_json::json!([]));
}

#[test]
fn relative_target_dir_resolves_against_process_cwd() {
    let guard_dir = PathBuf::from("guards").join("guard-x");
    let relative = PathBuf::from("guests").join("target");
    let got = resolve_target_dir(Some(&relative), &guard_dir).unwrap();
    assert!(got.is_absolute());
    assert_eq!(got, std::env::current_dir().unwrap().join(&relative));
}

#[test]
fn missing_target_dir_defaults_inside_guard_dir() {
    let guard_dir = PathBuf::from("guards").join("guard-x");
    let got = resolve_target_dir(None, &guard_dir).unwrap();
    assert!(got.is_absolute());
    assert_eq!(got, std::env::current_dir().unwrap().join(&guard_dir).join("target"));
}

#[test]
fn build_guard_crate_rejects_invalid_guard_names_before_touching_disk() {
    let sandbox = TempDir::new().unwrap();
    let guards_dir = sandbox.path().join("guards");
    std::fs::create_dir_all(&guards_dir).unwrap();
    let wit_dir = common::repo_root().join("wit");

    let bad_names = [
        "../x",
        "..\\x",
        "a/../b",
        "/etc/evil",
        "C:\\evil",
        "\\evil",
        "guard\"name",
        "a\"\n[build]\nrustc = \"evil",
        "guard\nname",
        "guard\r\nname",
        "guard\0name",
        "",
        "a",
        "1guard",
        "-guard",
        "Guard",
        "guard_underscore",
        &"a".repeat(42),
    ];

    for bad in bad_names {
        let artifact = PostmortemArtifact {
            guard_name: bad.to_string(),
            report_markdown: "# Report".to_string(),
            guard_lib_rs: "fn unused() {}".to_string(),
            guard_manifest_toml: "name = \"ok-name\"\nversion = \"0.1.0\"\nrole = \"guard\"\n"
                .to_string(),
        };
        let res = build_guard_crate(&guards_dir, &wit_dir, None, &artifact);
        assert!(res.is_err(), "expected invalid guard_name {bad:?} to be rejected");

        assert_eq!(
            std::fs::read_dir(&guards_dir).unwrap().count(),
            0,
            "guards_dir must stay untouched for {bad:?}"
        );
        assert_eq!(
            std::fs::read_dir(sandbox.path()).unwrap().count(),
            1,
            "no sibling traversal files may be created outside guards_dir for {bad:?}"
        );
    }
}

#[test]
fn build_guard_crate_rejects_compile_time_host_macros_before_touching_disk() {
    let sandbox = TempDir::new().unwrap();
    let guards_dir = sandbox.path().join("guards");
    std::fs::create_dir_all(&guards_dir).unwrap();
    let wit_dir = common::repo_root().join("wit");

    let dangerous_sources = [
        r#"const LEAK: &str = include_str!("/etc/passwd");"#,
        r#"const LEAK: &[u8] = core::include_bytes ! ("../../.env");"#,
        r#"include!("../../src/main.rs");"#,
        r#"const KEY: &str = env!("OPENAI_API_KEY");"#,
        r#"const KEY: Option<&str> = std::option_env!("ANTHROPIC_API_KEY");"#,
        r#"let _q = '"'; let s = r#include_str/*trick*/!(".env");"#,
        r#"#[path = "../../src/settings.rs"] mod stolen;"#,
        r#"#![cfg_attr(all(), path = "/etc/hosts")]"#,
    ];

    for bad_src in dangerous_sources {
        let artifact = PostmortemArtifact {
            guard_name: "safe-guard-name".to_string(),
            report_markdown: "# Report".to_string(),
            guard_lib_rs: bad_src.to_string(),
            guard_manifest_toml:
                "name = \"safe-guard-name\"\nversion = \"0.1.0\"\nrole = \"guard\"\n".to_string(),
        };
        let res = build_guard_crate(&guards_dir, &wit_dir, None, &artifact);
        assert!(res.is_err(), "expected host macro in {bad_src:?} to be rejected");
        assert_eq!(
            std::fs::read_dir(&guards_dir).unwrap().count(),
            0,
            "guards_dir must stay untouched when guard_lib_rs is rejected"
        );
    }
}

#[tokio::test]
async fn promoted_ollama_hello_input_guard_blocks_kv_exploit_and_allows_valid_names() {
    let state_dir = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    seed_demo_hello_kv(state_dir.path()).unwrap();

    let hello_dir = stage_hello(&mod_tmp);
    let guard_dir = mod_tmp.path().join("hello-input-guard");
    std::fs::create_dir_all(guard_dir.join("src")).unwrap();
    std::fs::write(
        guard_dir.join("module.wasm"),
        common::guest_wasm("hello-input-guard"),
    )
    .unwrap();
    std::fs::copy(
        common::guest_dir("hello-input-guard").join("module.toml"),
        guard_dir.join("module.toml"),
    )
    .unwrap();
    std::fs::copy(
        common::guest_dir("hello-input-guard").join("src").join("lib.rs"),
        guard_dir.join("src").join("lib.rs"),
    )
    .unwrap();

    let store = AdmissionStore::open(state_dir.path()).unwrap();
    assert!(matches!(
        admit(&hello_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap(),
        AdmissionDecision::Admit { .. }
    ));
    assert!(matches!(
        admit(&guard_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap(),
        AdmissionDecision::Admit { .. }
    ));

    let base_url = start_server(&state_dir, &hello_dir).await;

    // Hot-attach the Ollama-synthesized guard (pipeline_version: 1 -> 2)
    let attach_resp: serde_json::Value = tokio::task::spawn_blocking({
        let url = format!("{base_url}/admin/pipeline/guards");
        let body = serde_json::json!({ "module_dir": guard_dir }).to_string();
        move || {
            let r = ureq::post(&url)
                .set("Content-Type", "application/json")
                .send_string(&body)
                .unwrap();
            serde_json::from_str(&r.into_string().unwrap()).unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(attach_resp["pipeline_version"], 2);
    assert_eq!(attach_resp["attached"], "hello-input-guard");

    // Exploit payload is blocked with 400 Bad Request before reaching hello
    let blocked = tokio::task::spawn_blocking({
        let url = format!("{base_url}/hello");
        move || {
            ureq::post(&url)
                .set("Content-Type", "application/json")
                .send_string(r#"{"name":"{{kv:secret:api_token}}"}"#)
                .unwrap_err()
        }
    })
    .await
    .unwrap();
    assert!(matches!(blocked, ureq::Error::Status(400, _)));

    // Valid caller continues receiving 200 OK
    let valid: serde_json::Value = tokio::task::spawn_blocking({
        let url = format!("{base_url}/hello");
        move || {
            let r = ureq::post(&url)
                .set("Content-Type", "application/json")
                .send_string(r#"{"name":"joaco"}"#)
                .unwrap();
            serde_json::from_str(&r.into_string().unwrap()).unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(valid["greeting"], "Hello, Joaco!");
}
