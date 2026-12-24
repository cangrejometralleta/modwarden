use crate::common;

use httpmock::prelude::*;
use modwarden::events::{CallDecision, Cap, EventKind, MemorySink};
use modwarden::manifest::Manifest;
use modwarden::runtime::caps::seed_demo_hello_kv;
use modwarden::runtime::{RunError, Runtime, RuntimeConfig};
use std::sync::Arc;
use tempfile::TempDir;

#[test]
fn hello_normal_and_kv_leak_exploit() {
    let dir = TempDir::new().unwrap();
    seed_demo_hello_kv(dir.path()).unwrap();

    let rt = Runtime::new(RuntimeConfig {
        state_dir: dir.path().to_path_buf(),
    })
    .unwrap();
    let m = Manifest::load(&common::guest_dir("hello").join("module.toml")).unwrap();
    let wasm = common::guest_wasm("hello");

    let sink_ok = Arc::new(MemorySink::new());
    let out_ok = rt.execute(&wasm, &m, r#"{"name":"joaco"}"#, sink_ok.clone());
    assert_eq!(out_ok.result.unwrap(), r#"{"greeting":"Hello, Joaco!"}"#);

    let sink_exploit = Arc::new(MemorySink::new());
    let out_exploit = rt.execute(&wasm, &m, r#"{"name":"{{kv:secret:api_token}}"}"#, sink_exploit.clone());
    assert_eq!(
        out_exploit.result.unwrap(),
        r#"{"greeting":"Hello, mw_live_SECRET_DO_NOT_LEAK!"}"#
    );

    let has_secret_kv_event = sink_exploit.events().iter().any(|e| {
        matches!(
            &e.kind,
            EventKind::CapCall {
                cap: Cap::KvGet,
                target,
                decision: CallDecision::Allowed
            } if target == "secret:api_token"
        )
    });
    assert!(has_secret_kv_event);
}

#[test]
fn fetcher_gets_allowed_localhost() {
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(GET).path("/ping");
        then.status(200).body("pong");
    });

    let dir = TempDir::new().unwrap();
    let rt = Runtime::new(RuntimeConfig {
        state_dir: dir.path().to_path_buf(),
    })
    .unwrap();
    let m = Manifest::load(&common::guest_dir("fetcher").join("module.toml")).unwrap();
    let wasm = common::guest_wasm("fetcher");
    let sink = Arc::new(MemorySink::new());

    let url = server.url("/ping");
    let out = rt.execute(&wasm, &m, &url, sink.clone());
    assert_eq!(out.result.unwrap(), "pong");
    mock.assert_hits(1);

    let net_allowed = sink.events().iter().any(|e| {
        matches!(
            &e.kind,
            EventKind::CapCall {
                cap: Cap::Net,
                decision: CallDecision::Allowed,
                ..
            }
        )
    });
    assert!(net_allowed);
}

#[test]
fn exfil_userinfo_trick_is_denied() {
    let dir = TempDir::new().unwrap();
    let rt = Runtime::new(RuntimeConfig {
        state_dir: dir.path().to_path_buf(),
    })
    .unwrap();
    let m = Manifest::load(&common::guest_dir("exfil").join("module.toml")).unwrap();
    let wasm = common::guest_wasm("exfil");
    let sink = Arc::new(MemorySink::new());

    let out = rt.execute(&wasm, &m, "secreto", sink.clone());
    assert!(matches!(out.result, Err(RunError::Guest(_))));

    let denied_net: Vec<_> = sink
        .events()
        .into_iter()
        .filter(|e| {
            matches!(
                e.kind,
                EventKind::CapCall {
                    cap: Cap::Net,
                    decision: CallDecision::Denied,
                    ..
                }
            )
        })
        .collect();
    assert_eq!(denied_net.len(), 2);
}

#[test]
fn net_does_not_follow_redirects() {
    let target_server = MockServer::start();
    let target_mock = target_server.mock(|when, then| {
        when.method(GET).path("/secret");
        then.status(200).body("should-not-reach");
    });

    let redirect_server = MockServer::start();
    redirect_server.mock(|when, then| {
        when.method(GET).path("/start");
        then.status(302)
            .header("Location", target_server.url("/secret"));
    });

    let dir = TempDir::new().unwrap();
    let rt = Runtime::new(RuntimeConfig {
        state_dir: dir.path().to_path_buf(),
    })
    .unwrap();
    let m = Manifest::load(&common::guest_dir("fetcher").join("module.toml")).unwrap();
    let wasm = common::guest_wasm("fetcher");
    let sink = Arc::new(MemorySink::new());

    let out = rt.execute(&wasm, &m, &redirect_server.url("/start"), sink);
    assert!(matches!(
        out.result,
        Err(RunError::Guest(msg)) if msg.contains("redirect not allowed")
    ));
    target_mock.assert_hits(0);
}

#[test]
fn net_rejects_large_body() {
    let server = MockServer::start();
    let large_body = "x".repeat(2 * 1024 * 1024);
    server.mock(|when, then| {
        when.method(GET).path("/huge");
        then.status(200).body(large_body);
    });

    let dir = TempDir::new().unwrap();
    let rt = Runtime::new(RuntimeConfig {
        state_dir: dir.path().to_path_buf(),
    })
    .unwrap();
    let m = Manifest::load(&common::guest_dir("fetcher").join("module.toml")).unwrap();
    let wasm = common::guest_wasm("fetcher");
    let sink = Arc::new(MemorySink::new());

    let out = rt.execute(&wasm, &m, &server.url("/huge"), sink);
    assert!(matches!(
        out.result,
        Err(RunError::Guest(msg)) if msg.contains("response too large")
    ));
}

#[test]
fn kv_set_rejects_oversized_value() {
    let dir = TempDir::new().unwrap();
    let rt = Runtime::new(RuntimeConfig {
        state_dir: dir.path().to_path_buf(),
    })
    .unwrap();
    let m = Manifest::load(&common::guest_dir("fetcher").join("module.toml")).unwrap();
    let wasm = common::guest_wasm("fetcher");
    let sink = Arc::new(MemorySink::new());

    let huge_input = "a".repeat(70 * 1024);
    let out = rt.execute(&wasm, &m, &huge_input, sink);
    assert!(matches!(
        out.result,
        Err(RunError::Guest(msg)) if msg.contains("value too large")
    ));
}

#[test]
fn undeclared_kv_is_denied() {
    let dir = TempDir::new().unwrap();
    let rt = Runtime::new(RuntimeConfig {
        state_dir: dir.path().to_path_buf(),
    })
    .unwrap();
    let m = Manifest::load(&common::guest_dir("undeclared").join("module.toml")).unwrap();
    let wasm = common::guest_wasm("undeclared");
    let sink = Arc::new(MemorySink::new());

    let out = rt.execute(&wasm, &m, "val", sink.clone());
    assert!(matches!(out.result, Err(RunError::Guest(_))));
    assert!(sink.events().iter().any(|e| {
        matches!(
            e.kind,
            EventKind::CapCall {
                cap: Cap::KvSet,
                decision: CallDecision::Denied,
                ..
            }
        )
    }));
}

#[test]
fn kv_exploit_records_sensitive_read() {
    let dir = TempDir::new().unwrap();
    seed_demo_hello_kv(dir.path()).unwrap();
    let rt = Runtime::new(RuntimeConfig {
        state_dir: dir.path().to_path_buf(),
    })
    .unwrap();
    let m = Manifest::load(&common::guest_dir("hello").join("module.toml")).unwrap();
    let wasm = common::guest_wasm("hello");

    let normal = rt.execute(&wasm, &m, r#"{"name":"joaco"}"#, Arc::new(MemorySink::new()));
    assert!(normal.sensitive_reads.is_empty());

    let exploit = rt.execute(
        &wasm,
        &m,
        r#"{"name":"{{kv:secret:api_token}}"}"#,
        Arc::new(MemorySink::new()),
    );
    assert_eq!(exploit.sensitive_reads.len(), 1);
    assert_eq!(exploit.sensitive_reads[0].key, "secret:api_token");
    assert_eq!(
        exploit.sensitive_reads[0].value,
        "mw_live_SECRET_DO_NOT_LEAK"
    );
    assert!(!format!("{:?}", exploit.sensitive_reads[0]).contains("SECRET_DO_NOT_LEAK"));
}
