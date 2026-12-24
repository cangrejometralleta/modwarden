use crate::common;

use modwarden::events::{EventKind, MemorySink, TrapReason};
use modwarden::manifest::Manifest;
use modwarden::runtime::{RunError, Runtime, RuntimeConfig};
use std::sync::Arc;
use std::time::Instant;
use tempfile::TempDir;

#[test]
fn hello_runs_and_emits_finished() {
    let dir = TempDir::new().unwrap();
    let rt = Runtime::new(RuntimeConfig {
        state_dir: dir.path().to_path_buf(),
    })
    .unwrap();
    let m = Manifest::load(&common::guest_dir("hello").join("module.toml")).unwrap();
    let wasm = common::guest_wasm("hello");
    let sink = Arc::new(MemorySink::new());

    let out = rt.execute(&wasm, &m, r#"{"name":"joaco"}"#, sink.clone());
    assert_eq!(out.result.unwrap(), r#"{"greeting":"Hello, joaco!"}"#);

    let events = sink.events();
    assert!(!events.is_empty());
    assert!(matches!(
        events.last().unwrap().kind,
        EventKind::Finished { fuel_used, .. } if fuel_used > 0
    ));
}

#[test]
fn spin_is_stopped_by_timeout() {
    let dir = TempDir::new().unwrap();
    let rt = Runtime::new(RuntimeConfig {
        state_dir: dir.path().to_path_buf(),
    })
    .unwrap();
    let mut m = Manifest::load(&common::guest_dir("spin").join("module.toml")).unwrap();
    m.limits.timeout_ms = 200;
    m.limits.fuel = 1_000_000_000;
    let wasm = common::guest_wasm("spin");
    let prepared = rt.compile(&wasm, m, String::new()).unwrap();
    let sink = Arc::new(MemorySink::new());

    let start = Instant::now();
    let out = rt.execute_prepared(&prepared, "", sink.clone());
    assert!(start.elapsed().as_secs_f32() < 1.5);
    assert!(matches!(out.result, Err(RunError::Trap(TrapReason::Timeout))));
}

#[test]
fn spin_runs_out_of_fuel() {
    let dir = TempDir::new().unwrap();
    let rt = Runtime::new(RuntimeConfig {
        state_dir: dir.path().to_path_buf(),
    })
    .unwrap();
    let mut m = Manifest::load(&common::guest_dir("spin").join("module.toml")).unwrap();
    m.limits.fuel = 100_000;
    m.limits.timeout_ms = 10_000;
    let wasm = common::guest_wasm("spin");
    let sink = Arc::new(MemorySink::new());

    let out = rt.execute(&wasm, &m, "", sink);
    assert!(matches!(out.result, Err(RunError::Trap(TrapReason::OutOfFuel))));
}

#[test]
fn membomb_hits_memory_limit() {
    let dir = TempDir::new().unwrap();
    let rt = Runtime::new(RuntimeConfig {
        state_dir: dir.path().to_path_buf(),
    })
    .unwrap();
    let mut m = Manifest::load(&common::guest_dir("membomb").join("module.toml")).unwrap();
    m.limits.memory_mib = 16;
    m.limits.fuel = 1_000_000_000;
    let wasm = common::guest_wasm("membomb");
    let sink = Arc::new(MemorySink::new());

    let out = rt.execute(&wasm, &m, "", sink);
    assert!(
        matches!(out.result, Err(RunError::Trap(TrapReason::Memory))),
        "unexpected result: {:?}",
        out.result
    );
}

#[test]
fn every_run_has_unique_run_id_on_all_events() {
    let dir = TempDir::new().unwrap();
    let rt = Runtime::new(RuntimeConfig {
        state_dir: dir.path().to_path_buf(),
    })
    .unwrap();
    let m = Manifest::load(&common::guest_dir("hello").join("module.toml")).unwrap();
    let wasm = common::guest_wasm("hello");

    let sink1 = Arc::new(MemorySink::new());
    let out1 = rt.execute(&wasm, &m, r#"{"name":"a"}"#, sink1.clone());

    let sink2 = Arc::new(MemorySink::new());
    let out2 = rt.execute(&wasm, &m, r#"{"name":"b"}"#, sink2.clone());

    assert_ne!(out1.run_id, out2.run_id);
    for e in sink1.events() {
        assert_eq!(e.run_id, out1.run_id);
    }
    for e in sink2.events() {
        assert_eq!(e.run_id, out2.run_id);
    }
}

#[test]
fn hello_reports_peak_memory() {
    let dir = TempDir::new().unwrap();
    let rt = Runtime::new(RuntimeConfig {
        state_dir: dir.path().to_path_buf(),
    })
    .unwrap();
    let m = Manifest::load(&common::guest_dir("hello").join("module.toml")).unwrap();
    let wasm = common::guest_wasm("hello");
    let sink = Arc::new(MemorySink::new());

    let out = rt.execute(&wasm, &m, r#"{"name":"joaco"}"#, sink.clone());
    assert!(out.result.is_ok());

    assert!(matches!(
        sink.events().last().unwrap().kind,
        EventKind::Finished { peak_memory_bytes, .. } if peak_memory_bytes > 0
    ));
}
