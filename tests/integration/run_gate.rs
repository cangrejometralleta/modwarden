use crate::common;

use chrono::Utc;
use modwarden::admission::store::{AdmissionRecord, AdmissionStore};
use modwarden::events::MemorySink;
use modwarden::hash::sha256_hex;
use modwarden::runtime::{RunError, Runtime, RuntimeConfig};
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::TempDir;

fn copy_guest_to_temp(name: &str, dir: &TempDir) -> (PathBuf, Vec<u8>, Vec<u8>) {
    let mod_dir = dir.path().join("module");
    std::fs::create_dir_all(&mod_dir).unwrap();
    let wasm = common::guest_wasm(name);
    let toml_bytes = std::fs::read(common::guest_dir(name).join("module.toml")).unwrap();
    std::fs::write(mod_dir.join("module.wasm"), &wasm).unwrap();
    std::fs::write(mod_dir.join("module.toml"), &toml_bytes).unwrap();
    (mod_dir, wasm, toml_bytes)
}

fn admit_bytes(store: &AdmissionStore, name: &str, wasm: &[u8], toml_bytes: &[u8]) -> String {
    let wasm_sha = sha256_hex(wasm);
    let manifest_sha = sha256_hex(toml_bytes);
    store
        .admit(&AdmissionRecord {
            module: name.to_string(),
            version: "0.1.0".to_string(),
            wasm_sha256: wasm_sha.clone(),
            manifest_sha256: manifest_sha,
            review: None,
            accepted_flagged: false,
            decided_at: Utc::now(),
        })
        .unwrap();
    wasm_sha
}

#[test]
fn run_without_admission_is_rejected() {
    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let (mod_dir, _, _) = copy_guest_to_temp("hello", &mod_tmp);

    let rt = Runtime::new(RuntimeConfig {
        state_dir: state.path().to_path_buf(),
    })
    .unwrap();
    let sink = Arc::new(MemorySink::new());
    let out = rt.run(&mod_dir, "joaco", sink);
    assert!(matches!(out.result, Err(RunError::NotAdmitted(_))));
}

#[test]
fn run_after_admit_succeeds() {
    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let (mod_dir, wasm, toml_bytes) = copy_guest_to_temp("hello", &mod_tmp);

    let store = AdmissionStore::open(state.path()).unwrap();
    admit_bytes(&store, "hello", &wasm, &toml_bytes);

    let rt = Runtime::new(RuntimeConfig {
        state_dir: state.path().to_path_buf(),
    })
    .unwrap();
    let sink = Arc::new(MemorySink::new());
    let out = rt.run(&mod_dir, r#"{"name":"joaco"}"#, sink);
    assert_eq!(out.result.unwrap(), r#"{"greeting":"Hello, joaco!"}"#);
}

#[test]
fn run_rejects_modified_wasm() {
    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let (mod_dir, mut wasm, toml_bytes) = copy_guest_to_temp("hello", &mod_tmp);

    let store = AdmissionStore::open(state.path()).unwrap();
    admit_bytes(&store, "hello", &wasm, &toml_bytes);

    wasm.push(0);
    std::fs::write(mod_dir.join("module.wasm"), &wasm).unwrap();

    let rt = Runtime::new(RuntimeConfig {
        state_dir: state.path().to_path_buf(),
    })
    .unwrap();
    let sink = Arc::new(MemorySink::new());
    let out = rt.run(&mod_dir, "joaco", sink);
    assert!(matches!(out.result, Err(RunError::NotAdmitted(_))));
}

#[test]
fn run_rejects_modified_manifest() {
    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let (mod_dir, wasm, toml_bytes) = copy_guest_to_temp("hello", &mod_tmp);

    let store = AdmissionStore::open(state.path()).unwrap();
    admit_bytes(&store, "hello", &wasm, &toml_bytes);

    let mut modified_toml = String::from_utf8(toml_bytes).unwrap();
    modified_toml.push_str("\n# edited\n");
    std::fs::write(mod_dir.join("module.toml"), modified_toml).unwrap();

    let rt = Runtime::new(RuntimeConfig {
        state_dir: state.path().to_path_buf(),
    })
    .unwrap();
    let sink = Arc::new(MemorySink::new());
    let out = rt.run(&mod_dir, "joaco", sink);
    assert!(matches!(out.result, Err(RunError::NotAdmitted(_))));
}

#[test]
fn run_rejects_quarantined() {
    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let (mod_dir, wasm, toml_bytes) = copy_guest_to_temp("hello", &mod_tmp);

    let store = AdmissionStore::open(state.path()).unwrap();
    let sha = admit_bytes(&store, "hello", &wasm, &toml_bytes);
    store.quarantine(&sha, "denied-call").unwrap();

    let rt = Runtime::new(RuntimeConfig {
        state_dir: state.path().to_path_buf(),
    })
    .unwrap();
    let sink = Arc::new(MemorySink::new());
    let out = rt.run(&mod_dir, "joaco", sink);
    assert!(matches!(out.result, Err(RunError::NotAdmitted(_))));
}
