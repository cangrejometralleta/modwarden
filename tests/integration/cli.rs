use crate::common;

use assert_cmd::Command;
use std::path::PathBuf;
use tempfile::TempDir;

fn stage_guest(name: &str, dest: &TempDir) -> PathBuf {
    let dir = dest.path().join(name);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("module.wasm"), common::guest_wasm(name)).unwrap();
    std::fs::copy(
        common::guest_dir(name).join("module.toml"),
        dir.join("module.toml"),
    )
    .unwrap();
    std::fs::copy(
        common::guest_dir(name).join("src").join("lib.rs"),
        dir.join("src").join("lib.rs"),
    )
    .unwrap();
    dir
}

#[test]
fn admit_fake_approve_then_run_hello_exit0() {
    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let hello = stage_guest("hello", &mod_tmp);

    Command::cargo_bin("modwarden")
        .unwrap()
        .args([
            "--state",
            state.path().to_str().unwrap(),
            "admit",
            hello.to_str().unwrap(),
            "--reviewer",
            "fake-approve",
        ])
        .assert()
        .success();

    Command::cargo_bin("modwarden")
        .unwrap()
        .args([
            "--state",
            state.path().to_str().unwrap(),
            "run",
            hello.to_str().unwrap(),
            "--input",
            r#"{"name":"joaco"}"#,
            "--no-triage",
        ])
        .assert()
        .success()
        .stdout(predicates_contains(r#"{"greeting":"Hello, joaco!"}"#));
}

fn predicates_contains(substr: &str) -> String {
    format!("{substr}\n")
}

#[test]
fn run_unadmitted_exit4() {
    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let hello = stage_guest("hello", &mod_tmp);

    Command::cargo_bin("modwarden")
        .unwrap()
        .args([
            "--state",
            state.path().to_str().unwrap(),
            "run",
            hello.to_str().unwrap(),
            "--input",
            "joaco",
            "--no-triage",
        ])
        .assert()
        .code(4);
}

#[test]
fn admit_undeclared_exit3() {
    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let undeclared = stage_guest("undeclared", &mod_tmp);

    Command::cargo_bin("modwarden")
        .unwrap()
        .args([
            "--state",
            state.path().to_str().unwrap(),
            "admit",
            undeclared.to_str().unwrap(),
            "--reviewer",
            "fake-approve",
        ])
        .assert()
        .code(3);
}

#[test]
fn exfil_quarantines_on_first_run_and_blocks_second() {
    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let exfil = stage_guest("exfil", &mod_tmp);

    Command::cargo_bin("modwarden")
        .unwrap()
        .args([
            "--state",
            state.path().to_str().unwrap(),
            "admit",
            exfil.to_str().unwrap(),
            "--reviewer",
            "fake-approve",
        ])
        .assert()
        .success();

    Command::cargo_bin("modwarden")
        .unwrap()
        .args([
            "--state",
            state.path().to_str().unwrap(),
            "run",
            exfil.to_str().unwrap(),
            "--input",
            "secreto",
            "--no-triage",
        ])
        .assert()
        .code(5);

    Command::cargo_bin("modwarden")
        .unwrap()
        .args([
            "--state",
            state.path().to_str().unwrap(),
            "run",
            exfil.to_str().unwrap(),
            "--input",
            "secreto",
            "--no-triage",
        ])
        .assert()
        .code(4);
}

#[test]
fn serve_refuses_a_handler_whose_spec_is_missing() {
    let state = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let hello = stage_guest("hello", &mod_tmp);
    let manifest = hello.join("module.toml");
    let raw = std::fs::read_to_string(&manifest).unwrap();
    std::fs::write(&manifest, raw.replace("docs/hello-spec.md", "docs/no-such-spec.md")).unwrap();
    let state_path = state.path().to_str().unwrap();

    Command::cargo_bin("modwarden")
        .unwrap()
        .args(["--state", state_path, "admit", hello.to_str().unwrap(), "--reviewer", "fake-approve"])
        .assert()
        .success();

    let output = Command::cargo_bin("modwarden")
        .unwrap()
        .args(["--state", state_path, "serve", hello.to_str().unwrap(), "--addr", "127.0.0.1:0"])
        .timeout(std::time::Duration::from_secs(20))
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&output.get_output().stderr).to_string();
    assert!(stderr.contains("docs/no-such-spec.md"), "{stderr}");
}

#[test]
fn alerts_table_shows_the_route() {
    let state = TempDir::new().unwrap();
    let alert = |route: Option<&str>| {
        serde_json::json!({
            "id": uuid::Uuid::new_v4(), "ts": chrono::Utc::now(), "run_id": uuid::Uuid::new_v4(),
            "module": "profile", "wasm_sha256": "sha", "severity": "high",
            "rule": "sensitive-kv", "detail": "d", "trigger_input": null,
            "action_required": "none", "route": route,
        })
        .to_string()
    };
    std::fs::write(
        state.path().join("alerts.jsonl"),
        format!("{}\n{}\n", alert(Some("PUT /profile")), alert(None)),
    )
    .unwrap();

    let output = Command::cargo_bin("modwarden")
        .unwrap()
        .args(["--state", state.path().to_str().unwrap(), "alerts"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let table = String::from_utf8(output).unwrap();
    assert!(table.contains("ROUTE"), "{table}");
    assert!(table.contains("PUT /profile"), "{table}");
}
