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
