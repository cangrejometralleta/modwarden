use crate::common;

use modwarden::admission::inspect::{check, component_imports};
use modwarden::manifest::Manifest;

#[test]
fn hello_imports_only_used_caps_and_wasi() {
    let wasm = common::guest_wasm("hello");
    let imports = component_imports(&wasm).unwrap();
    assert!(
        !imports.iter().any(|i| i.starts_with("modwarden:host/net")),
        "hello should not import net: {imports:?}"
    );
    let m = Manifest::load(&common::guest_dir("hello").join("module.toml")).unwrap();
    let report = check(&imports, &m);
    assert!(report.ok, "violations: {:?}", report.violations);
}

#[test]
fn undeclared_kv_is_a_violation() {
    let wasm = common::guest_wasm("undeclared");
    let imports = component_imports(&wasm).unwrap();
    let m = Manifest::load(&common::guest_dir("undeclared").join("module.toml")).unwrap();
    let report = check(&imports, &m);
    assert!(!report.ok);
    assert!(
        report.violations.iter().any(|v| v.contains("kv")),
        "expected kv violation, got: {:?}",
        report.violations
    );
}

#[test]
fn fetcher_passes_static_check() {
    let wasm = common::guest_wasm("fetcher");
    let imports = component_imports(&wasm).unwrap();
    let m = Manifest::load(&common::guest_dir("fetcher").join("module.toml")).unwrap();
    let report = check(&imports, &m);
    assert!(report.ok, "violations: {:?}", report.violations);
}

#[test]
fn sockets_import_is_a_violation() {
    let m = Manifest::from_toml_str("name = \"hello\"\nversion = \"0.1.0\"\n").unwrap();
    let report = check(&["wasi:sockets/tcp@0.2.0".to_string()], &m);
    assert!(!report.ok);
}

#[test]
fn guard_importing_net_or_kv_is_rejected() {
    let guard_manifest = Manifest::from_toml_str(
        "name = \"my-guard\"\nversion = \"0.1.0\"\nrole = \"guard\"\n[capabilities]\nlog = true\n",
    )
    .unwrap();
    let net_report = check(&["modwarden:host/net@0.1.0".to_string()], &guard_manifest);
    assert!(!net_report.ok);
    let kv_report = check(&["modwarden:host/kv@0.1.0".to_string()], &guard_manifest);
    assert!(!kv_report.ok);
}
