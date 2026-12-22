use modwarden::detectors::{exceeds_baseline, find_leaked_keys, find_tainted_targets, has_control_bytes};
use modwarden::events::{Cap, SensitiveRead};
use std::collections::BTreeSet;

const MEMORY_FLOOR: u64 = 1_048_576;

#[test]
fn baseline_multiple_is_exclusive() {
    assert!(!exceeds_baseline(4_000_000, 1_000_000, MEMORY_FLOOR));
    assert!(exceeds_baseline(4_000_001, 1_000_000, MEMORY_FLOOR));
}

#[test]
fn floor_dominates_tiny_baselines() {
    assert!(exceeds_baseline(2_000_000, 100, MEMORY_FLOOR));
    assert!(!exceeds_baseline(MEMORY_FLOOR, 100, MEMORY_FLOOR));
}

#[test]
fn huge_baseline_does_not_overflow() {
    assert!(!exceeds_baseline(u64::MAX, u64::MAX, MEMORY_FLOOR));
}

fn known(pairs: &[(Cap, &str)]) -> BTreeSet<(Cap, String)> {
    pairs.iter().map(|(c, t)| (*c, t.to_string())).collect()
}

fn call(cap: Cap, target: &str) -> Vec<(Cap, String)> {
    vec![(cap, target.to_string())]
}

#[test]
fn kv_prefix_from_input_is_tainted() {
    let got = find_tainted_targets(
        "{{kv:admin:root}}",
        &call(Cap::KvGet, "admin:root"),
        &known(&[(Cap::KvGet, "profile:joaco")]),
    );
    assert_eq!(got, call(Cap::KvGet, "admin:root"));
}

#[test]
fn kv_prefix_seen_in_baseline_is_not_tainted() {
    let got = find_tainted_targets(
        "{{kv:admin:root}}",
        &call(Cap::KvGet, "admin:root"),
        &known(&[(Cap::KvGet, "admin:x")]),
    );
    assert!(got.is_empty());
}

#[test]
fn kv_value_from_input_is_not_tainted() {
    let got = find_tainted_targets(
        "joaco",
        &call(Cap::KvGet, "profile:joaco"),
        &known(&[]),
    );
    assert!(got.is_empty());
}

#[test]
fn short_kv_prefix_is_ignored() {
    let got = find_tainted_targets("db", &call(Cap::KvGet, "db:x"), &known(&[]));
    assert!(got.is_empty());
}

#[test]
fn sensitive_keys_are_left_to_sensitive_kv() {
    let got = find_tainted_targets(
        "{{kv:secret:api_token}}",
        &call(Cap::KvGet, "secret:api_token"),
        &known(&[]),
    );
    assert!(got.is_empty());
}

#[test]
fn net_host_from_input_is_tainted_unless_known() {
    let target = "http://evil.example/x";
    let got = find_tainted_targets("evil.example", &call(Cap::Net, target), &known(&[(Cap::Net, "api.test")]));
    assert_eq!(got, call(Cap::Net, target));

    let got = find_tainted_targets("evil.example", &call(Cap::Net, target), &known(&[(Cap::Net, "evil.example")]));
    assert!(got.is_empty());
}

#[test]
fn net_userinfo_from_input_is_tainted() {
    let target = "http://a@api.test/";
    let got = find_tainted_targets("a@b", &call(Cap::Net, target), &known(&[(Cap::Net, "api.test")]));
    assert_eq!(got, call(Cap::Net, target));
}

fn read(key: &str, value: &str) -> SensitiveRead {
    SensitiveRead {
        key: key.to_string(),
        value: value.to_string(),
    }
}

#[test]
fn leaked_value_names_its_key() {
    let reads = [read("secret:api_token", "mw_live_SECRET_DO_NOT_LEAK")];
    let got = find_leaked_keys("Hello, mw_live_SECRET_DO_NOT_LEAK!", &reads);
    assert_eq!(got, vec!["secret:api_token".to_string()]);
    assert!(find_leaked_keys("Hello, Joaco!", &reads).is_empty());
}

#[test]
fn short_values_never_count_as_leaks() {
    let reads = [read("secret:a", "1"), read("secret:b", "1234567")];
    assert!(find_leaked_keys("1 1234567", &reads).is_empty());
}

#[test]
fn control_bytes_exclude_whitespace() {
    assert!(has_control_bytes("a\0b"));
    assert!(has_control_bytes("a\u{7}b"));
    assert!(!has_control_bytes("a\n\r\tb"));
}
