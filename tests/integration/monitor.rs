use chrono::Utc;
use modwarden::admission::store::AdmissionStore;
use modwarden::events::{CallDecision, Cap, Event, EventKind, SensitiveRead, TrapReason};
use modwarden::manifest::ModuleRole;
use modwarden::monitor::{
    read_alerts, write_triage, ActionRequired, Alert, Monitor, RunObservation, Severity, Triage,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::TempDir;
use uuid::Uuid;

fn cap_event(run_id: Uuid, cap: Cap, target: &str, decision: CallDecision) -> Event {
    Event {
        ts: Utc::now(),
        module: "test-mod".to_string(),
        run_id,
        kind: EventKind::CapCall {
            cap,
            target: target.to_string(),
            decision,
        },
    }
}

fn trap_event(run_id: Uuid) -> Event {
    Event {
        ts: Utc::now(),
        module: "test-mod".to_string(),
        run_id,
        kind: EventKind::Trap {
            reason: TrapReason::OutOfFuel,
        },
    }
}

#[test]
fn denied_call_quarantines() {
    let dir = TempDir::new().unwrap();
    let store = AdmissionStore::open(dir.path()).unwrap();
    let mon = Monitor::new(dir.path(), store.clone(), 5);
    let sha = "abc123";

    let alerts = mon.observe_run(
        "exfil",
        ModuleRole::Handler,
        sha,
        None,
        &[cap_event(
            Uuid::new_v4(),
            Cap::Net,
            "http://evil.example",
            CallDecision::Denied,
        )],
    );
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].severity, Severity::High);
    assert_eq!(alerts[0].rule, "denied-call");
    assert!(store.is_quarantined(sha));
}

#[test]
fn three_traps_in_ten_runs_alerts_medium() {
    let dir = TempDir::new().unwrap();
    let store = AdmissionStore::open(dir.path()).unwrap();
    let mon = Monitor::new(dir.path(), store.clone(), 5);
    let sha = "trapsha";

    for i in 0..3 {
        let alerts = mon.observe_run(
            "spin",
            ModuleRole::Handler,
            sha,
            None,
            &[trap_event(Uuid::new_v4())],
        );
        if i < 2 {
            assert!(alerts.is_empty());
        } else {
            assert_eq!(alerts.len(), 1);
            assert_eq!(alerts[0].severity, Severity::Medium);
            assert_eq!(alerts[0].rule, "traps");
        }
    }
    assert!(!store.is_quarantined(sha));
}

#[test]
fn novel_target_after_baseline_alerts() {
    let dir = TempDir::new().unwrap();
    let store = AdmissionStore::open(dir.path()).unwrap();
    let mon = Monitor::new(dir.path(), store, 5);
    let sha = "netsha";

    for _ in 0..5 {
        let alerts = mon.observe_run(
            "fetcher",
            ModuleRole::Handler,
            sha,
            None,
            &[cap_event(
                Uuid::new_v4(),
                Cap::Net,
                "http://127.0.0.1:8080/a",
                CallDecision::Allowed,
            )],
        );
        assert!(alerts.is_empty());
    }

    let alerts = mon.observe_run(
        "fetcher",
        ModuleRole::Handler,
        sha,
        None,
        &[cap_event(
            Uuid::new_v4(),
            Cap::Net,
            "http://127.0.0.2:8080/b",
            CallDecision::Allowed,
        )],
    );
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "novel-target");
}

#[test]
fn sensitive_kv_alerts_high_without_quarantining_handler() {
    let dir = TempDir::new().unwrap();
    let store = AdmissionStore::open(dir.path()).unwrap();
    let mon = Monitor::new(dir.path(), store.clone(), 5);
    let sha = "hellosha";

    let alerts = mon.observe_run(
        "hello",
        ModuleRole::Handler,
        sha,
        Some("{{kv:secret:api_token}}"),
        &[cap_event(
            Uuid::new_v4(),
            Cap::KvGet,
            "secret:api_token",
            CallDecision::Allowed,
        )],
    );
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].severity, Severity::High);
    assert_eq!(alerts[0].rule, "sensitive-kv");
    assert_eq!(
        alerts[0].action_required,
        ActionRequired::PostmortemRemediation
    );
    assert!(!store.is_quarantined(sha));
    assert_eq!(read_alerts(dir.path()).unwrap().len(), 1);
}

struct FailingTriage;
impl Triage for FailingTriage {
    fn explain(&self, _alert: &Alert, _events: &[Event]) -> anyhow::Result<String> {
        anyhow::bail!("ollama down")
    }
}

#[test]
fn triage_failure_does_not_unquarantine() {
    let dir = TempDir::new().unwrap();
    let store = AdmissionStore::open(dir.path()).unwrap();
    let mon = Monitor::new(dir.path(), store.clone(), 5);
    let sha = "exfilsha";

    let ev = cap_event(
        Uuid::new_v4(),
        Cap::Net,
        "http://evil.example",
        CallDecision::Denied,
    );
    let alerts = mon.observe_run("exfil", ModuleRole::Handler, sha, None, std::slice::from_ref(&ev));
    write_triage(dir.path(), &FailingTriage, &alerts[0], &[ev]);
    assert!(store.is_quarantined(sha));
}

#[test]
fn finished_without_peak_field_parses() {
    let raw = r#"{"ts":"2026-12-21T00:00:00Z","module":"m","run_id":"00000000-0000-0000-0000-000000000000","kind":{"type":"finished","fuel_used":10,"elapsed_ms":2}}"#;
    let ev: Event = serde_json::from_str(raw).unwrap();
    assert!(matches!(
        ev.kind,
        EventKind::Finished { peak_memory_bytes: 0, fuel_used: 10, .. }
    ));
}

fn finished_event(run_id: Uuid, fuel_used: u64, peak_memory_bytes: u64) -> Event {
    Event {
        ts: Utc::now(),
        module: "test-mod".to_string(),
        run_id,
        kind: EventKind::Finished {
            fuel_used,
            elapsed_ms: 1,
            peak_memory_bytes,
        },
    }
}

const MIB: u64 = 1_048_576;

fn monitor_for(dir: &TempDir) -> Monitor {
    let store = AdmissionStore::open(dir.path()).unwrap();
    Monitor::new(dir.path(), store, 5)
}

fn observe_finished(mon: &Monitor, sha: &str, fuel: u64, peak: u64) -> Vec<Alert> {
    let id = Uuid::new_v4();
    mon.observe_run(
        "test-mod",
        ModuleRole::Handler,
        sha,
        None,
        &[finished_event(id, fuel, peak)],
    )
}

#[test]
fn memory_anomaly_fires_on_memory_spike_after_baseline() {
    let dir = TempDir::new().unwrap();
    let mon = monitor_for(&dir);
    for _ in 0..5 {
        assert!(observe_finished(&mon, "memsha", 1_000, 2 * MIB).is_empty());
    }
    let alerts = observe_finished(&mon, "memsha", 1_000, 9 * MIB);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "memory-anomaly");
    assert_eq!(alerts[0].severity, Severity::Medium);
    assert_eq!(alerts[0].action_required, ActionRequired::None);
    assert!(alerts[0].detail.contains("memory"));
}

#[test]
fn memory_anomaly_silent_in_baseline_and_within_4x() {
    let dir = TempDir::new().unwrap();
    let mon = monitor_for(&dir);
    for peak in [MIB, 2 * MIB, 20 * MIB, MIB, 2 * MIB] {
        assert!(observe_finished(&mon, "calmsha", 1_000, peak).is_empty());
    }
    // baseline max is 20 MiB, so 4x = 80 MiB: a 70 MiB run is still normal
    assert!(observe_finished(&mon, "calmsha", 1_000, 70 * MIB).is_empty());
}

#[test]
fn memory_anomaly_fires_on_fuel_spike() {
    let dir = TempDir::new().unwrap();
    let mon = monitor_for(&dir);
    for _ in 0..5 {
        assert!(observe_finished(&mon, "fuelsha", 2_000_000, 2 * MIB).is_empty());
    }
    let alerts = observe_finished(&mon, "fuelsha", 9_000_000, 2 * MIB);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "memory-anomaly");
    assert!(alerts[0].detail.contains("fuel"));
}

#[test]
fn memory_anomaly_ignores_trapped_run() {
    let dir = TempDir::new().unwrap();
    let mon = monitor_for(&dir);
    for _ in 0..5 {
        observe_finished(&mon, "trapsha", 1_000, 2 * MIB);
    }
    let alerts = mon.observe_run(
        "test-mod",
        ModuleRole::Handler,
        "trapsha",
        None,
        &[trap_event(Uuid::new_v4())],
    );
    assert!(alerts.iter().all(|a| a.rule != "memory-anomaly"));
}

#[test]
fn old_baseline_file_loads() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("baseline");
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(
        path.join("oldsha.json"),
        r#"{"runs_seen":0,"pairs":[],"recent_traps":[]}"#,
    )
    .unwrap();
    let mon = monitor_for(&dir);
    assert!(observe_finished(&mon, "oldsha", 1_000, 2 * MIB).is_empty());
}

fn observe_kv(mon: &Monitor, role: ModuleRole, sha: &str, input: &str, key: &str) -> Vec<Alert> {
    let id = Uuid::new_v4();
    mon.observe_run(
        "test-mod",
        role,
        sha,
        Some(input),
        &[cap_event(id, Cap::KvGet, key, CallDecision::Allowed)],
    )
}

#[test]
fn taint_sink_fires_for_handler_without_baseline() {
    let dir = TempDir::new().unwrap();
    let mon = monitor_for(&dir);
    let alerts = observe_kv(&mon, ModuleRole::Handler, "taintsha", "admin:root", "admin:root");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "taint-sink");
    assert_eq!(alerts[0].severity, Severity::High);
    assert_eq!(alerts[0].action_required, ActionRequired::PostmortemRemediation);
}

#[test]
fn taint_sink_quarantines_guard() {
    let dir = TempDir::new().unwrap();
    let store = AdmissionStore::open(dir.path()).unwrap();
    let mon = Monitor::new(dir.path(), store.clone(), 5);
    let alerts = observe_kv(&mon, ModuleRole::Guard, "guardsha", "admin:root", "admin:root");
    assert_eq!(alerts[0].rule, "taint-sink");
    assert_eq!(alerts[0].action_required, ActionRequired::Quarantine);
    assert!(store.is_quarantined("guardsha"));
}

#[test]
fn taint_sink_ignores_legit_baseline_prefix() {
    let dir = TempDir::new().unwrap();
    let mon = monitor_for(&dir);
    for _ in 0..5 {
        observe_kv(&mon, ModuleRole::Handler, "legitsha", "joaco", "profile:joaco");
    }
    let alerts = observe_kv(&mon, ModuleRole::Handler, "legitsha", "profile:other", "profile:other");
    assert!(alerts.iter().all(|a| a.rule != "taint-sink"));
}

#[test]
fn tainted_pairs_are_not_learned() {
    let dir = TempDir::new().unwrap();
    let mon = monitor_for(&dir);
    for _ in 0..5 {
        observe_kv(&mon, ModuleRole::Handler, "learnsha", "admin:root", "admin:root");
    }
    let alerts = observe_kv(&mon, ModuleRole::Handler, "learnsha", "admin:root", "admin:root");
    assert!(alerts.iter().any(|a| a.rule == "taint-sink"));
}

const SECRET_VALUE: &str = "mw_live_SECRET_DO_NOT_LEAK";

fn observe_response(
    mon: &Monitor,
    role: ModuleRole,
    sha: &str,
    events: &[Event],
    output: &str,
    reads: &[SensitiveRead],
) -> Vec<Alert> {
    mon.observe(&RunObservation {
        route: None,
        module: "test-mod",
        role,
        wasm_sha256: sha,
        trigger_input: Some("{{kv:secret:api_token}}"),
        events,
        output: Some(output),
        sensitive_reads: reads,
    })
}

fn secret_read() -> SensitiveRead {
    SensitiveRead {
        key: "secret:api_token".to_string(),
        value: SECRET_VALUE.to_string(),
    }
}

#[test]
fn disclosure_fires_on_leaked_value_without_exposing_it() {
    let dir = TempDir::new().unwrap();
    let mon = monitor_for(&dir);
    let alerts = observe_response(
        &mon,
        ModuleRole::Handler,
        "leaksha",
        &[finished_event(Uuid::new_v4(), 1_000, MIB)],
        &format!("Hello, {SECRET_VALUE}!"),
        &[secret_read()],
    );
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "disclosure");
    assert_eq!(alerts[0].severity, Severity::High);
    assert_eq!(alerts[0].action_required, ActionRequired::PostmortemRemediation);
    assert!(alerts[0].detail.contains("secret:api_token"));
    assert!(!alerts[0].detail.contains(SECRET_VALUE));
    let persisted = std::fs::read_to_string(dir.path().join("alerts.jsonl")).unwrap();
    assert!(!persisted.contains(SECRET_VALUE));
}

#[test]
fn disclosure_fires_on_control_bytes() {
    let dir = TempDir::new().unwrap();
    let mon = monitor_for(&dir);
    let alerts = observe_response(&mon, ModuleRole::Handler, "ctlsha", &[], "ok\0\u{1}dump", &[]);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "disclosure");
    assert!(alerts[0].detail.contains("control"));
}

#[test]
fn disclosure_ignores_short_values_and_whitespace() {
    let dir = TempDir::new().unwrap();
    let mon = monitor_for(&dir);
    let short = SensitiveRead {
        key: "secret:n".to_string(),
        value: "1".to_string(),
    };
    let alerts = observe_response(&mon, ModuleRole::Handler, "quietsha", &[], "a1\n\tb", &[short]);
    assert!(alerts.is_empty());
}

#[test]
fn disclosure_quarantines_guard() {
    let dir = TempDir::new().unwrap();
    let store = AdmissionStore::open(dir.path()).unwrap();
    let mon = Monitor::new(dir.path(), store.clone(), 5);
    let alerts = observe_response(&mon, ModuleRole::Guard, "gdsha", &[], "x\0y", &[]);
    assert_eq!(alerts[0].action_required, ActionRequired::Quarantine);
    assert!(store.is_quarantined("gdsha"));
}

#[test]
fn exploit_run_triggers_one_remediation() {
    let dir = TempDir::new().unwrap();
    let mon = monitor_for(&dir);
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    mon.subscribe_remediation(Arc::new(move |_alert, _events| {
        counter.fetch_add(1, Ordering::SeqCst);
    }));

    let id = Uuid::new_v4();
    let alerts = observe_response(
        &mon,
        ModuleRole::Handler,
        "exploitsha",
        &[cap_event(id, Cap::KvGet, "secret:api_token", CallDecision::Allowed)],
        &format!("Hello, {SECRET_VALUE}!"),
        &[secret_read()],
    );

    let rules: Vec<&str> = alerts.iter().map(|a| a.rule.as_str()).collect();
    assert!(rules.contains(&"sensitive-kv") && rules.contains(&"disclosure"));
    assert!(!rules.contains(&"taint-sink"));
    let leak = alerts.iter().find(|a| a.rule == "disclosure").unwrap();
    assert_eq!(leak.action_required, ActionRequired::None);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn disclosure_ignores_control_bytes_echoed_from_input() {
    let dir = TempDir::new().unwrap();
    let store = AdmissionStore::open(dir.path()).unwrap();
    let mon = Monitor::new(dir.path(), store.clone(), 5);
    let alerts = mon.observe(&RunObservation {
        route: None,
        module: "echo-guard",
        role: ModuleRole::Guard,
        wasm_sha256: "echosha",
        trigger_input: Some("na\u{0}me"),
        events: &[],
        output: Some("na\u{0}me"),
        sensitive_reads: &[],
    });
    assert!(alerts.is_empty(), "attacker input must not quarantine an echoing guard");
    assert!(!store.is_quarantined("echosha"));
}

#[test]
fn alerts_recorded_before_routes_still_parse() {
    let dir = TempDir::new().unwrap();
    let line = r#"{"id":"00000000-0000-0000-0000-000000000000","ts":"2026-12-22T00:00:00Z","run_id":"00000000-0000-0000-0000-000000000000","module":"hello","wasm_sha256":"ab","severity":"high","rule":"sensitive-kv","detail":"d","trigger_input":null,"action_required":"none"}"#;
    std::fs::write(dir.path().join("alerts.jsonl"), format!("{line}\n")).unwrap();
    let alerts = read_alerts(dir.path()).unwrap();
    assert_eq!(alerts[0].route, None);
}

#[test]
fn disclosure_reads_control_characters_inside_json_strings() {
    let dir = TempDir::new().unwrap();
    let mon = monitor_for(&dir);
    let observe = |input: &str, output: &str| {
        mon.observe(&RunObservation {
            route: None,
            module: "test-mod",
            role: ModuleRole::Handler,
            wasm_sha256: "sha-json",
            trigger_input: Some(input),
            events: &[],
            output: Some(output),
            sensitive_reads: &[],
        })
    };
    let leaked = observe(r#"{"name":"joaco"}"#, r#"{"greeting":"a\u0001b"}"#);
    assert!(leaked.iter().any(|a| a.rule == "disclosure"), "{leaked:?}");
    // The client sent the control character itself: an echo, not a memory dump.
    let echoed = observe(r#"{"name":"a\u0001b"}"#, r#"{"greeting":"a\u0001b"}"#);
    assert!(echoed.iter().all(|a| a.rule != "disclosure"), "{echoed:?}");
}

#[test]
fn taint_sink_ignores_a_prefix_that_is_only_a_word_in_the_body() {
    let dir = TempDir::new().unwrap();
    let mon = monitor_for(&dir);
    let body = r#"{"display_name":"My profile","name":"joaco"}"#;
    let alerts = observe_kv(&mon, ModuleRole::Handler, "wordsha", body, "profile:joaco");
    assert!(alerts.iter().all(|a| a.rule != "taint-sink"), "{alerts:?}");
}
