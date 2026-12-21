use chrono::Utc;
use modwarden::admission::store::AdmissionStore;
use modwarden::events::{CallDecision, Cap, Event, EventKind, TrapReason};
use modwarden::manifest::ModuleRole;
use modwarden::monitor::{
    read_alerts, write_triage, ActionRequired, Alert, Monitor, Severity, Triage,
};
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
    let alerts = mon.observe_run("exfil", ModuleRole::Handler, sha, None, &[ev.clone()]);
    write_triage(dir.path(), &FailingTriage, &alerts[0], &[ev]);
    assert!(store.is_quarantined(sha));
}
