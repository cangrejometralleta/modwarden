use crate::common;

use modwarden::admission::review::{AdmissionDecision, FakeReviewer, Verdict};
use modwarden::admission::store::AdmissionStore;
use modwarden::cases::{assemble_cases, Expect, GuardCase};
use modwarden::monitor::{ActionRequired, Alert, Severity};
use modwarden::postmortem::{
    synthesize_verified_guard, GuardWorkspace, PostmortemArtifact, PostmortemContext,
    PostmortemSynthesizer, SpecGuardPostmortem, VerifiedGuard,
};
use modwarden::runtime::{Runtime, RuntimeConfig};
use serde_json::{json, Value};
use std::sync::Mutex;
use tempfile::TempDir;

const ATTACK: &str = r#"{"name":"{{kv:secret:api_token}}"}"#;
const CANARY: &str = r#"{"name":"joaco"}"#;

fn case(body: Value, expect: Expect) -> GuardCase {
    GuardCase { body, expect }
}

#[test]
fn proposed_cases_cannot_override_the_mandatory_ones() {
    let proposed = vec![
        case(serde_json::from_str(ATTACK).unwrap(), Expect::Accept),
        case(serde_json::from_str(CANARY).unwrap(), Expect::Refuse),
        case(json!(["not", "an", "object"]), Expect::Refuse),
        case(json!({"name": "a b"}), Expect::Refuse),
    ];

    let cases = assemble_cases(Some(ATTACK), &[CANARY.to_string()], proposed);

    assert_eq!(
        cases,
        vec![
            case(serde_json::from_str(ATTACK).unwrap(), Expect::Refuse),
            case(serde_json::from_str(CANARY).unwrap(), Expect::Accept),
            case(json!({"name": "a b"}), Expect::Refuse),
        ]
    );
}

/// Plays back one source per attempt and records what each attempt was told.
struct Scripted {
    sources: Mutex<Vec<String>>,
    cases: Vec<GuardCase>,
    feedback: Mutex<Vec<Option<String>>>,
}

impl PostmortemSynthesizer for Scripted {
    fn propose_cases(&self, _ctx: &PostmortemContext) -> anyhow::Result<Vec<GuardCase>> {
        Ok(self.cases.clone())
    }

    fn synthesize(&self, ctx: &PostmortemContext) -> anyhow::Result<PostmortemArtifact> {
        self.feedback.lock().unwrap().push(ctx.feedback.clone());
        let mut artifact = SpecGuardPostmortem.synthesize(ctx)?;
        let source = self.sources.lock().unwrap().remove(0);
        if !source.is_empty() {
            artifact.guard_lib_rs = source;
        }
        Ok(artifact)
    }
}

fn scripted(sources: &[&str], cases: Vec<GuardCase>) -> Scripted {
    Scripted {
        sources: Mutex::new(sources.iter().map(|s| s.to_string()).collect()),
        cases,
        feedback: Mutex::new(Vec::new()),
    }
}

fn run(synthesizer: &Scripted) -> (anyhow::Result<VerifiedGuard>, TempDir) {
    common::ensure_guests_built();
    let root = common::repo_root();
    let work = TempDir::new().unwrap();
    let runtime = Runtime::new(RuntimeConfig {
        state_dir: work.path().to_path_buf(),
    })
    .unwrap();
    let store = AdmissionStore::open(work.path()).unwrap();
    let ctx = PostmortemContext {
        route: "POST /hello".parse().unwrap(),
        alert: Alert {
            id: uuid::Uuid::new_v4(),
            ts: chrono::Utc::now(),
            run_id: uuid::Uuid::new_v4(),
            module: "hello".to_string(),
            wasm_sha256: "sha".to_string(),
            severity: Severity::High,
            rule: "sensitive-kv".to_string(),
            detail: "read secret:api_token".to_string(),
            trigger_input: Some(ATTACK.to_string()),
            action_required: ActionRequired::PostmortemRemediation,
            route: Some("POST /hello".to_string()),
        },
        events: Vec::new(),
        spec_markdown: String::new(),
        handler_source: String::new(),
        wit: String::new(),
        cases: Vec::new(),
        feedback: None,
    };
    let guards = work.path().join("guards");
    let outcome = synthesize_verified_guard(
        ctx,
        &[CANARY.to_string()],
        synthesizer,
        &FakeReviewer(Verdict::Approve),
        &GuardWorkspace {
            runtime: &runtime,
            store: &store,
            guards_dir: &guards,
            wit_dir: &root.join("wit"),
            target_dir: Some(&root.join("guests").join("target")),
            active_guards: &[],
        },
    );
    (outcome, work)
}

fn refusal(outcome: anyhow::Result<VerifiedGuard>) -> String {
    match outcome.unwrap().decision {
        AdmissionDecision::Reject { reasons } => reasons.join("; "),
        other => panic!("expected a rejection, got {other:?}"),
    }
}

#[test]
fn the_reference_guard_passes_its_cases_and_the_code_rules() {
    let synthesizer = scripted(&[""], vec![case(json!({"name": "a b"}), Expect::Refuse)]);
    let (outcome, _work) = run(&synthesizer);
    let guard = outcome.unwrap();
    assert!(
        matches!(guard.decision, AdmissionDecision::Admit { .. }),
        "{:?}",
        guard.decision
    );
    assert_eq!(guard.cases.len(), 3);
}

#[test]
fn a_failed_case_is_fed_back_once_and_then_rejected() {
    // The reference guard accepts any short ASCII name, so this case cannot be met.
    let impossible = vec![case(json!({"name": "mallory"}), Expect::Refuse)];
    let synthesizer = scripted(&["", ""], impossible);
    let (outcome, _work) = run(&synthesizer);

    assert!(refusal(outcome).contains("mallory"));
    let feedback = synthesizer.feedback.lock().unwrap();
    assert_eq!(feedback.len(), 2);
    assert!(feedback[0].is_none());
    assert!(feedback[1].as_deref().unwrap().contains("mallory"));
}

#[test]
fn badly_formatted_code_is_rejected_and_a_corrected_attempt_is_admitted() {
    let (reference, _first) = run(&scripted(&[""], Vec::new()));
    // Same behaviour, wrong layout.
    let ugly = reference
        .unwrap()
        .artifact
        .guard_lib_rs
        .replace("struct Component;", "struct    Component;");
    let synthesizer = scripted(&[ugly.as_str(), ""], Vec::new());
    let (outcome, _work) = run(&synthesizer);

    assert!(matches!(
        outcome.unwrap().decision,
        AdmissionDecision::Admit { .. }
    ));
    let feedback = synthesizer.feedback.lock().unwrap();
    assert!(
        feedback[1].as_deref().unwrap().contains("rustfmt"),
        "{feedback:?}"
    );
}
