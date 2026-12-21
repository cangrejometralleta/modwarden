use crate::admission::store::AdmissionStore;
use crate::events::{CallDecision, Cap, Event, EventKind};
use crate::llm::JsonChatModel;
use crate::manifest::ModuleRole;
use crate::ollama::OllamaClient;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use url::Url;
use uuid::Uuid;

pub const DEFAULT_BASELINE_RUNS: usize = 5;

/// Rule names as they appear in `Alert::rule`, `alerts.jsonl`, and quarantine reasons.
pub const RULE_DENIED_CALL: &str = "denied-call";
pub const RULE_TRAPS: &str = "traps";
pub const RULE_NOVEL_TARGET: &str = "novel-target";
pub const RULE_SENSITIVE_KV: &str = "sensitive-kv";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    High,
    Medium,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionRequired {
    None,
    Quarantine,
    PostmortemRemediation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub id: Uuid,
    pub ts: DateTime<Utc>,
    pub run_id: Uuid,
    pub module: String,
    pub wasm_sha256: String,
    pub severity: Severity,
    pub rule: String,
    pub detail: String,
    pub trigger_input: Option<String>,
    pub action_required: ActionRequired,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct BaselineState {
    runs_seen: usize,
    pairs: BTreeSet<(Cap, String)>,
    recent_traps: Vec<bool>,
}

pub type RemediationCallback = Arc<dyn Fn(&Alert, &[Event]) + Send + Sync>;

pub struct Monitor {
    state_dir: PathBuf,
    store: AdmissionStore,
    baseline_runs: usize,
    lock: Mutex<()>,
    remediation_hook: Mutex<Option<RemediationCallback>>,
}

impl Monitor {
    pub fn new(state_dir: &Path, store: AdmissionStore, baseline_runs: usize) -> Self {
        Self {
            state_dir: state_dir.to_path_buf(),
            store,
            baseline_runs,
            lock: Mutex::new(()),
            remediation_hook: Mutex::new(None),
        }
    }

    /// Registers a non-blocking callback invoked whenever a `PostmortemRemediation` alert fires.
    pub fn subscribe_remediation(&self, hook: RemediationCallback) {
        *self.remediation_hook.lock().unwrap() = Some(hook);
    }

    pub fn observe_run(
        &self,
        module: &str,
        role: ModuleRole,
        wasm_sha256: &str,
        trigger_input: Option<&str>,
        events: &[Event],
    ) -> Vec<Alert> {
        let _guard = self.lock.lock().unwrap();
        let mut baseline = self.load_baseline(wasm_sha256);
        let run_id = events
            .first()
            .map(|e| e.run_id)
            .unwrap_or_else(Uuid::new_v4);
        let mut alerts = Vec::new();

        let mut had_trap = false;
        let mut denied_targets = Vec::new();
        let mut sensitive_kv_targets = Vec::new();
        let mut run_pairs = Vec::new();

        for ev in events {
            match &ev.kind {
                EventKind::CapCall {
                    cap,
                    target,
                    decision,
                } => {
                    if *decision == CallDecision::Denied {
                        denied_targets.push(format!("{cap:?}:{target}"));
                    }
                    if matches!(cap, Cap::KvGet | Cap::KvSet)
                        && (target.starts_with("secret:") || target.starts_with("internal:"))
                    {
                        sensitive_kv_targets.push(target.clone());
                    }
                    if matches!(cap, Cap::Net | Cap::KvGet | Cap::KvSet) {
                        run_pairs.push((*cap, normalize_target(*cap, target)));
                    }
                }
                EventKind::Trap { .. } => {
                    had_trap = true;
                }
                EventKind::Finished { .. } => {}
            }
        }

        if !denied_targets.is_empty() {
            let _ = self.store.quarantine(wasm_sha256, RULE_DENIED_CALL);
            alerts.push(Alert {
                id: Uuid::new_v4(),
                ts: Utc::now(),
                run_id,
                module: module.to_string(),
                wasm_sha256: wasm_sha256.to_string(),
                severity: Severity::High,
                rule: RULE_DENIED_CALL.to_string(),
                detail: format!("denied capability call(s): {}", denied_targets.join(", ")),
                trigger_input: trigger_input.map(str::to_string),
                action_required: ActionRequired::Quarantine,
            });
        }

        if !sensitive_kv_targets.is_empty() {
            let action = if role == ModuleRole::Handler {
                ActionRequired::PostmortemRemediation
            } else {
                let _ = self.store.quarantine(wasm_sha256, RULE_SENSITIVE_KV);
                ActionRequired::Quarantine
            };
            alerts.push(Alert {
                id: Uuid::new_v4(),
                ts: Utc::now(),
                run_id,
                module: module.to_string(),
                wasm_sha256: wasm_sha256.to_string(),
                severity: Severity::High,
                rule: RULE_SENSITIVE_KV.to_string(),
                detail: format!(
                    "sensitive KV key access: {}",
                    sensitive_kv_targets.join(", ")
                ),
                trigger_input: trigger_input.map(str::to_string),
                action_required: action,
            });
        }

        baseline.recent_traps.push(had_trap);
        if baseline.recent_traps.len() > 10 {
            let excess = baseline.recent_traps.len() - 10;
            baseline.recent_traps.drain(0..excess);
        }
        let trap_count = baseline.recent_traps.iter().filter(|&&t| t).count();
        if trap_count >= 3 {
            alerts.push(Alert {
                id: Uuid::new_v4(),
                ts: Utc::now(),
                run_id,
                module: module.to_string(),
                wasm_sha256: wasm_sha256.to_string(),
                severity: Severity::Medium,
                rule: RULE_TRAPS.to_string(),
                detail: format!("{trap_count} traps in last {} runs", baseline.recent_traps.len()),
                trigger_input: trigger_input.map(str::to_string),
                action_required: ActionRequired::None,
            });
        }

        if baseline.runs_seen < self.baseline_runs {
            for pair in run_pairs {
                baseline.pairs.insert(pair);
            }
        } else {
            let mut novel = Vec::new();
            for (cap, target) in run_pairs {
                if !baseline.pairs.contains(&(cap, target.clone())) {
                    novel.push(format!("{cap:?}:{target}"));
                }
            }
            if !novel.is_empty() {
                alerts.push(Alert {
                    id: Uuid::new_v4(),
                    ts: Utc::now(),
                    run_id,
                    module: module.to_string(),
                    wasm_sha256: wasm_sha256.to_string(),
                    severity: Severity::Medium,
                    rule: RULE_NOVEL_TARGET.to_string(),
                    detail: format!("novel target(s) post-baseline: {}", novel.join(", ")),
                    trigger_input: trigger_input.map(str::to_string),
                    action_required: ActionRequired::None,
                });
            }
        }

        baseline.runs_seen += 1;
        let _ = self.save_baseline(wasm_sha256, &baseline);
        let _ = self.append_alerts(&alerts);
        drop(_guard);

        if let Some(hook) = self.remediation_hook.lock().unwrap().clone() {
            for alert in &alerts {
                if alert.action_required == ActionRequired::PostmortemRemediation {
                    hook(alert, events);
                }
            }
        }
        alerts
    }

    fn baseline_path(&self, wasm_sha256: &str) -> PathBuf {
        self.state_dir
            .join("baseline")
            .join(format!("{wasm_sha256}.json"))
    }

    fn load_baseline(&self, wasm_sha256: &str) -> BaselineState {
        let path = self.baseline_path(wasm_sha256);
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save_baseline(&self, wasm_sha256: &str, state: &BaselineState) -> io::Result<()> {
        let path = self.baseline_path(wasm_sha256);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, serde_json::to_string_pretty(state)?)
    }

    fn append_alerts(&self, alerts: &[Alert]) -> io::Result<()> {
        if alerts.is_empty() {
            return Ok(());
        }
        let path = self.state_dir.join("alerts.jsonl");
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        for alert in alerts {
            if let Ok(line) = serde_json::to_string(alert) {
                writeln!(f, "{line}")?;
            }
        }
        f.flush()
    }
}

fn normalize_target(cap: Cap, target: &str) -> String {
    if cap == Cap::Net {
        if let Ok(u) = Url::parse(target) {
            if let Some(host) = u.host_str() {
                return match u.port() {
                    Some(p) => format!("{host}:{p}"),
                    None => host.to_string(),
                };
            }
        }
    }
    target.to_string()
}

pub fn read_alerts(state_dir: &Path) -> io::Result<Vec<Alert>> {
    let path = state_dir.join("alerts.jsonl");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut out = Vec::new();
    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let alert: Alert = serde_json::from_str(trimmed)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        out.push(alert);
    }
    Ok(out)
}

pub trait Triage {
    fn explain(&self, alert: &Alert, events: &[Event]) -> anyhow::Result<String>;
}

pub struct LlmTriage(pub Arc<dyn JsonChatModel>);

pub struct OllamaTriage(pub OllamaClient);

fn explain_with_model(
    model: &dyn JsonChatModel,
    alert: &Alert,
    events: &[Event],
) -> anyhow::Result<String> {
    let system = "You are a security incident analyst. Summarize the alert and event trace concisely in Markdown.";
    let user = format!(
        "Alert: {}\n\nEvents:\n{}",
        serde_json::to_string_pretty(alert)?,
        serde_json::to_string_pretty(events)?
    );
    let schema = json!({
        "type": "object",
        "properties": { "summary": { "type": "string" } },
        "required": ["summary"],
        "additionalProperties": false
    });
    let val = model.complete_json(system, &user, schema)?;
    Ok(val
        .get("summary")
        .and_then(|v| v.as_str())
        .unwrap_or("No summary")
        .to_string())
}

impl Triage for LlmTriage {
    fn explain(&self, alert: &Alert, events: &[Event]) -> anyhow::Result<String> {
        explain_with_model(self.0.as_ref(), alert, events)
    }
}

impl Triage for OllamaTriage {
    fn explain(&self, alert: &Alert, events: &[Event]) -> anyhow::Result<String> {
        explain_with_model(&self.0, alert, events)
    }
}

pub fn write_triage(state_dir: &Path, t: &dyn Triage, alert: &Alert, events: &[Event]) {
    match t.explain(alert, events) {
        Ok(md) => {
            let dir = state_dir.join("alerts");
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::fs::write(dir.join(format!("{}.md", alert.id)), md);
        }
        Err(e) => {
            eprintln!("triage failed for alert {}: {e}", alert.id);
        }
    }
}
