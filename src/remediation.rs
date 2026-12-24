use crate::admission::review::{AdmissionDecision, Reviewer};
use crate::admission::store::AdmissionStore;
use crate::app::service::PipelineHandle;
use crate::events::Event;
use crate::monitor::{Alert, Monitor};
use crate::postmortem::{
    admit_verified_guard, build_guard_crate, read_route_canaries, PostmortemContext,
    PostmortemSynthesizer,
};
use crate::runtime::Runtime;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

const REMEDIATION_QUEUE_CAPACITY: usize = 16;

#[derive(Debug, Clone)]
pub struct RemediationConfig {
    pub state_dir: PathBuf,
    pub handler_dir: PathBuf,
    pub spec_path: PathBuf,
    pub wit_dir: PathBuf,
    pub guards_dir: PathBuf,
    pub target_dir: Option<PathBuf>,
}

struct RemediationSignal {
    alert: Alert,
    events: Vec<Event>,
    pipeline_version: u64,
}

enum WorkerMessage {
    Incident(RemediationSignal),
    Shutdown,
}

/// Lifecycle handle for the background event-driven postmortem worker.
pub struct RemediationController {
    sender: Option<SyncSender<WorkerMessage>>,
    worker: Option<JoinHandle<()>>,
}

impl Drop for RemediationController {
    fn drop(&mut self) {
        if let Some(tx) = self.sender.take() {
            let _ = tx.send(WorkerMessage::Shutdown);
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

/// Subscribes an asynchronous, generation-deduplicated postmortem worker to `Monitor` events.
///
/// Concurrent requests hitting the same vulnerability at `pipeline_version == N` are coalesced
/// by `(alert.rule, N)` before leaving the hot path, ensuring at most one LLM synthesis per
/// pipeline generation without blocking any HTTP request.
pub fn attach_auto_remediation(
    cfg: RemediationConfig,
    monitor: &Monitor,
    runtime: Arc<Runtime>,
    pipeline: Arc<PipelineHandle>,
    synthesizer: Arc<dyn PostmortemSynthesizer>,
    reviewer: Arc<dyn Reviewer>,
) -> RemediationController {
    let (tx, rx) = sync_channel::<WorkerMessage>(REMEDIATION_QUEUE_CAPACITY);
    let seen = Arc::new(Mutex::new(HashSet::<(String, u64)>::new()));

    let tx_hook = tx.clone();
    let pipeline_hook = pipeline.clone();
    let seen_hook = seen.clone();
    monitor.subscribe_remediation(Arc::new(move |alert: &Alert, events: &[Event]| {
        let version = pipeline_hook.snapshot().version;
        let key = (alert.rule.clone(), version);
        let is_first_for_generation = seen_hook.lock().unwrap().insert(key);
        if is_first_for_generation {
            let _ = tx_hook.try_send(WorkerMessage::Incident(RemediationSignal {
                alert: alert.clone(),
                events: events.to_vec(),
                pipeline_version: version,
            }));
        }
    }));

    let worker = thread::spawn(move || {
        run_remediation_loop(cfg, rx, runtime, pipeline, synthesizer, reviewer);
    });

    RemediationController {
        sender: Some(tx),
        worker: Some(worker),
    }
}

fn run_remediation_loop(
    cfg: RemediationConfig,
    rx: Receiver<WorkerMessage>,
    runtime: Arc<Runtime>,
    pipeline: Arc<PipelineHandle>,
    synthesizer: Arc<dyn PostmortemSynthesizer>,
    reviewer: Arc<dyn Reviewer>,
) {
    while let Ok(WorkerMessage::Incident(signal)) = rx.recv() {
        if pipeline.snapshot().version > signal.pipeline_version {
            continue;
        }
        if let Err(err) = apply_live_remediation(
            &cfg,
            &signal.alert,
            &signal.events,
            &runtime,
            &pipeline,
            synthesizer.as_ref(),
            reviewer.as_ref(),
        ) {
            eprintln!(
                "auto-postmortem failed for alert {}: {err:#}",
                signal.alert.id
            );
        }
    }
}

fn apply_live_remediation(
    cfg: &RemediationConfig,
    alert: &Alert,
    events: &[Event],
    runtime: &Runtime,
    pipeline: &PipelineHandle,
    synthesizer: &dyn PostmortemSynthesizer,
    reviewer: &dyn Reviewer,
) -> anyhow::Result<()> {
    let ctx = build_incident_context(cfg, alert, events);
    let artifact = synthesizer.synthesize(&ctx)?;

    std::fs::create_dir_all(cfg.state_dir.join("alerts"))?;
    let report_path = cfg
        .state_dir
        .join("alerts")
        .join(format!("{}-postmortem.md", alert.id));
    std::fs::write(&report_path, &artifact.report_markdown)?;

    std::fs::create_dir_all(&cfg.guards_dir)?;
    let guard_dir = build_guard_crate(
        &cfg.guards_dir,
        &cfg.wit_dir,
        cfg.target_dir.as_deref(),
        &artifact,
    )?;

    let store = AdmissionStore::open(&cfg.state_dir)?;
    let canaries = read_route_canaries(&cfg.handler_dir)?;
    let canary_refs: Vec<&str> = canaries.iter().map(String::as_str).collect();
    let decision = admit_verified_guard(
        runtime,
        &guard_dir,
        alert.trigger_input.as_deref(),
        &canary_refs,
        reviewer,
        &store,
    )?;
    match decision {
        AdmissionDecision::Admit { .. } => {
            let prepared = runtime.load_admitted(&guard_dir)?;
            let next_ver = pipeline.prepend_guard(prepared)?;
            eprintln!(
                "auto-postmortem attached guard '{}' (pipeline_version={next_ver})",
                artifact.guard_name
            );
        }
        AdmissionDecision::Reject { reasons } => {
            eprintln!(
                "auto-postmortem rejected guard '{}': {reasons:?}",
                artifact.guard_name
            );
        }
        AdmissionDecision::NeedsHuman { review } => {
            eprintln!(
                "auto-postmortem flagged guard '{}' for human review: {:?}",
                artifact.guard_name, review.risks
            );
        }
    }

    Ok(())
}

fn build_incident_context(
    cfg: &RemediationConfig,
    alert: &Alert,
    events: &[Event],
) -> PostmortemContext {
    let spec_markdown = std::fs::read_to_string(&cfg.spec_path).unwrap_or_default();
    let handler_source =
        std::fs::read_to_string(cfg.handler_dir.join("src").join("lib.rs")).unwrap_or_default();
    let wit = std::fs::read_to_string(cfg.wit_dir.join("modwarden.wit")).unwrap_or_default();

    PostmortemContext {
        alert: alert.clone(),
        events: events.to_vec(),
        spec_markdown,
        handler_source,
        wit,
    }
}
