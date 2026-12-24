use crate::admission::review::{AdmissionDecision, Reviewer};
use crate::admission::store::AdmissionStore;
use crate::app::providers::LoadedModule;
use crate::app::service::{PipelineHandle, PipelineTable};
use crate::events::Event;
use crate::manifest::{RouteId, RouteSpec};
use crate::monitor::{Alert, Monitor};
use crate::postmortem::{
    admit_verified_guard, build_guard_crate, canonical_canaries, read_handler_spec,
    PostmortemContext, PostmortemSynthesizer,
};
use crate::runtime::Runtime;
use anyhow::Context;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

const REMEDIATION_QUEUE_CAPACITY: usize = 16;

#[derive(Debug, Clone)]
pub struct RemediationConfig {
    pub state_dir: PathBuf,
    pub wit_dir: PathBuf,
    pub guards_dir: PathBuf,
    pub target_dir: Option<PathBuf>,
}

struct RemediationSignal {
    alert: Alert,
    events: Vec<Event>,
    route: RouteId,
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
/// by `(alert.rule, route, N)` before leaving the hot path, ensuring at most one LLM synthesis per
/// route generation without blocking any HTTP request.
pub fn attach_auto_remediation(
    cfg: RemediationConfig,
    monitor: &Monitor,
    runtime: Arc<Runtime>,
    table: Arc<PipelineTable>,
    synthesizer: Arc<dyn PostmortemSynthesizer>,
    reviewer: Arc<dyn Reviewer>,
) -> RemediationController {
    let (tx, rx) = sync_channel::<WorkerMessage>(REMEDIATION_QUEUE_CAPACITY);
    let seen = Arc::new(Mutex::new(HashSet::<(String, RouteId, u64)>::new()));

    let tx_hook = tx.clone();
    let table_hook = table.clone();
    let seen_hook = seen.clone();
    monitor.subscribe_remediation(Arc::new(move |alert: &Alert, events: &[Event]| {
        let Some(route) = alert.route.as_deref().and_then(|raw| raw.parse::<RouteId>().ok())
        else {
            return;
        };
        let Some(pipeline) = table_hook.find(&route) else {
            return;
        };
        let version = pipeline.snapshot().version;
        let key = (alert.rule.clone(), route.clone(), version);
        let is_first_for_generation = seen_hook.lock().unwrap().insert(key);
        if is_first_for_generation {
            let _ = tx_hook.try_send(WorkerMessage::Incident(RemediationSignal {
                alert: alert.clone(),
                events: events.to_vec(),
                route,
                pipeline_version: version,
            }));
        }
    }));

    let worker = thread::spawn(move || {
        run_remediation_loop(cfg, rx, runtime, table, synthesizer, reviewer);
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
    table: Arc<PipelineTable>,
    synthesizer: Arc<dyn PostmortemSynthesizer>,
    reviewer: Arc<dyn Reviewer>,
) {
    while let Ok(WorkerMessage::Incident(signal)) = rx.recv() {
        let Some(pipeline) = table.find(&signal.route) else {
            continue;
        };
        if pipeline.snapshot().version > signal.pipeline_version {
            continue;
        }
        if let Err(err) = apply_live_remediation(
            &cfg,
            &signal,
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
    signal: &RemediationSignal,
    runtime: &Runtime,
    pipeline: &PipelineHandle,
    synthesizer: &dyn PostmortemSynthesizer,
    reviewer: &dyn Reviewer,
) -> anyhow::Result<()> {
    let snapshot = pipeline.snapshot();
    let handler = snapshot.handler.clone();
    let route = handler
        .route
        .clone()
        .context("active handler declares no [route]")?;
    let alert = &signal.alert;
    let ctx = build_incident_context(cfg, signal, &handler, &route)?;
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
    let canaries = canonical_canaries(&route)?;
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
            match pipeline.prepend_guard_for(prepared, snapshot.handler_since)? {
                Some(next_ver) => eprintln!(
                    "auto-postmortem attached guard '{}' (pipeline_version={next_ver})",
                    artifact.guard_name
                ),
                None => eprintln!(
                    "auto-postmortem dropped guard '{}': the handler was replaced meanwhile",
                    artifact.guard_name
                ),
            }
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
    signal: &RemediationSignal,
    handler: &LoadedModule,
    route: &RouteSpec,
) -> anyhow::Result<PostmortemContext> {
    let spec_markdown = read_handler_spec(route)?;
    let handler_source = std::fs::read_to_string(handler.source_dir.join("src").join("lib.rs"))
        .unwrap_or_default();
    let wit = std::fs::read_to_string(cfg.wit_dir.join("modwarden.wit")).unwrap_or_default();

    Ok(PostmortemContext {
        alert: signal.alert.clone(),
        events: signal.events.clone(),
        route: signal.route.clone(),
        spec_markdown,
        handler_source,
        wit,
    })
}
