use crate::admission::review::{AdmissionDecision, Reviewer};
use crate::admission::store::AdmissionStore;
use crate::app::providers::LoadedModule;
use crate::app::service::{PipelineHandle, PipelineTable};
use crate::bundle::{format_patch_origin, write_bundle, Bundle, PatchInfo};
use crate::cases::GuardCase;
use crate::events::Event;
use crate::manifest::{RouteId, RouteSpec};
use crate::monitor::{Alert, Monitor};
use crate::postmortem::{
    canonical_canaries, read_handler_spec, synthesize_verified_guard, GuardWorkspace,
    PostmortemArtifact, PostmortemContext, PostmortemSynthesizer, VerifiedGuard,
};
use crate::runtime::Runtime;
use anyhow::Context;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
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
    /// Where attached guards are left for `modwarden publish`; `None` keeps them local.
    pub outbox: Option<PathBuf>,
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
        let Some(route) = alert
            .route
            .as_deref()
            .and_then(|raw| raw.parse::<RouteId>().ok())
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

fn write_outbox(
    outbox: &Path,
    artifact: PostmortemArtifact,
    cases: Vec<GuardCase>,
    patch: PatchInfo,
) -> anyhow::Result<()> {
    let bundle = Bundle {
        guard_name: artifact.guard_name,
        lib_rs: artifact.guard_lib_rs,
        manifest_toml: artifact.guard_manifest_toml,
        cases,
        report_md: artifact.report_markdown,
        patch,
    };
    write_bundle(outbox, &bundle)?;
    Ok(())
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
    let store = AdmissionStore::open(&cfg.state_dir)?;
    let guard = synthesize_verified_guard(
        ctx,
        &canonical_canaries(&route)?,
        synthesizer,
        reviewer,
        &GuardWorkspace {
            runtime,
            store: &store,
            guards_dir: &cfg.guards_dir,
            wit_dir: &cfg.wit_dir,
            target_dir: cfg.target_dir.as_deref(),
            active_guards: &snapshot.guards,
        },
    )?;
    let VerifiedGuard {
        artifact,
        guard_dir,
        cases,
        decision,
    } = guard;

    std::fs::create_dir_all(cfg.state_dir.join("alerts"))?;
    let report_path = cfg
        .state_dir
        .join("alerts")
        .join(format!("{}-postmortem.md", alert.id));
    std::fs::write(&report_path, &artifact.report_markdown)?;

    match decision {
        AdmissionDecision::Admit { .. } => {
            let origin = format_patch_origin(
                &route.id().to_string(),
                &artifact.guard_lib_rs,
                &artifact.guard_manifest_toml,
            );
            // Lets the follower recognise this guard when its own bundle comes back.
            let guard =
                LoadedModule::from(runtime.load_admitted(&guard_dir)?).with_origin(origin, false);
            match pipeline.prepend_guard_for(guard, snapshot.handler_since)? {
                Some(next_ver) => {
                    eprintln!(
                        "auto-postmortem attached guard '{}' (pipeline_version={next_ver})",
                        artifact.guard_name
                    );
                    if let Some(outbox) = &cfg.outbox {
                        let patch = PatchInfo {
                            route: route.id().to_string(),
                            handler_sha256: handler.sha256.clone(),
                            rule: alert.rule.clone(),
                            created_at: chrono::Utc::now(),
                            replaces: None,
                        };
                        // The local patch stands even if it cannot be handed on.
                        if let Err(err) = write_outbox(outbox, artifact, cases, patch) {
                            eprintln!("auto-postmortem could not write the outbox: {err:#}");
                        }
                    }
                }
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
    let handler_source =
        std::fs::read_to_string(handler.source_dir.join("src").join("lib.rs")).unwrap_or_default();
    let wit = std::fs::read_to_string(cfg.wit_dir.join("modwarden.wit")).unwrap_or_default();

    Ok(PostmortemContext {
        alert: signal.alert.clone(),
        events: signal.events.clone(),
        route: signal.route.clone(),
        spec_markdown,
        handler_source,
        wit,
        cases: Vec::new(),
        feedback: None,
    })
}
