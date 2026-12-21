use crate::admission::store::AdmissionStore;
use crate::events::{EventSink, MemorySink};
use crate::faults::{
    refuse_forbidden_module, refuse_invalid_input, report_unexpected_fault, Fault,
};
use crate::manifest::ModuleRole;
use crate::monitor::{Monitor, RunObservation};
use crate::runtime::{PreparedModule, RunError, RunOutcome, Runtime};
use std::path::Path;
use std::sync::{Arc, RwLock};

#[derive(Clone)]
pub struct PipelineSnapshot {
    pub version: u64,
    pub guards: Vec<Arc<PreparedModule>>,
    pub handler: Arc<PreparedModule>,
}

pub struct PipelineHandle {
    inner: RwLock<Arc<PipelineSnapshot>>,
    store: AdmissionStore,
}

impl PipelineHandle {
    pub fn new(handler: Arc<PreparedModule>, store: AdmissionStore) -> Self {
        Self {
            inner: RwLock::new(Arc::new(PipelineSnapshot {
                version: 1,
                guards: Vec::new(),
                handler,
            })),
            store,
        }
    }

    pub fn snapshot(&self) -> Arc<PipelineSnapshot> {
        self.inner.read().unwrap().clone()
    }

    pub fn prepend_guard(&self, guard: Arc<PreparedModule>) -> Result<u64, Fault> {
        if guard.manifest.role != ModuleRole::Guard {
            return Err(refuse_invalid_input(
                "only role = \"guard\" modules can be attached",
            ));
        }

        let mut writer = self.inner.write().unwrap();
        let next_version = writer.version + 1;
        let mut guards = Vec::with_capacity(writer.guards.len() + 1);
        guards.push(guard);
        guards.extend(writer.guards.iter().cloned());

        *writer = Arc::new(PipelineSnapshot {
            version: next_version,
            guards,
            handler: writer.handler.clone(),
        });
        Ok(next_version)
    }

    pub fn is_quarantined(&self, wasm_sha256: &str) -> bool {
        self.store.is_quarantined(wasm_sha256)
    }
}

/// Domain state describing the active pipeline without wire or HTTP dependencies.
#[derive(Debug, Clone)]
pub struct PipelineState {
    pub version: u64,
    pub handler_name: String,
    pub handler_version: String,
    pub handler_sha256: String,
    pub guards: Vec<GuardState>,
}

#[derive(Debug, Clone)]
pub struct GuardState {
    pub name: String,
    pub version: String,
    pub sha256: String,
    pub quarantined: bool,
}

/// Application service orchestrating Wasm pipeline execution and zero-downtime guard attachment.
pub struct PipelineService {
    pub runtime: Arc<Runtime>,
    pub pipeline: Arc<PipelineHandle>,
    pub monitor: Arc<Monitor>,
    pub sink: Arc<dyn EventSink>,
}

impl PipelineService {
    /// Reads the active pipeline generation and non-quarantined guard names.
    pub fn read_active_health(&self) -> (u64, Vec<String>) {
        let snap = self.pipeline.snapshot();
        let active_guards = snap
            .guards
            .iter()
            .filter(|g| !self.pipeline.is_quarantined(&g.wasm_sha256))
            .map(|g| g.manifest.name.clone())
            .collect();
        (snap.version, active_guards)
    }

    /// Reads full pipeline metadata including quarantine flags.
    pub fn read_pipeline_state(&self) -> PipelineState {
        let snap = self.pipeline.snapshot();
        let guards = snap
            .guards
            .iter()
            .map(|g| GuardState {
                name: g.manifest.name.clone(),
                version: g.manifest.version.clone(),
                sha256: g.wasm_sha256.clone(),
                quarantined: self.pipeline.is_quarantined(&g.wasm_sha256),
            })
            .collect();

        PipelineState {
            version: snap.version,
            handler_name: snap.handler.manifest.name.clone(),
            handler_version: snap.handler.manifest.version.clone(),
            handler_sha256: snap.handler.wasm_sha256.clone(),
            guards,
        }
    }

    /// Runs the active `[guards...] -> handler` Wasm chain for a caller name.
    pub fn greet_hello_caller(&self, raw_name: &str) -> Result<String, Fault> {
        let snap = self.pipeline.snapshot();
        let sanitized = self.run_active_guards(&snap, raw_name)?;
        self.run_primary_handler(&snap.handler, &sanitized, raw_name)
    }

    /// Precompiles an admitted guard off the lock and atomically prepends it to the live pipeline.
    pub fn attach_admitted_guard(&self, module_dir: &Path) -> Result<(u64, String), Fault> {
        let guard = self.runtime.load_admitted(module_dir).map_err(|err| match err {
            RunError::NotAdmitted(msg) => refuse_forbidden_module(msg),
            other => refuse_invalid_input(other.to_string()),
        })?;

        let guard_name = guard.manifest.name.clone();
        let version = self.pipeline.prepend_guard(guard)?;
        Ok((version, guard_name))
    }

    fn run_active_guards(&self, snap: &PipelineSnapshot, raw_name: &str) -> Result<String, Fault> {
        let mut current = raw_name.to_string();
        for guard in &snap.guards {
            if self.pipeline.is_quarantined(&guard.wasm_sha256) {
                continue;
            }
            let outcome = self.execute_and_audit(guard, &current, raw_name);
            current = match outcome.result {
                Ok(next) => next,
                Err(RunError::Guest(reason)) => return Err(refuse_invalid_input(reason)),
                Err(err) => return Err(refuse_invalid_input(err.to_string())),
            };
        }
        Ok(current)
    }

    fn run_primary_handler(
        &self,
        handler: &PreparedModule,
        input: &str,
        raw_name: &str,
    ) -> Result<String, Fault> {
        let outcome = self.execute_and_audit(handler, input, raw_name);
        match outcome.result {
            Ok(greeting) => Ok(greeting),
            Err(RunError::Guest(reason)) => Err(refuse_invalid_input(reason)),
            Err(_) => Err(report_unexpected_fault()),
        }
    }

    fn execute_and_audit(
        &self,
        module: &PreparedModule,
        input: &str,
        trigger_input: &str,
    ) -> RunOutcome {
        let run_sink = Arc::new(MemorySink::new());
        let outcome = self.runtime.execute_prepared(module, input, run_sink.clone());

        let events = run_sink.events();
        for ev in &events {
            self.sink.emit(ev.clone());
        }
        self.monitor.observe(&RunObservation {
            module: &module.manifest.name,
            role: module.manifest.role,
            wasm_sha256: &module.wasm_sha256,
            trigger_input: Some(trigger_input),
            events: &events,
            output: outcome.result.as_ref().ok().map(String::as_str),
            sensitive_reads: &outcome.sensitive_reads,
        });
        outcome
    }
}
