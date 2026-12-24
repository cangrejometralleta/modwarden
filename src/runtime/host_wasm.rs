use crate::app::providers::{LoadedModule, ModuleHost};
use crate::events::{EventSink, MemorySink};
use crate::faults::{
    refuse_forbidden_module, refuse_invalid_input, report_unexpected_fault, Fault,
};
use crate::manifest::{ModuleRole, RouteId};
use crate::monitor::{Monitor, RunObservation};
use crate::runtime::{PreparedModule, RunError, RunOutcome, Runtime};
use std::path::Path;
use std::sync::Arc;

impl From<Arc<PreparedModule>> for LoadedModule {
    fn from(prepared: Arc<PreparedModule>) -> Self {
        let name = prepared.manifest.name.clone();
        let version = prepared.manifest.version.clone();
        let role = prepared.manifest.role;
        let sha256 = prepared.wasm_sha256.clone();
        let source_dir = prepared.source_dir.clone();
        let route = prepared.manifest.route.clone();
        let loaded = LoadedModule::new(name, version, role, sha256, prepared)
            .with_source_dir(source_dir);
        match route {
            Some(route) => loaded.with_route(route),
            None => loaded,
        }
    }
}

/// Wasmtime-backed adapter fulfilling `app::providers::ModuleHost` (`wit/modwarden.wit`).
pub struct WasmModuleHost {
    pub runtime: Arc<Runtime>,
    pub monitor: Arc<Monitor>,
    pub sink: Arc<dyn EventSink>,
}

impl ModuleHost for WasmModuleHost {
    fn load_module(&self, dir: &Path) -> Result<LoadedModule, Fault> {
        let prepared = self.runtime.load_admitted(dir).map_err(map_load_error)?;
        Ok(LoadedModule::from(prepared))
    }

    fn check_quarantined(&self, sha256: &str) -> bool {
        self.runtime.is_quarantined(sha256)
    }

    fn run_module(
        &self,
        module: &LoadedModule,
        route: &RouteId,
        input: &str,
        trigger: &str,
    ) -> Result<String, Fault> {
        let Some(prepared) = module.read_artifact::<PreparedModule>() else {
            return Err(report_unexpected_fault());
        };
        let outcome = self.execute_audited_run(prepared, route, input, trigger);
        map_run_outcome(module.role, outcome.result)
    }
}

impl WasmModuleHost {
    fn execute_audited_run(
        &self,
        module: &PreparedModule,
        route: &RouteId,
        input: &str,
        trigger: &str,
    ) -> RunOutcome {
        let run_sink = Arc::new(MemorySink::new());
        let outcome = self.runtime.execute_prepared(module, input, run_sink.clone());

        let events = run_sink.events();
        for ev in &events {
            self.sink.emit(ev.clone());
        }
        self.monitor.observe(&RunObservation {
            route: Some(&route.to_string()),
            module: &module.manifest.name,
            role: module.manifest.role,
            wasm_sha256: &module.wasm_sha256,
            trigger_input: Some(trigger),
            events: &events,
            output: outcome.result.as_ref().ok().map(String::as_str),
            sensitive_reads: &outcome.sensitive_reads,
        });
        outcome
    }
}

fn map_load_error(err: RunError) -> Fault {
    match err {
        RunError::NotAdmitted(reason) => refuse_forbidden_module(reason),
        other => refuse_invalid_input(other.to_string()),
    }
}

fn map_run_outcome(role: ModuleRole, result: Result<String, RunError>) -> Result<String, Fault> {
    match result {
        Ok(output) => Ok(output),
        Err(RunError::Guest(reason)) => Err(refuse_invalid_input(reason)),
        Err(err) if role == ModuleRole::Guard => Err(refuse_invalid_input(err.to_string())),
        Err(_) => Err(report_unexpected_fault()),
    }
}
