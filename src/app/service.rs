use crate::app::providers::{LoadedModule, ModuleHost};
use crate::faults::{refuse_invalid_input, Fault};
use crate::manifest::ModuleRole;
use std::path::Path;
use std::sync::{Arc, RwLock};

pub const INITIAL_PIPELINE_VERSION: u64 = 1;
pub const GUARD_ROLE_REQUIRED: &str = "only role = \"guard\" modules can be attached";
pub const HANDLER_ROLE_REQUIRED: &str =
    "only role = \"handler\" modules can replace the primary handler";

/// Immutable stage snapshot swapped atomically on live pipeline updates.
#[derive(Debug, Clone)]
pub struct PipelineSnapshot {
    pub version: u64,
    pub guards: Vec<LoadedModule>,
    pub handler: LoadedModule,
}

/// Copy-on-write stage table holding the active `[guards...] -> handler` generation.
pub struct PipelineHandle {
    inner: RwLock<Arc<PipelineSnapshot>>,
}

impl PipelineHandle {
    /// Opens generation 1 around an admitted primary handler.
    pub fn new(handler: impl Into<LoadedModule>) -> Self {
        let snap = PipelineSnapshot {
            version: INITIAL_PIPELINE_VERSION,
            guards: Vec::new(),
            handler: handler.into(),
        };
        Self {
            inner: RwLock::new(Arc::new(snap)),
        }
    }

    /// Clones the active snapshot pointer without blocking concurrent readers.
    pub fn snapshot(&self) -> Arc<PipelineSnapshot> {
        self.inner.read().unwrap().clone()
    }

    /// Atomically prepends a guard module in front of the active stage.
    pub fn prepend_guard(&self, guard: impl Into<LoadedModule>) -> Result<u64, Fault> {
        let guard = guard.into();
        if guard.role != ModuleRole::Guard {
            return Err(refuse_invalid_input(GUARD_ROLE_REQUIRED));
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

    /// Atomically swaps the primary handler and clears prior hot-patch guards.
    pub fn replace_handler(&self, handler: impl Into<LoadedModule>) -> Result<u64, Fault> {
        let handler = handler.into();
        if handler.role != ModuleRole::Handler {
            return Err(refuse_invalid_input(HANDLER_ROLE_REQUIRED));
        }

        let mut writer = self.inner.write().unwrap();
        let next_version = writer.version + 1;

        *writer = Arc::new(PipelineSnapshot {
            version: next_version,
            guards: Vec::new(),
            handler,
        });
        Ok(next_version)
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

/// Application service orchestrating `[guards...] -> handler` runs and zero-downtime module swaps.
pub struct PipelineService {
    pub host: Arc<dyn ModuleHost>,
    pub pipeline: Arc<PipelineHandle>,
}

impl PipelineService {
    /// Reads the active pipeline generation and non-quarantined guard names.
    pub fn read_active_health(&self) -> (u64, Vec<String>) {
        let snap = self.pipeline.snapshot();
        let active_guards = snap
            .guards
            .iter()
            .filter(|g| !self.host.check_quarantined(&g.sha256))
            .map(|g| g.name.clone())
            .collect();
        (snap.version, active_guards)
    }

    /// Reads full pipeline metadata including quarantine flags.
    pub fn read_pipeline_state(&self) -> PipelineState {
        let snap = self.pipeline.snapshot();
        let guards = snap
            .guards
            .iter()
            .map(|g| self.format_guard_state(g))
            .collect();

        PipelineState {
            version: snap.version,
            handler_name: snap.handler.name.clone(),
            handler_version: snap.handler.version.clone(),
            handler_sha256: snap.handler.sha256.clone(),
            guards,
        }
    }

    /// Runs the active `[guards...] -> handler` chain for a caller name.
    pub fn greet_hello_caller(&self, raw_name: &str) -> Result<String, Fault> {
        let snap = self.pipeline.snapshot();
        let sanitized = self.run_guard_chain(&snap.guards, raw_name)?;
        self.host.run_module(&snap.handler, &sanitized, raw_name)
    }

    /// Loads an admitted guard off the lock and atomically prepends it to the live pipeline.
    pub fn attach_admitted_guard(&self, module_dir: &Path) -> Result<(u64, String), Fault> {
        let guard = self.host.load_module(module_dir)?;
        let guard_name = guard.name.clone();
        let version = self.pipeline.prepend_guard(guard)?;
        Ok((version, guard_name))
    }

    /// Loads an admitted handler off the lock and atomically replaces the primary handler.
    pub fn replace_admitted_handler(&self, module_dir: &Path) -> Result<(u64, String), Fault> {
        let handler = self.host.load_module(module_dir)?;
        let handler_name = handler.name.clone();
        let version = self.pipeline.replace_handler(handler)?;
        Ok((version, handler_name))
    }

    fn run_guard_chain(&self, guards: &[LoadedModule], raw_name: &str) -> Result<String, Fault> {
        let mut current = raw_name.to_string();
        for guard in guards {
            if self.host.check_quarantined(&guard.sha256) {
                continue;
            }
            current = self.host.run_module(guard, &current, raw_name)?;
        }
        Ok(current)
    }

    fn format_guard_state(&self, guard: &LoadedModule) -> GuardState {
        GuardState {
            name: guard.name.clone(),
            version: guard.version.clone(),
            sha256: guard.sha256.clone(),
            quarantined: self.host.check_quarantined(&guard.sha256),
        }
    }
}
