use crate::app::providers::{LoadedModule, ModuleHost};
use crate::faults::{
    refuse_invalid_input, report_missing_record, report_unexpected_fault, Fault,
};
use crate::manifest::{ModuleRole, RouteId};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

pub const INITIAL_PIPELINE_VERSION: u64 = 1;
pub const GUARD_ROLE_REQUIRED: &str = "only role = \"guard\" modules can be attached";
pub const HANDLER_ROLE_REQUIRED: &str =
    "only role = \"handler\" modules can replace the primary handler";
pub const ROUTE_REQUIRED: &str = "handler module.toml declares no [route]";
pub const ROUTE_NOT_SERVED: &str = "route not served";
pub const DUPLICATE_ROUTE: &str = "two handlers declare the same route";
pub const GUARD_CHANGED_REQUEST: &str = "a followed guard may not change the request";
pub const HANDLERS_REQUIRED: &str = "at least one handler is required";

/// Immutable stage snapshot swapped atomically on live pipeline updates.
#[derive(Debug, Clone)]
pub struct PipelineSnapshot {
    pub version: u64,
    /// The generation that installed `handler`; guards written for an older one do not apply.
    pub handler_since: u64,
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
            handler_since: INITIAL_PIPELINE_VERSION,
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
        self.prepend_checked(guard.into(), None)?
            .ok_or_else(report_unexpected_fault)
    }

    /// Prepends a guard written for the handler installed at `handler_since`; `None` when that
    /// handler has been replaced since.
    pub fn prepend_guard_for(
        &self,
        guard: impl Into<LoadedModule>,
        handler_since: u64,
    ) -> Result<Option<u64>, Fault> {
        self.prepend_checked(guard.into(), Some(handler_since))
    }

    fn prepend_checked(
        &self,
        guard: LoadedModule,
        handler_since: Option<u64>,
    ) -> Result<Option<u64>, Fault> {
        if guard.role != ModuleRole::Guard {
            return Err(refuse_invalid_input(GUARD_ROLE_REQUIRED));
        }

        let mut writer = self.inner.write().unwrap();
        if handler_since.is_some_and(|since| since != writer.handler_since) {
            return Ok(None);
        }
        let next_version = writer.version + 1;
        let mut guards = Vec::with_capacity(writer.guards.len() + 1);
        guards.push(guard);
        guards.extend(writer.guards.iter().cloned());

        *writer = Arc::new(PipelineSnapshot {
            version: next_version,
            handler_since: writer.handler_since,
            guards,
            handler: writer.handler.clone(),
        });
        Ok(Some(next_version))
    }

    /// Atomically removes the guards of one propagated patch; `None` when there were none.
    pub fn detach_guard(&self, origin: &str) -> Option<u64> {
        let mut writer = self.inner.write().unwrap();
        let mut guards = writer.guards.clone();
        guards.retain(|g| g.origin.as_deref() != Some(origin));
        if guards.len() == writer.guards.len() {
            return None;
        }
        let next_version = writer.version + 1;
        *writer = Arc::new(PipelineSnapshot {
            version: next_version,
            handler_since: writer.handler_since,
            guards,
            handler: writer.handler.clone(),
        });
        Some(next_version)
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
            handler_since: next_version,
            guards: Vec::new(),
            handler,
        });
        Ok(next_version)
    }
}

/// Domain state describing one pipeline without wire or HTTP dependencies.
#[derive(Debug, Clone)]
pub struct PipelineState {
    pub route: RouteId,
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

/// Generation and active guard names of one route.
#[derive(Debug, Clone)]
pub struct RouteHealth {
    pub route: RouteId,
    pub version: u64,
    pub guards: Vec<String>,
}

/// The fixed set of live pipelines, one per route, decided at startup.
pub struct PipelineTable {
    pipelines: BTreeMap<RouteId, Arc<PipelineHandle>>,
}

impl PipelineTable {
    /// Opens generation 1 for every handler; each needs its own declared route.
    pub fn open(handlers: Vec<LoadedModule>) -> Result<Self, Fault> {
        if handlers.is_empty() {
            return Err(refuse_invalid_input(HANDLERS_REQUIRED));
        }
        let mut pipelines = BTreeMap::new();
        for handler in handlers {
            let route = read_handler_route(&handler)?;
            let handle = Arc::new(PipelineHandle::new(handler));
            if pipelines.insert(route, handle).is_some() {
                return Err(refuse_invalid_input(DUPLICATE_ROUTE));
            }
        }
        Ok(Self { pipelines })
    }

    pub fn find(&self, route: &RouteId) -> Option<Arc<PipelineHandle>> {
        self.pipelines.get(route).cloned()
    }

    pub fn list(&self) -> impl Iterator<Item = (&RouteId, &Arc<PipelineHandle>)> {
        self.pipelines.iter()
    }
}

/// A route whose spec remediation can read must not be swapped to one it cannot. Deployments
/// without spec files (the slim image) have nothing to lose and are not checked.
fn check_spec_stays_readable(active: &LoadedModule, next: &LoadedModule) -> Result<(), Fault> {
    let readable = |module: &LoadedModule| {
        module
            .route
            .as_ref()
            .is_some_and(|route| std::fs::read_to_string(&route.spec).is_ok())
    };
    match &next.route {
        Some(route) if readable(active) && !readable(next) => Err(refuse_invalid_input(format!(
            "handler spec is not readable: {}",
            route.spec
        ))),
        _ => Ok(()),
    }
}

fn read_handler_route(handler: &LoadedModule) -> Result<RouteId, Fault> {
    if handler.role != ModuleRole::Handler {
        return Err(refuse_invalid_input(HANDLER_ROLE_REQUIRED));
    }
    handler
        .route
        .as_ref()
        .map(|spec| spec.id())
        .ok_or_else(|| refuse_invalid_input(ROUTE_REQUIRED))
}

/// Application service orchestrating `[guards...] -> handler` runs and zero-downtime module swaps.
pub struct PipelineService {
    pub host: Arc<dyn ModuleHost>,
    pub table: Arc<PipelineTable>,
}

impl PipelineService {
    /// Reads each pipeline's generation and non-quarantined guard names.
    pub fn read_active_health(&self) -> Vec<RouteHealth> {
        self.table
            .list()
            .map(|(route, handle)| {
                let snap = handle.snapshot();
                RouteHealth {
                    route: route.clone(),
                    version: snap.version,
                    guards: self.list_active_guards(&snap.guards),
                }
            })
            .collect()
    }

    /// Reads full metadata of every pipeline, including quarantine flags.
    pub fn read_pipeline_state(&self) -> Vec<PipelineState> {
        self.table
            .list()
            .map(|(route, handle)| {
                let snap = handle.snapshot();
                PipelineState {
                    route: route.clone(),
                    version: snap.version,
                    handler_name: snap.handler.name.clone(),
                    handler_version: snap.handler.version.clone(),
                    handler_sha256: snap.handler.sha256.clone(),
                    guards: snap.guards.iter().map(|g| self.format_guard_state(g)).collect(),
                }
            })
            .collect()
    }

    /// Runs one route's `[guards...] -> handler` chain over a canonical request body.
    pub fn run_route(&self, route: &RouteId, input: &str) -> Result<String, Fault> {
        let snap = self.find_pipeline(route)?.snapshot();
        let checked = self.run_guard_chain(route, &snap.guards, input)?;
        self.host.run_module(&snap.handler, route, &checked, input)
    }

    /// Loads an admitted guard off the lock and atomically prepends it to one route.
    pub fn attach_admitted_guard(
        &self,
        route: &RouteId,
        module_dir: &Path,
    ) -> Result<(u64, String), Fault> {
        let pipeline = self.find_pipeline(route)?;
        let guard = self.host.load_module(module_dir)?;
        let guard_name = guard.name.clone();
        let version = pipeline.prepend_guard(guard)?;
        Ok((version, guard_name))
    }

    /// Loads an admitted handler off the lock and swaps it into the route it declares.
    pub fn replace_admitted_handler(&self, module_dir: &Path) -> Result<(u64, String), Fault> {
        let handler = self.host.load_module(module_dir)?;
        let pipeline = self.find_pipeline(&read_handler_route(&handler)?)?;
        check_spec_stays_readable(&pipeline.snapshot().handler, &handler)?;
        let handler_name = handler.name.clone();
        let version = pipeline.replace_handler(handler)?;
        Ok((version, handler_name))
    }

    fn find_pipeline(&self, route: &RouteId) -> Result<Arc<PipelineHandle>, Fault> {
        self.table
            .find(route)
            .ok_or_else(|| report_missing_record(ROUTE_NOT_SERVED))
    }

    fn run_guard_chain(
        &self,
        route: &RouteId,
        guards: &[LoadedModule],
        input: &str,
    ) -> Result<String, Fault> {
        let mut current = input.to_string();
        for guard in guards {
            if self.host.check_quarantined(&guard.sha256) {
                continue;
            }
            let checked = self.host.run_module(guard, route, &current, input)?;
            if guard.must_be_pure && checked != current {
                return Err(refuse_invalid_input(GUARD_CHANGED_REQUEST));
            }
            current = checked;
        }
        Ok(current)
    }

    fn list_active_guards(&self, guards: &[LoadedModule]) -> Vec<String> {
        guards
            .iter()
            .filter(|g| !self.host.check_quarantined(&g.sha256))
            .map(|g| g.name.clone())
            .collect()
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
