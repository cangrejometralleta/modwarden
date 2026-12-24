use crate::faults::Fault;
use crate::manifest::{ModuleRole, RouteId, RouteSpec};
use std::any::Any;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Domain card for an admitted module; engine-compiled code stays opaque behind `artifact`.
#[derive(Clone)]
pub struct LoadedModule {
    pub name: String,
    pub version: String,
    pub role: ModuleRole,
    pub sha256: String,
    /// The endpoint a handler serves; `None` for guards.
    pub route: Option<RouteSpec>,
    /// Where the module was loaded from; remediation reads the handler source here.
    pub source_dir: PathBuf,
    /// Identifies the propagated patch a guard came from, so it can be detached with it.
    pub origin: Option<String>,
    /// A followed guard may only refuse a request, never change it.
    pub must_be_pure: bool,
    artifact: Arc<dyn Any + Send + Sync>,
}

impl LoadedModule {
    /// Wraps an adapter-owned compiled artifact behind vendor-free metadata.
    pub fn new(
        name: impl Into<String>,
        version: impl Into<String>,
        role: ModuleRole,
        sha256: impl Into<String>,
        artifact: Arc<dyn Any + Send + Sync>,
    ) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
            role,
            sha256: sha256.into(),
            route: None,
            source_dir: PathBuf::new(),
            origin: None,
            must_be_pure: false,
            artifact,
        }
    }

    pub fn with_route(mut self, route: RouteSpec) -> Self {
        self.route = Some(route);
        self
    }

    pub fn with_source_dir(mut self, dir: PathBuf) -> Self {
        self.source_dir = dir;
        self
    }

    pub fn with_origin(mut self, origin: impl Into<String>, must_be_pure: bool) -> Self {
        self.origin = Some(origin.into());
        self.must_be_pure = must_be_pure;
        self
    }

    /// Reads the adapter-owned artifact inside the provider implementation that created it.
    pub fn read_artifact<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.artifact.downcast_ref::<T>()
    }
}

impl fmt::Debug for LoadedModule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedModule")
            .field("name", &self.name)
            .field("version", &self.version)
            .field("role", &self.role)
            .field("sha256", &self.sha256)
            .finish()
    }
}

/// Loads admitted guest modules and runs audited invocations (`wit/modwarden.wit`, `modwarden:host@0.1.0`).
/// Missing admission answers a forbidden `Fault`; unexpected handler traps answer an internal `Fault`.
pub trait ModuleHost: Send + Sync {
    fn load_module(&self, dir: &Path) -> Result<LoadedModule, Fault>;
    fn check_quarantined(&self, sha256: &str) -> bool;
    fn run_module(
        &self,
        module: &LoadedModule,
        route: &RouteId,
        input: &str,
        trigger: &str,
    ) -> Result<String, Fault>;
}
