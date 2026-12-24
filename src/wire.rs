use serde::{Deserialize, Serialize};

// The Wire Contract: open this file to see every HTTP request and response shape.
// Imports no HTTP framework and no Wasmtime types.

// Business endpoints have no DTO here: their bodies belong to the guest that serves the route.

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthView {
    pub status: String,
    pub pipelines: Vec<RouteHealthView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteHealthView {
    pub route: String,
    pub pipeline_version: u64,
    pub guards: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachGuardBody {
    pub module_dir: String,
    pub route: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttachGuardView {
    pub pipeline_version: u64,
    pub attached: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplaceHandlerBody {
    pub module_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplaceHandlerView {
    pub pipeline_version: u64,
    pub replaced: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PipelineHandlerView {
    pub name: String,
    pub version: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PipelineGuardView {
    pub name: String,
    pub version: String,
    pub sha256: String,
    pub quarantined: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PipelineView {
    pub pipelines: Vec<RoutePipelineView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoutePipelineView {
    pub route: String,
    pub pipeline_version: u64,
    pub handler: PipelineHandlerView,
    pub guards: Vec<PipelineGuardView>,
}

/// The single JSON envelope returned on every failure.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FailureView {
    pub error: String,
}
