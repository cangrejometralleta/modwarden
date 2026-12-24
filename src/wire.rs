use serde::{Deserialize, Serialize};

// The Wire Contract: open this file to see every HTTP request and response shape.
// Imports no HTTP framework and no Wasmtime types.

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloBody {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelloView {
    pub greeting: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthView {
    pub status: String,
    pub pipeline_version: u64,
    pub guards: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachGuardBody {
    pub module_dir: String,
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
    pub pipeline_version: u64,
    pub handler: PipelineHandlerView,
    pub guards: Vec<PipelineGuardView>,
}

/// The single JSON envelope returned on every failure.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FailureView {
    pub error: String,
}
