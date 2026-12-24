use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use std::str::FromStr;
use thiserror::Error;

pub const DEFAULT_FUEL: u64 = 10_000_000;
pub const DEFAULT_MEMORY_MIB: u32 = 64;
pub const DEFAULT_TIMEOUT_MS: u64 = 2_000;
pub const MIN_MODULE_NAME_LEN: usize = 2;
pub const MAX_MODULE_NAME_LEN: usize = 41;
pub const MAX_ROUTE_SEGMENT_LEN: usize = 41;
/// Paths owned by the host; no module may serve them.
pub const RESERVED_ROUTE_PATHS: &[&str] = &["/health", "/admin"];

/// Role of a WebAssembly module in a modwarden pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ModuleRole {
    #[default]
    Handler,
    Guard,
}

/// Parsed and validated `module.toml` manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub role: ModuleRole,
    #[serde(default)]
    pub capabilities: Capabilities,
    #[serde(default)]
    pub limits: Limits,
    /// The endpoint a handler serves; required by `serve`, forbidden for guards.
    #[serde(default)]
    pub route: Option<RouteSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RouteMethod {
    #[serde(rename = "POST")]
    Post,
    #[serde(rename = "PUT")]
    Put,
}

impl RouteMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            RouteMethod::Post => "POST",
            RouteMethod::Put => "PUT",
        }
    }
}

/// Identity of one live pipeline, written as `"PUT /profile"`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouteId {
    pub method: RouteMethod,
    pub path: String,
}

impl fmt::Display for RouteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.method.as_str(), self.path)
    }
}

impl FromStr for RouteId {
    type Err = ManifestError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let invalid = || ManifestError::InvalidRoute(raw.to_string());
        let (method, path) = raw.split_once(' ').ok_or_else(invalid)?;
        let method = match method {
            "POST" => RouteMethod::Post,
            "PUT" => RouteMethod::Put,
            _ => return Err(invalid()),
        };
        validate_route_path(path)?;
        Ok(RouteId {
            method,
            path: path.to_string(),
        })
    }
}

/// A handler's `[route]` table: what it serves, the spec it honours and valid sample bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSpec {
    pub method: RouteMethod,
    pub path: String,
    pub spec: String,
    pub canaries: Vec<String>,
}

impl RouteSpec {
    pub fn id(&self) -> RouteId {
        RouteId {
            method: self.method,
            path: self.path.clone(),
        }
    }
}

/// Capabilities explicitly granted to a module (deny-by-default).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    #[serde(default)]
    pub net: Option<NetCap>,
    #[serde(default)]
    pub kv: Option<KvCap>,
    #[serde(default)]
    pub log: bool,
}

/// Outbound HTTP allowlist capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetCap {
    pub allow: Vec<String>,
}

/// Scoped key-value namespace capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvCap {
    pub namespace: String,
}

/// Deterministic execution resource limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Limits {
    pub fuel: u64,
    pub memory_mib: u32,
    pub timeout_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            fuel: DEFAULT_FUEL,
            memory_mib: DEFAULT_MEMORY_MIB,
            timeout_ms: DEFAULT_TIMEOUT_MS,
        }
    }
}

/// Errors produced when loading or validating a manifest.
#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("failed to parse manifest: {0}")]
    Parse(String),
    #[error("failed to read manifest: {0}")]
    Io(String),
    #[error("invalid module name: {0}")]
    InvalidName(String),
    #[error("invalid allowed host: {0}")]
    InvalidHost(String),
    #[error("guard modules cannot declare capability: {0}")]
    GuardForbiddenCapability(String),
    #[error("invalid route: {0}")]
    InvalidRoute(String),
}

impl Manifest {
    /// Parses and validates a `module.toml` string.
    pub fn from_toml_str(s: &str) -> Result<Manifest, ManifestError> {
        let mut manifest: Manifest =
            toml::from_str(s).map_err(|e| ManifestError::Parse(e.to_string()))?;

        validate_module_name(&manifest.name)?;
        if let Some(route) = &manifest.route {
            validate_route_spec(route, manifest.role)?;
        }

        if manifest.role == ModuleRole::Guard {
            if manifest.capabilities.net.is_some() {
                return Err(ManifestError::GuardForbiddenCapability("net".to_string()));
            }
            if manifest.capabilities.kv.is_some() {
                return Err(ManifestError::GuardForbiddenCapability("kv".to_string()));
            }
        }

        if let Some(net) = &mut manifest.capabilities.net {
            for entry in &mut net.allow {
                *entry = normalize_and_validate_host(entry)?;
            }
        }

        Ok(manifest)
    }

    /// Loads and validates a `module.toml` file from disk.
    pub fn load(path: &Path) -> Result<Manifest, ManifestError> {
        let content =
            std::fs::read_to_string(path).map_err(|e| ManifestError::Io(e.to_string()))?;
        Self::from_toml_str(&content)
    }

    /// Checks whether an outbound `(host, port)` is permitted by `capabilities.net`.
    pub fn net_allows(&self, host: &str, port: Option<u16>) -> bool {
        let Some(net) = &self.capabilities.net else {
            return false;
        };
        let host_lower = host.to_ascii_lowercase();
        net.allow.iter().any(|allowed| match allowed.split_once(':') {
            Some((allowed_host, allowed_port)) => {
                let Ok(allowed_port_num) = allowed_port.parse::<u16>() else {
                    return false;
                };
                allowed_host == host_lower && port == Some(allowed_port_num)
            }
            None => allowed == &host_lower,
        })
    }
}

/// Validates that a module or guard name matches `^[a-z][a-z0-9-]{1,40}$`.
pub fn validate_module_name(name: &str) -> Result<(), ManifestError> {
    let bytes = name.as_bytes();
    if bytes.len() < MIN_MODULE_NAME_LEN || bytes.len() > MAX_MODULE_NAME_LEN {
        return Err(ManifestError::InvalidName(name.to_string()));
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err(ManifestError::InvalidName(name.to_string()));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(ManifestError::InvalidName(name.to_string()));
    }
    Ok(())
}

fn validate_route_spec(route: &RouteSpec, role: ModuleRole) -> Result<(), ManifestError> {
    if role == ModuleRole::Guard {
        return Err(ManifestError::InvalidRoute("guards declare no route".to_string()));
    }
    validate_route_path(&route.path)?;
    let is_object = |raw: &String| {
        serde_json::from_str::<serde_json::Value>(raw).is_ok_and(|v| v.is_object())
    };
    if route.canaries.is_empty() || !route.canaries.iter().all(is_object) {
        return Err(ManifestError::InvalidRoute(
            "canaries must be one or more JSON objects".to_string(),
        ));
    }
    Ok(())
}

/// Validates that a path matches `^/[a-z][a-z0-9-]{0,40}$` and is not reserved by the host.
fn validate_route_path(path: &str) -> Result<(), ManifestError> {
    let well_formed = path.strip_prefix('/').is_some_and(|segment| {
        segment.len() <= MAX_ROUTE_SEGMENT_LEN
            && segment.starts_with(|c: char| c.is_ascii_lowercase())
            && segment
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    if !well_formed || RESERVED_ROUTE_PATHS.contains(&path) {
        return Err(ManifestError::InvalidRoute(path.to_string()));
    }
    Ok(())
}

fn normalize_and_validate_host(entry: &str) -> Result<String, ManifestError> {
    let normalized = entry.to_ascii_lowercase();
    let (host, port_str) = match normalized.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (normalized.as_str(), None),
    };

    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return Err(ManifestError::InvalidHost(entry.to_string()));
    }

    if let Some(p) = port_str {
        if p.is_empty() || p.parse::<u16>().is_err() {
            return Err(ManifestError::InvalidHost(entry.to_string()));
        }
    }

    Ok(normalized)
}
