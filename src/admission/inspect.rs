use crate::manifest::{Manifest, ModuleRole};
use wasmparser::{Parser, Payload};

const ALLOWED_WASI_PREFIXES: &[&str] = &[
    "wasi:cli/",
    "wasi:io/",
    "wasi:clocks/",
    "wasi:random/",
    "wasi:filesystem/",
];

/// Result of static component import inspection against a manifest.
#[derive(Debug, Clone)]
pub struct StaticReport {
    pub ok: bool,
    pub imports: Vec<String>,
    pub violations: Vec<String>,
}

/// Extracts top-level component import names from a WebAssembly Component binary.
pub fn component_imports(wasm: &[u8]) -> anyhow::Result<Vec<String>> {
    let mut imports = Vec::new();
    for payload in Parser::new(0).parse_all(wasm) {
        if let Payload::ComponentImportSection(reader) = payload? {
            for import in reader {
                let import = import?;
                imports.push(import.name.name.to_string());
            }
        }
    }
    Ok(imports)
}

/// Verifies that every component import is permitted by the manifest and role policy.
pub fn check(imports: &[String], m: &Manifest) -> StaticReport {
    let mut violations = Vec::new();

    if m.role == ModuleRole::Guard {
        if m.capabilities.net.is_some() {
            violations.push("guard modules cannot declare net capability".to_string());
        }
        if m.capabilities.kv.is_some() {
            violations.push("guard modules cannot declare kv capability".to_string());
        }
    }

    for imp in imports {
        if imp.starts_with("modwarden:host/net") {
            if m.role == ModuleRole::Guard {
                violations.push(format!("guard module cannot import net ({imp})"));
            } else if m.capabilities.net.is_none() {
                violations.push(format!("undeclared capability net required by {imp}"));
            }
        } else if imp.starts_with("modwarden:host/kv") {
            if m.role == ModuleRole::Guard {
                violations.push(format!("guard module cannot import kv ({imp})"));
            } else if m.capabilities.kv.is_none() {
                violations.push(format!("undeclared capability kv required by {imp}"));
            }
        } else if imp.starts_with("modwarden:host/log") {
            if !m.capabilities.log {
                violations.push(format!("undeclared capability log required by {imp}"));
            }
        } else if imp.starts_with("wasi:") {
            if !ALLOWED_WASI_PREFIXES.iter().any(|p| imp.starts_with(p)) {
                violations.push(format!("disallowed WASI import: {imp}"));
            }
        } else {
            violations.push(format!("unknown or disallowed import: {imp}"));
        }
    }

    StaticReport {
        ok: violations.is_empty(),
        imports: imports.to_vec(),
        violations,
    }
}
