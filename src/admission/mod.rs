pub mod inspect;
pub mod review;
pub mod store;

use crate::hash::sha256_hex;
use crate::manifest::{Manifest, ManifestError};
use chrono::Utc;
use inspect::{check, component_imports};
use review::{decide, AdmissionDecision, ReviewRequest, Reviewer};
use std::path::Path;
use store::{AdmissionRecord, AdmissionStore};

/// Runs static inspection, optional LLM review, and persists an admission record on `Admit`.
pub fn admit(
    module_dir: &Path,
    reviewer: &dyn Reviewer,
    store: &AdmissionStore,
    accept_flagged: bool,
) -> anyhow::Result<AdmissionDecision> {
    let wasm_path = module_dir.join("module.wasm");
    let manifest_path = module_dir.join("module.toml");
    let source_path = module_dir.join("src").join("lib.rs");

    let wasm = std::fs::read(&wasm_path)?;
    let manifest_bytes = std::fs::read(&manifest_path)?;
    let manifest_toml = std::str::from_utf8(&manifest_bytes)?.to_string();
    let manifest = match Manifest::from_toml_str(&manifest_toml) {
        Ok(m) => m,
        Err(e @ ManifestError::GuardForbiddenCapability(_)) => {
            return Ok(AdmissionDecision::Reject {
                reasons: vec![e.to_string()],
            });
        }
        Err(e) => return Err(e.into()),
    };

    let imports = component_imports(&wasm)?;
    let stat = check(&imports, &manifest);
    if !stat.ok {
        return Ok(AdmissionDecision::Reject {
            reasons: stat.violations,
        });
    }

    let source = std::fs::read_to_string(&source_path).unwrap_or_default();
    let req = ReviewRequest {
        manifest_toml,
        source,
        imports,
    };
    let rev_res = reviewer.review(&req);
    let decision = decide(&stat, rev_res, accept_flagged);

    if let AdmissionDecision::Admit {
        review,
        accepted_flagged,
    } = &decision
    {
        store.admit(&AdmissionRecord {
            module: manifest.name,
            version: manifest.version,
            wasm_sha256: sha256_hex(&wasm),
            manifest_sha256: sha256_hex(&manifest_bytes),
            review: Some(review.clone()),
            accepted_flagged: *accepted_flagged,
            decided_at: Utc::now(),
        })?;
    }

    Ok(decision)
}
