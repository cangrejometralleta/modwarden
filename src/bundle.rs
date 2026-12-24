//! A verified guard as files: what `serve` puts in the outbox and replicas read back from git.
//! Readers treat every bundle as untrusted input; nothing in it is executed from here.

use crate::cases::GuardCase;
use crate::hash::sha256_hex;
use crate::manifest::{validate_module_name, RouteId};
use anyhow::Context;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Largest file a bundle may hold.
const MAX_BUNDLE_FILE_BYTES: u64 = 256 * 1024;
const BUNDLE_FILES: [&str; 5] = [
    "src/lib.rs",
    "module.toml",
    "cases.json",
    "report.md",
    "patch.json",
];
const SOURCE_DIR: &str = "src";
const NAME_SUFFIX_LEN: usize = 8;
const MAX_NAME_LEN: usize = 40;

/// Which endpoint and handler a patch was written for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PatchInfo {
    pub route: String,
    pub handler_sha256: String,
    pub rule: String,
    pub created_at: DateTime<Utc>,
    /// Name of the bundle this one supersedes, set when a human improves a patch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Bundle {
    pub guard_name: String,
    pub lib_rs: String,
    pub manifest_toml: String,
    pub cases: Vec<GuardCase>,
    pub report_md: String,
    pub patch: PatchInfo,
}

impl Bundle {
    /// Same guard and same tests; the report and the time do not matter.
    fn check_same_patch(&self, other: &Bundle) -> bool {
        self.lib_rs == other.lib_rs
            && self.manifest_toml == other.manifest_toml
            && self.cases == other.cases
    }
}

/// Identifies a patch across replicas by what would run: its endpoint and its sources.
pub fn format_patch_origin(route: &str, lib_rs: &str, manifest_toml: &str) -> String {
    let (lib_rs, manifest_toml) = (format_lines(lib_rs), format_lines(manifest_toml));
    sha256_hex(format!("{route}\0{lib_rs}\0{manifest_toml}").as_bytes())
}

/// A checkout may rewrite line endings (git `core.autocrlf`); the patch is still the same.
fn format_lines(text: &str) -> String {
    text.replace("\r\n", "\n")
}

/// `PUT /profile` becomes `put-profile`.
pub fn format_route_slug(route: &str) -> String {
    route
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

/// Writes under `root/<route>/<name>` without ever overwriting a different patch; returns the
/// directory holding this one.
pub fn write_bundle(root: &Path, bundle: &Bundle) -> anyhow::Result<PathBuf> {
    validate_module_name(&bundle.guard_name)?;
    let route_dir = root.join(format_route_slug(&bundle.patch.route));
    let mut name = bundle.guard_name.clone();
    if route_dir.join(&name).exists() {
        if read_bundle(&route_dir.join(&name)).is_ok_and(|b| b.check_same_patch(bundle)) {
            return Ok(route_dir.join(name));
        }
        name = format_suffixed_name(bundle);
        if route_dir.join(&name).exists() {
            return Ok(route_dir.join(name));
        }
    }

    // Written aside and renamed, so a reader never sees half a bundle.
    let staging = root.join(format!(".staging-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(staging.join(SOURCE_DIR))?;
    let contents = [
        bundle.lib_rs.clone(),
        bundle.manifest_toml.clone(),
        serde_json::to_string_pretty(&bundle.cases)?,
        bundle.report_md.clone(),
        serde_json::to_string_pretty(&bundle.patch)?,
    ];
    for (file, content) in BUNDLE_FILES.iter().zip(contents) {
        std::fs::write(staging.join(file), content)?;
    }
    std::fs::create_dir_all(&route_dir)?;
    let dir = route_dir.join(name);
    std::fs::rename(&staging, &dir)
        .with_context(|| format!("failed to move bundle into {}", dir.display()))?;
    Ok(dir)
}

fn format_suffixed_name(bundle: &Bundle) -> String {
    let digest = sha256_hex(format!("{}{}", bundle.lib_rs, bundle.manifest_toml).as_bytes());
    let base_len = bundle
        .guard_name
        .len()
        .min(MAX_NAME_LEN - NAME_SUFFIX_LEN - 1);
    format!(
        "{}-{}",
        &bundle.guard_name[..base_len],
        &digest[..NAME_SUFFIX_LEN]
    )
}

/// Reads a bundle directory, refusing anything but the five expected regular files.
pub fn read_bundle(dir: &Path) -> anyhow::Result<Bundle> {
    check_entries(dir, "")?;
    let guard_name = read_dir_name(dir)?;
    validate_module_name(&guard_name)?;
    let read = |file: &str| {
        std::fs::read_to_string(dir.join(file))
            .map(|text| format_lines(&text))
            .with_context(|| format!("bundle file {file} is missing or not text"))
    };
    let patch: PatchInfo = serde_json::from_str(&read("patch.json")?)?;
    patch.route.parse::<RouteId>()?;
    let route_dir = read_dir_name(dir.parent().context("bundle has no route directory")?)?;
    anyhow::ensure!(
        route_dir == format_route_slug(&patch.route),
        "bundle for {} is filed under {route_dir}",
        patch.route
    );
    Ok(Bundle {
        guard_name,
        lib_rs: read("src/lib.rs")?,
        manifest_toml: read("module.toml")?,
        cases: serde_json::from_str(&read("cases.json")?)?,
        report_md: read("report.md")?,
        patch,
    })
}

fn read_dir_name(dir: &Path) -> anyhow::Result<String> {
    let name = dir.file_name().and_then(|n| n.to_str());
    Ok(name.context("bundle directory has no name")?.to_string())
}

fn check_entries(dir: &Path, prefix: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        std::fs::symlink_metadata(dir)?.is_dir(),
        "{} is not a directory",
        dir.display()
    );
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
        // Does not follow links.
        let meta = entry.metadata()?;
        if meta.is_dir() && name == SOURCE_DIR {
            check_entries(&entry.path(), "src/")?;
            continue;
        }
        anyhow::ensure!(
            meta.is_file() && BUNDLE_FILES.contains(&name.as_str()),
            "unexpected entry in bundle: {name}"
        );
        anyhow::ensure!(
            meta.len() <= MAX_BUNDLE_FILE_BYTES,
            "bundle file too large: {name}"
        );
    }
    Ok(())
}

/// Every `root/<route>/<name>` directory, in a stable order; hidden entries are skipped.
pub fn list_bundle_dirs(root: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let mut bundles = Vec::new();
    for route_dir in list_subdirs(root)? {
        bundles.extend(list_subdirs(&route_dir)?);
    }
    Ok(bundles)
}

fn list_subdirs(dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let mut dirs = Vec::new();
    if !dir.is_dir() {
        return Ok(dirs);
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() && !entry.file_name().to_string_lossy().starts_with('.') {
            dirs.push(entry.path());
        }
    }
    dirs.sort();
    Ok(dirs)
}
