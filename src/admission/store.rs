use crate::admission::review::Review;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmissionRecord {
    pub module: String,
    pub version: String,
    pub wasm_sha256: String,
    pub manifest_sha256: String,
    pub review: Option<Review>,
    pub accepted_flagged: bool,
    pub decided_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QuarantineRecord {
    wasm_sha256: String,
    reason: String,
    quarantined_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct AdmissionStore {
    state_dir: PathBuf,
}

impl AdmissionStore {
    pub fn open(state_dir: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(state_dir.join("admitted"))?;
        std::fs::create_dir_all(state_dir.join("quarantine"))?;
        Ok(Self {
            state_dir: state_dir.to_path_buf(),
        })
    }

    fn admitted_path(&self, wasm_sha256: &str) -> PathBuf {
        self.state_dir
            .join("admitted")
            .join(format!("{wasm_sha256}.json"))
    }

    fn quarantine_path(&self, wasm_sha256: &str) -> PathBuf {
        self.state_dir
            .join("quarantine")
            .join(format!("{wasm_sha256}.json"))
    }

    pub fn admit(&self, record: &AdmissionRecord) -> io::Result<()> {
        let json = serde_json::to_string_pretty(record)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        std::fs::write(self.admitted_path(&record.wasm_sha256), json)
    }

    pub fn lookup(&self, wasm_sha256: &str) -> Option<AdmissionRecord> {
        let raw = std::fs::read_to_string(self.admitted_path(wasm_sha256)).ok()?;
        serde_json::from_str(&raw).ok()
    }

    pub fn quarantine(&self, wasm_sha256: &str, reason: &str) -> io::Result<()> {
        let rec = QuarantineRecord {
            wasm_sha256: wasm_sha256.to_string(),
            reason: reason.to_string(),
            quarantined_at: Utc::now(),
        };
        let json = serde_json::to_string_pretty(&rec)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        std::fs::write(self.quarantine_path(wasm_sha256), json)
    }

    pub fn is_quarantined(&self, wasm_sha256: &str) -> bool {
        self.quarantine_path(wasm_sha256).exists()
    }

    pub fn release(&self, wasm_sha256: &str) -> io::Result<bool> {
        let path = self.quarantine_path(wasm_sha256);
        if path.exists() {
            std::fs::remove_file(path)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}
