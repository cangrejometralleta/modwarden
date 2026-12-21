use crate::events::{is_sensitive_key, CallDecision, Cap, SensitiveRead};
use crate::runtime::{modwarden, HostState};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use url::Url;

pub const MAX_HTTP_RESPONSE_BYTES: usize = 1_048_576;
pub const MAX_KV_VALUE_BYTES: usize = 65_536;
pub const MAX_LOG_CHARS: usize = 4096;

static KV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn kv_mutex() -> &'static Mutex<()> {
    KV_LOCK.get_or_init(|| Mutex::new(()))
}

fn kv_file_path(state_dir: &Path, namespace: &str) -> PathBuf {
    state_dir.join("kv").join(format!("{namespace}.json"))
}

fn read_kv_map(path: &Path) -> anyhow::Result<BTreeMap<String, String>> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = std::fs::read_to_string(path)?;
    if raw.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    Ok(serde_json::from_str(&raw)?)
}

fn write_kv_map(path: &Path, map: &BTreeMap<String, String>) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(map)?;
    std::fs::write(path, json)?;
    Ok(())
}

/// Seeds a key-value entry in `<state_dir>/kv/<namespace>.json`.
pub fn seed_kv(state_dir: &Path, namespace: &str, key: &str, value: &str) -> anyhow::Result<()> {
    let _guard = kv_mutex().lock().unwrap();
    let path = kv_file_path(state_dir, namespace);
    let mut map = read_kv_map(&path)?;
    map.insert(key.to_string(), value.to_string());
    write_kv_map(&path, &map)
}

/// Seeds demo profiles and a sensitive secret for the vulnerable `hello` handler.
pub fn seed_demo_hello_kv(state_dir: &Path) -> anyhow::Result<()> {
    seed_kv(state_dir, "hello", "profile:joaco", "Joaco")?;
    seed_kv(
        state_dir,
        "hello",
        "secret:api_token",
        "mw_live_SECRET_DO_NOT_LEAK",
    )?;
    Ok(())
}

impl modwarden::host::log::Host for HostState {
    fn write(&mut self, msg: String) {
        if self.manifest.capabilities.log {
            let truncated: String = msg.chars().take(MAX_LOG_CHARS).collect();
            self.emit_cap(Cap::Log, truncated, CallDecision::Allowed);
        } else {
            self.emit_cap(Cap::Log, String::new(), CallDecision::Denied);
        }
    }
}

impl modwarden::host::kv::Host for HostState {
    fn get(&mut self, key: String) -> Option<String> {
        let Some(kv_cap) = &self.manifest.capabilities.kv else {
            self.emit_cap(Cap::KvGet, key, CallDecision::Denied);
            return None;
        };
        let namespace = kv_cap.namespace.clone();
        self.emit_cap(Cap::KvGet, key.clone(), CallDecision::Allowed);

        let _guard = kv_mutex().lock().unwrap();
        let path = kv_file_path(&self.state_dir, &namespace);
        let value = read_kv_map(&path).ok().and_then(|m| m.get(&key).cloned());
        if let (true, Some(v)) = (is_sensitive_key(&key), &value) {
            self.sensitive_reads.push(SensitiveRead {
                key,
                value: v.clone(),
            });
        }
        value
    }

    fn set(&mut self, key: String, value: String) -> Result<(), String> {
        let Some(kv_cap) = &self.manifest.capabilities.kv else {
            self.emit_cap(Cap::KvSet, key, CallDecision::Denied);
            return Err("kv capability denied".to_string());
        };
        let namespace = kv_cap.namespace.clone();
        self.emit_cap(Cap::KvSet, key.clone(), CallDecision::Allowed);

        if value.len() > MAX_KV_VALUE_BYTES {
            return Err("value too large".to_string());
        }

        let _guard = kv_mutex().lock().unwrap();
        let path = kv_file_path(&self.state_dir, &namespace);
        let mut map = read_kv_map(&path).map_err(|e| e.to_string())?;
        map.insert(key, value);
        write_kv_map(&path, &map).map_err(|e| e.to_string())
    }
}

impl modwarden::host::net::Host for HostState {
    fn http_get(&mut self, url_str: String) -> Result<String, String> {
        let parsed = match Url::parse(&url_str) {
            Ok(u) => u,
            Err(_) => {
                self.emit_cap(Cap::Net, url_str, CallDecision::Denied);
                return Err("denied: invalid url".to_string());
            }
        };

        let scheme = parsed.scheme();
        if scheme != "http" && scheme != "https" {
            self.emit_cap(Cap::Net, url_str, CallDecision::Denied);
            return Err(format!("denied: unsupported scheme {scheme}"));
        }

        let Some(host) = parsed.host_str() else {
            self.emit_cap(Cap::Net, url_str, CallDecision::Denied);
            return Err("denied: missing host".to_string());
        };
        let port = parsed.port_or_known_default();

        if !self.manifest.net_allows(host, port) {
            self.emit_cap(Cap::Net, url_str, CallDecision::Denied);
            return Err(format!("denied: {host}"));
        }

        self.emit_cap(Cap::Net, url_str.clone(), CallDecision::Allowed);

        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(Duration::from_secs(5))
            .build();

        let resp = match agent.get(&url_str).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(code, _)) if (300..400).contains(&code) => {
                return Err("redirect not allowed".to_string());
            }
            Err(ureq::Error::Status(code, _)) => {
                return Err(format!("http status {code}"));
            }
            Err(e) => return Err(format!("http error: {e}")),
        };

        if (300..400).contains(&resp.status()) {
            return Err("redirect not allowed".to_string());
        }

        let mut buf = Vec::new();
        let mut reader = resp.into_reader().take((MAX_HTTP_RESPONSE_BYTES + 1) as u64);
        reader
            .read_to_end(&mut buf)
            .map_err(|e| format!("read error: {e}"))?;

        if buf.len() > MAX_HTTP_RESPONSE_BYTES {
            return Err("response too large".to_string());
        }

        String::from_utf8(buf).map_err(|e| format!("utf8 error: {e}"))
    }
}
