//! Pure detection helpers used by `Monitor`: no I/O, no clocks, no state.

use crate::events::{is_sensitive_key, Cap, SensitiveRead};
use std::collections::BTreeSet;
use url::Url;

/// A run is anomalous when it exceeds this multiple of the baseline maximum.
pub const MEMORY_GROWTH_FACTOR: u64 = 4;
pub const MEMORY_FLOOR_BYTES: u64 = 1_048_576;
pub const FUEL_FLOOR: u64 = 1_000_000;
/// Shortest prefix or host that counts as input-controlled; shorter tokens match by chance.
pub const MIN_TAINT_TOKEN_CHARS: usize = 4;
/// Shortest secret value whose appearance in a response counts as a leak.
pub const MIN_DISCLOSURE_VALUE_CHARS: usize = 8;

/// True iff `observed > max(baseline_max * MEMORY_GROWTH_FACTOR, floor)`.
pub fn exceeds_baseline(observed: u64, baseline_max: u64, floor: u64) -> bool {
    let limit = baseline_max.saturating_mul(MEMORY_GROWTH_FACTOR).max(floor);
    observed > limit
}

/// Reduces a capability target to the form baselines compare: net URLs become `host[:port]`.
pub(crate) fn normalize_target(cap: Cap, target: &str) -> String {
    if cap == Cap::Net {
        if let Ok(u) = Url::parse(target) {
            if let Some(host) = u.host_str() {
                return match u.port() {
                    Some(p) => format!("{host}:{p}"),
                    None => host.to_string(),
                };
            }
        }
    }
    target.to_string()
}

/// Capability calls whose structure (KV prefix, net host, URL userinfo) is shaped by `trigger_input`.
///
/// `known` holds the normalized `(cap, target)` pairs learned in the baseline. Protected keys are
/// skipped: `sensitive-kv` already owns them.
pub fn find_tainted_targets(
    trigger_input: &str,
    calls: &[(Cap, String)],
    known: &BTreeSet<(Cap, String)>,
) -> Vec<(Cap, String)> {
    let input = trigger_input.to_lowercase();
    calls
        .iter()
        .filter(|(cap, target)| is_tainted_call(&input, *cap, target, known))
        .cloned()
        .collect()
}

fn is_tainted_call(input: &str, cap: Cap, target: &str, known: &BTreeSet<(Cap, String)>) -> bool {
    match cap {
        Cap::KvGet | Cap::KvSet => is_tainted_key(input, target, known),
        Cap::Net => is_tainted_url(input, target, known),
        Cap::Log => false,
    }
}

fn is_tainted_key(input: &str, key: &str, known: &BTreeSet<(Cap, String)>) -> bool {
    let Some((prefix, _)) = key.split_once(':') else {
        return false;
    };
    let seen = known.iter().any(|(cap, t)| {
        matches!(cap, Cap::KvGet | Cap::KvSet) && t.split_once(':').is_some_and(|(p, _)| p == prefix)
    });
    !is_sensitive_key(key)
        && prefix.chars().count() >= MIN_TAINT_TOKEN_CHARS
        && input.contains(&format!("{}:", prefix.to_lowercase()))
        && !seen
}

fn is_tainted_url(input: &str, target: &str, known: &BTreeSet<(Cap, String)>) -> bool {
    let Ok(url) = Url::parse(target) else {
        return false;
    };
    let userinfo_from_input =
        !url.username().is_empty() && input.contains(&format!("{}@", url.username().to_lowercase()));
    let host = url.host_str().unwrap_or("").to_lowercase();
    let seen = known
        .iter()
        .any(|(cap, t)| *cap == Cap::Net && strip_port(t).eq_ignore_ascii_case(&host));
    let host_from_input =
        host.chars().count() >= MIN_TAINT_TOKEN_CHARS && input.contains(&host) && !seen;
    userinfo_from_input || host_from_input
}

fn strip_port(host_port: &str) -> &str {
    match host_port.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => host,
        _ => host_port,
    }
}

/// The text a response really carries: every decoded string and key of a JSON document, so
/// escaping cannot hide a value; the raw output when it is not JSON.
pub fn list_response_texts(output: &str) -> Vec<String> {
    let Ok(document) = serde_json::from_str::<serde_json::Value>(output) else {
        return vec![output.to_string()];
    };
    let mut texts = Vec::new();
    collect_texts(&document, &mut texts);
    texts
}

fn collect_texts(value: &serde_json::Value, texts: &mut Vec<String>) {
    match value {
        serde_json::Value::String(text) => texts.push(text.clone()),
        serde_json::Value::Array(items) => {
            items.iter().for_each(|item| collect_texts(item, texts))
        }
        serde_json::Value::Object(fields) => {
            for (key, item) in fields {
                texts.push(key.clone());
                collect_texts(item, texts);
            }
        }
        _ => {}
    }
}

/// Keys whose value the module read from a sensitive entry and the response now contains.
pub fn find_leaked_keys(output: &str, reads: &[SensitiveRead]) -> Vec<String> {
    reads
        .iter()
        .filter(|r| r.value.chars().count() >= MIN_DISCLOSURE_VALUE_CHARS && output.contains(&r.value))
        .map(|r| r.key.clone())
        .collect()
}

/// True when the response holds control characters other than newline, carriage return or tab.
pub fn has_control_bytes(output: &str) -> bool {
    output
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
}
