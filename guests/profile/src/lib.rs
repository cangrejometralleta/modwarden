wit_bindgen::generate!({
    world: "module",
    path: "../../wit",
});

use modwarden::host::{kv, log};
use serde_json::json;
use std::collections::BTreeMap;

const MAX_DISPLAY_NAME_CHARS: usize = 64;

struct Component;

impl Guest for Component {
    fn run(input: String) -> Result<String, String> {
        log::write("profile request");

        let (name, display_name) = read_profile_fields(&input)?;

        // Intentional vulnerability: a name containing ':' is used as a raw KV key, so
        // `secret:api_token` overwrites a secret instead of writing `profile:<name>`.
        let key = if name.contains(':') {
            name.clone()
        } else {
            format!("profile:{name}")
        };
        // A failed write is the host's fault: trap, so the caller gets a 500 without its detail.
        if let Err(reason) = kv::set(&key, &display_name) {
            log::write(&format!("kv write failed: {reason}"));
            panic!("kv write failed");
        }

        Ok(json!({ "profile": name }).to_string())
    }
}

/// Accepts exactly `{"name": <string>, "display_name": <1 to 64 printable characters>}`.
fn read_profile_fields(input: &str) -> Result<(String, String), String> {
    let refusal = || "unknown field or missing field: expected name and display_name".to_string();
    // A map of strings stops at the first other value, so a huge wrong body stays cheap.
    let mut fields: BTreeMap<String, String> =
        serde_json::from_str(input).map_err(|_| refusal())?;
    let (Some(name), Some(display_name), true) = (
        fields.remove("name"),
        fields.remove("display_name"),
        fields.is_empty(),
    ) else {
        return Err(refusal());
    };
    let length = display_name.chars().count();
    if length == 0
        || length > MAX_DISPLAY_NAME_CHARS
        || display_name.chars().any(char::is_control)
    {
        return Err("invalid display_name: 1 to 64 characters, no control characters".to_string());
    }
    Ok((name, display_name))
}

export!(Component);
