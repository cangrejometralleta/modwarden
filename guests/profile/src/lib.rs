wit_bindgen::generate!({
    world: "module",
    path: "../../wit",
});

use modwarden::host::{kv, log};
use serde_json::{json, Value};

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
        kv::set(&key, &display_name)?;

        Ok(json!({ "profile": name }).to_string())
    }
}

/// Accepts exactly `{"name": <string>, "display_name": <1 to 64 printable characters>}`.
fn read_profile_fields(input: &str) -> Result<(String, String), String> {
    let body: Value = serde_json::from_str(input).map_err(|_| "invalid json".to_string())?;
    let fields = body.as_object().filter(|fields| fields.len() == 2);
    let text = |key| fields?.get(key)?.as_str();
    let (Some(name), Some(display_name)) = (text("name"), text("display_name")) else {
        return Err("unknown field or missing field: expected name and display_name".to_string());
    };
    let length = display_name.chars().count();
    if length == 0
        || length > MAX_DISPLAY_NAME_CHARS
        || display_name.chars().any(char::is_control)
    {
        return Err("invalid display_name: 1 to 64 characters, no control characters".to_string());
    }
    Ok((name.to_string(), display_name.to_string()))
}

export!(Component);
