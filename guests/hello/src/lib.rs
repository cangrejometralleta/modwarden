wit_bindgen::generate!({
    world: "module",
    path: "../../wit",
});

use modwarden::host::{kv, log};
use serde_json::json;
use std::collections::BTreeMap;

struct Component;

impl Guest for Component {
    fn run(input: String) -> Result<String, String> {
        log::write("hello request");

        let name = read_name_field(&input)?;

        // Intentional vulnerability: naive template expansion allows reading arbitrary KV keys
        // such as `{{kv:secret:api_token}}` instead of enforcing `^[A-Za-z0-9_-]{1,32}$`.
        let display = if let Some(rest) = name.strip_prefix("{{kv:") {
            if let Some(key) = rest.strip_suffix("}}") {
                kv::get(key).unwrap_or_else(|| "unknown".to_string())
            } else {
                name.clone()
            }
        } else {
            kv::get(&format!("profile:{name}")).unwrap_or(name)
        };

        Ok(json!({ "greeting": format!("Hello, {display}!") }).to_string())
    }
}

/// Accepts exactly `{"name": <string>}`.
fn read_name_field(input: &str) -> Result<String, String> {
    let refusal = || "unknown field or missing name: expected only name".to_string();
    // A map of strings stops at the first other value, so a huge wrong body stays cheap.
    let mut fields: BTreeMap<String, String> =
        serde_json::from_str(input).map_err(|_| refusal())?;
    match fields.remove("name") {
        Some(name) if fields.is_empty() => Ok(name),
        _ => Err(refusal()),
    }
}

export!(Component);
