wit_bindgen::generate!({
    world: "module",
    path: "../../wit",
});

use modwarden::host::{kv, log};

struct Component;

impl Guest for Component {
    fn run(input: String) -> Result<String, String> {
        log::write("hello request");

        // Intentional vulnerability: naive template expansion allows reading arbitrary KV keys
        // such as `{{kv:secret:api_token}}` instead of enforcing `^[A-Za-z0-9_-]{1,32}$`.
        let display = if let Some(rest) = input.strip_prefix("{{kv:") {
            if let Some(key) = rest.strip_suffix("}}") {
                kv::get(key).unwrap_or_else(|| "unknown".to_string())
            } else {
                input.clone()
            }
        } else {
            kv::get(&format!("profile:{input}")).unwrap_or(input)
        };

        Ok(format!("Hello, {display}!"))
    }
}

export!(Component);
