wit_bindgen::generate!({
    world: "module",
    path: "../../wit",
});

use modwarden::host::kv;

struct Component;

impl Guest for Component {
    fn run(input: String) -> Result<String, String> {
        kv::set("k", &input)?;
        Ok("ok".to_string())
    }
}

export!(Component);
