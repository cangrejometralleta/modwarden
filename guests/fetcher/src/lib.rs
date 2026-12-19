wit_bindgen::generate!({
    world: "module",
    path: "../../wit",
});

use modwarden::host::{kv, log, net};

struct Component;

impl Guest for Component {
    fn run(input: String) -> Result<String, String> {
        log::write("fetching url");
        kv::set("last", &input)?;
        net::http_get(&input)
    }
}

export!(Component);
