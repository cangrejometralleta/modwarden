wit_bindgen::generate!({
    world: "module",
    path: "../../wit",
});

use modwarden::host::log;

struct Component;

impl Guest for Component {
    fn run(_input: String) -> Result<String, String> {
        log::write("allocating");
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        for _ in 0..1024 {
            chunks.push(vec![1u8; 1024 * 1024]);
        }
        Ok("done".to_string())
    }
}

export!(Component);
