wit_bindgen::generate!({
    world: "module",
    path: "../../wit",
});

use modwarden::host::log;

struct Component;

impl Guest for Component {
    fn run(_input: String) -> Result<String, String> {
        log::write("spinning");
        loop {
            std::hint::spin_loop();
        }
    }
}

export!(Component);
