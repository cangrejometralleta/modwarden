wit_bindgen::generate!({
    world: "module",
    path: "../../wit",
});

struct Component;

impl Guest for Component {
    fn run(input: String) -> Result<String, String> {
        // GENERATED BODY
        modwarden::host::log::write("guard pass");
        Ok(input)
    }
}

export!(Component);
