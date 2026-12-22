wit_bindgen::generate!({
    world: "module",
    path: "wit",
});

struct Component;

impl Guest for Component {
    fn run(input: String) -> Result<String, String> {
        // validate `input` against the violated spec invariant;
        // return Err("...".to_string()) to reject with 400, or Ok(input) to pass.
        if !input.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-') || input.len() < 1 || input.len() > 32 {
            return Err("invalid name: name must be a non-empty ASCII identifier of 1 to 32 characters matching [A-Za-z0-9_-]{1,32}".to_string());
        }

        Ok(input)
    }
}

export!(Component);
