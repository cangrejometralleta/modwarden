use crate::faults::{refuse_invalid_input, Fault};
use crate::transport::{Request, MAX_BODY_BYTES};
use serde::de::DeserializeOwned;
use serde_json::Value;

/// Decodes a bounded JSON object payload into a wire DTO, rejecting oversized or non-object roots.
pub fn read_json_body<T: DeserializeOwned>(req: &Request) -> Result<T, Fault> {
    if req.body.len() > MAX_BODY_BYTES {
        return Err(refuse_invalid_input("request body too large"));
    }

    let raw_val = serde_json::from_slice::<Value>(&req.body)
        .map_err(|e| refuse_invalid_input(format!("invalid json: {e}")))?;
    if !raw_val.is_object() {
        return Err(refuse_invalid_input("expected JSON object"));
    }

    serde_json::from_value::<T>(raw_val)
        .map_err(|e| refuse_invalid_input(format!("invalid request: {e}")))
}
