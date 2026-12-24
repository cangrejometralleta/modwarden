use crate::faults::{refuse_invalid_input, Fault};
use crate::transport::{Request, MAX_BODY_BYTES};
use serde::de::DeserializeOwned;
use serde_json::Value;

/// Decodes a bounded JSON object payload into a wire DTO, rejecting oversized or non-object roots.
pub fn read_json_body<T: DeserializeOwned>(req: &Request) -> Result<T, Fault> {
    let raw_val = read_object_bytes(&req.body)?;
    serde_json::from_value::<T>(raw_val)
        .map_err(|e| refuse_invalid_input(format!("invalid request: {e}")))
}

/// Re-serializes a business request so every pipeline stage reads the same bytes
/// (keys sorted, duplicate keys collapsed to the last one).
pub fn read_canonical_object(req: &Request) -> Result<String, Fault> {
    Ok(read_object_bytes(&req.body)?.to_string())
}

/// The same rule as `read_canonical_object` for a payload that did not arrive over transport.
pub fn canonicalize_object(raw: &str) -> Result<String, Fault> {
    Ok(read_object_bytes(raw.as_bytes())?.to_string())
}

fn read_object_bytes(body: &[u8]) -> Result<Value, Fault> {
    if body.len() > MAX_BODY_BYTES {
        return Err(refuse_invalid_input("request body too large"));
    }
    let value = serde_json::from_slice::<Value>(body)
        .map_err(|e| refuse_invalid_input(format!("invalid json: {e}")))?;
    if !value.is_object() {
        return Err(refuse_invalid_input("expected JSON object"));
    }
    Ok(value)
}
