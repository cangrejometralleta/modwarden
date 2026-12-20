use crate::app::status::{read_fault_status, STATUS_INTERNAL_ERROR};
use crate::faults::{read_fault_reason, Fault, INTERNAL_REASON};
use crate::transport::{Handler, Request, Response};
use crate::wire::FailureView;
use serde::Serialize;
use serde_json::json;
use std::sync::Arc;

/// Wraps a business script (`Request -> Result<V, Fault>`) into a transport `Handler`.
/// The route declares the happy status; any `Fault` translates itself via `read_fault_status`.
pub fn answer_with<V, F>(happy_status: u16, tell: F) -> Handler
where
    V: Serialize,
    F: Fn(Request) -> Result<V, Fault> + Send + Sync + 'static,
{
    Arc::new(move |req: Request| match tell(req) {
        Ok(view) => match serde_json::to_value(view) {
            Ok(body) => Response {
                status: happy_status,
                body,
            },
            Err(_) => Response {
                status: STATUS_INTERNAL_ERROR,
                body: json!(FailureView {
                    error: INTERNAL_REASON.to_string(),
                }),
            },
        },
        Err(fault) => Response {
            status: read_fault_status(&fault),
            body: json!(FailureView {
                error: read_fault_reason(&fault).to_string(),
            }),
        },
    })
}
