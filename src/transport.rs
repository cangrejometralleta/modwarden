use serde_json::Value;
use std::sync::Arc;

/// Maximum request payload accepted at the transport door (1 MiB).
pub const MAX_BODY_BYTES: usize = 1 << 20;

/// Framework-agnostic HTTP request handed to a route handler.
#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
}

/// Framework-agnostic HTTP response produced by a route handler.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub body: Value,
}

pub type Handler = Arc<dyn Fn(Request) -> Response + Send + Sync>;

/// Declares one API door: HTTP method, path pattern, and handler.
#[derive(Clone)]
pub struct Route {
    pub method: &'static str,
    pub pattern: &'static str,
    pub handle: Handler,
}

/// Every route declared by the API plus the fallback answer for unknown doors.
#[derive(Clone)]
pub struct Libretto {
    pub routes: Vec<Route>,
    pub unknown: Handler,
}
