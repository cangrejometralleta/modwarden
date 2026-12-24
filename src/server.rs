pub use crate::app::service::{PipelineHandle, PipelineSnapshot, PipelineTable};

use crate::app::service::PipelineService;
use crate::app::status::STATUS_INTERNAL_ERROR;
use crate::events::EventSink;
use crate::faults::INTERNAL_REASON;
use crate::handler::PipelineDoor;
use crate::monitor::Monitor;
use crate::runtime::host_wasm::WasmModuleHost;
use crate::runtime::Runtime;
use crate::transport::{Libretto, Request as TransportRequest, Response as TransportResponse, MAX_BODY_BYTES};
use crate::wire::FailureView;
use axum::body::{to_bytes, Body};
use axum::extract::DefaultBodyLimit;
use axum::http::{header, HeaderName, Request as HttpRequest, StatusCode};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::sync::Arc;

// Only this file imports `axum`. It mounts a single catch-all adapter that hands every request to `Libretto`.

pub struct ServerState {
    pub runtime: Arc<Runtime>,
    pub table: Arc<PipelineTable>,
    pub monitor: Arc<Monitor>,
    pub sink: Arc<dyn EventSink>,
}

/// Builds an `axum::Router` from `ServerState` by wiring `WasmModuleHost` -> `PipelineService` -> `PipelineDoor`.
pub fn router(state: Arc<ServerState>) -> Router {
    let host = Arc::new(WasmModuleHost {
        runtime: state.runtime.clone(),
        monitor: state.monitor.clone(),
        sink: state.sink.clone(),
    });
    let service = Arc::new(PipelineService {
        host,
        table: state.table.clone(),
    });
    let door = PipelineDoor { service };
    serve_libretto(door.declare_pipeline_routes())
}

/// Adapts any framework-agnostic `Libretto` into an `axum::Router`.
pub fn serve_libretto(libretto: Libretto) -> Router {
    let shared = Arc::new(libretto);
    Router::new()
        .fallback(move |req: HttpRequest<Body>| {
            let lib = shared.clone();
            async move { handle_http_request(lib, req).await }
        })
        .layer(DefaultBodyLimit::disable())
}

const NOSNIFF_HEADER: [(HeaderName, &str); 1] = [(header::X_CONTENT_TYPE_OPTIONS, "nosniff")];

async fn handle_http_request(
    libretto: Arc<Libretto>,
    req: HttpRequest<Body>,
) -> (StatusCode, [(HeaderName, &'static str); 1], Json<Value>) {
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let body = read_bounded_bytes(req.into_body()).await;

    let transport_req = TransportRequest { method, path, body };
    let dispatched =
        tokio::task::spawn_blocking(move || dispatch_libretto(&libretto, transport_req)).await;

    match dispatched {
        Ok(resp) => {
            let code = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (code, NOSNIFF_HEADER, Json(resp.body))
        }
        Err(_) => (
            StatusCode::from_u16(STATUS_INTERNAL_ERROR).unwrap(),
            NOSNIFF_HEADER,
            Json(json!(FailureView {
                error: INTERNAL_REASON.to_string(),
            })),
        ),
    }
}

/// Reads at most one byte past `MAX_BODY_BYTES` so `read_json_body` enforces the uniform 400 JSON fault.
async fn read_bounded_bytes(body: Body) -> Vec<u8> {
    match to_bytes(body, MAX_BODY_BYTES + 1).await {
        Ok(bytes) => bytes.to_vec(),
        Err(_) => vec![0u8; MAX_BODY_BYTES + 1],
    }
}

/// Matches `(method, path)` against declared `Libretto` routes or falls back to `unknown`.
pub fn dispatch_libretto(libretto: &Libretto, req: TransportRequest) -> TransportResponse {
    for route in &libretto.routes {
        if route.method == req.method && route.pattern == req.path {
            return (route.handle)(req);
        }
    }
    (libretto.unknown)(req)
}
