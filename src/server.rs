use crate::admission::store::AdmissionStore;
use crate::events::{EventSink, MemorySink};
use crate::manifest::ModuleRole;
use crate::monitor::Monitor;
use crate::runtime::{PreparedModule, RunError, Runtime};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

#[derive(Clone)]
pub struct PipelineSnapshot {
    pub version: u64,
    pub guards: Vec<Arc<PreparedModule>>,
    pub handler: Arc<PreparedModule>,
}

pub struct PipelineHandle {
    inner: RwLock<Arc<PipelineSnapshot>>,
    store: AdmissionStore,
}

impl PipelineHandle {
    pub fn new(handler: Arc<PreparedModule>, store: AdmissionStore) -> Self {
        Self {
            inner: RwLock::new(Arc::new(PipelineSnapshot {
                version: 1,
                guards: Vec::new(),
                handler,
            })),
            store,
        }
    }

    pub fn snapshot(&self) -> Arc<PipelineSnapshot> {
        self.inner.read().unwrap().clone()
    }

    pub fn prepend_guard(&self, guard: Arc<PreparedModule>) -> Result<u64, String> {
        if guard.manifest.role != ModuleRole::Guard {
            return Err("only role = \"guard\" modules can be attached".to_string());
        }
        let mut w = self.inner.write().unwrap();
        let mut guards = Vec::with_capacity(w.guards.len() + 1);
        guards.push(guard);
        guards.extend(w.guards.iter().cloned());
        let next_version = w.version + 1;
        *w = Arc::new(PipelineSnapshot {
            version: next_version,
            guards,
            handler: w.handler.clone(),
        });
        Ok(next_version)
    }

    pub fn is_quarantined(&self, wasm_sha256: &str) -> bool {
        self.store.is_quarantined(wasm_sha256)
    }
}

pub struct ServerState {
    pub runtime: Arc<Runtime>,
    pub pipeline: Arc<PipelineHandle>,
    pub monitor: Arc<Monitor>,
    pub sink: Arc<dyn EventSink>,
}

#[derive(Debug, Deserialize)]
pub struct HelloRequest {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct AttachGuardRequest {
    pub module_dir: String,
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub pipeline_version: u64,
    pub guards: Vec<String>,
}

pub fn router(state: Arc<ServerState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/hello", post(post_hello))
        .route("/admin/pipeline", get(get_pipeline))
        .route("/admin/pipeline/guards", post(attach_guard))
        .with_state(state)
}

async fn health(State(state): State<Arc<ServerState>>) -> Json<HealthResponse> {
    let snap = state.pipeline.snapshot();
    let guards = snap
        .guards
        .iter()
        .filter(|g| !state.pipeline.is_quarantined(&g.wasm_sha256))
        .map(|g| g.manifest.name.clone())
        .collect();
    Json(HealthResponse {
        status: "ok",
        pipeline_version: snap.version,
        guards,
    })
}

async fn get_pipeline(State(state): State<Arc<ServerState>>) -> Json<Value> {
    let snap = state.pipeline.snapshot();
    let guards: Vec<_> = snap
        .guards
        .iter()
        .map(|g| {
            json!({
                "name": g.manifest.name,
                "version": g.manifest.version,
                "sha256": g.wasm_sha256,
                "quarantined": state.pipeline.is_quarantined(&g.wasm_sha256),
            })
        })
        .collect();
    Json(json!({
        "pipeline_version": snap.version,
        "handler": {
            "name": snap.handler.manifest.name,
            "version": snap.handler.manifest.version,
            "sha256": snap.handler.wasm_sha256,
        },
        "guards": guards,
    }))
}

async fn attach_guard(
    State(state): State<Arc<ServerState>>,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    let val: Value = match serde_json::from_slice::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        Ok(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "expected JSON object" })),
            );
        }
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid json: {e}") })),
            );
        }
    };
    let req: AttachGuardRequest = match serde_json::from_value(val) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid request: {e}") })),
            );
        }
    };
    let rt = state.runtime.clone();
    let dir = PathBuf::from(&req.module_dir);
    let loaded = tokio::task::spawn_blocking(move || rt.load_admitted(&dir)).await;

    let guard = match loaded {
        Ok(Ok(g)) => g,
        Ok(Err(RunError::NotAdmitted(msg))) => {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": msg })));
        }
        Ok(Err(e)) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            );
        }
    };

    let name = guard.manifest.name.clone();
    match state.pipeline.prepend_guard(guard) {
        Ok(version) => (
            StatusCode::OK,
            Json(json!({
                "pipeline_version": version,
                "attached": name,
            })),
        ),
        Err(msg) => (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))),
    }
}

async fn post_hello(
    State(state): State<Arc<ServerState>>,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    let val: Value = match serde_json::from_slice::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        Ok(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "expected JSON object" })),
            );
        }
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid json: {e}") })),
            );
        }
    };
    let req: HelloRequest = match serde_json::from_value(val) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid request: {e}") })),
            );
        }
    };
    let snap = state.pipeline.snapshot();
    let mut current_input = req.name.clone();

    for guard in &snap.guards {
        if state.pipeline.is_quarantined(&guard.wasm_sha256) {
            continue;
        }
        let rt = state.runtime.clone();
        let g = guard.clone();
        let inp = current_input.clone();
        let run_sink = Arc::new(MemorySink::new());
        let sink_ref = run_sink.clone();

        let out = tokio::task::spawn_blocking(move || rt.execute_prepared(&g, &inp, sink_ref))
            .await
            .expect("guard task panicked");

        let events = run_sink.events();
        for ev in &events {
            state.sink.emit(ev.clone());
        }
        state.monitor.observe_run(
            &guard.manifest.name,
            guard.manifest.role,
            &guard.wasm_sha256,
            Some(&req.name),
            &events,
        );

        match out.result {
            Ok(next_input) => current_input = next_input,
            Err(RunError::Guest(reason)) => {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": reason })));
            }
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": err.to_string() })),
                );
            }
        }
    }

    let rt = state.runtime.clone();
    let handler = snap.handler.clone();
    let inp = current_input;
    let run_sink = Arc::new(MemorySink::new());
    let sink_ref = run_sink.clone();

    let out = tokio::task::spawn_blocking(move || rt.execute_prepared(&handler, &inp, sink_ref))
        .await
        .expect("handler task panicked");

    let events = run_sink.events();
    for ev in &events {
        state.sink.emit(ev.clone());
    }
    state.monitor.observe_run(
        &snap.handler.manifest.name,
        snap.handler.manifest.role,
        &snap.handler.wasm_sha256,
        Some(&req.name),
        &events,
    );

    match out.result {
        Ok(greeting) => (StatusCode::OK, Json(json!({ "greeting": greeting }))),
        Err(RunError::Guest(msg)) => (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        ),
    }
}
