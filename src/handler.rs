use crate::app::answers::answer_with;
use crate::app::service::{PipelineService, PipelineState};
use crate::app::status::STATUS_OK;
use crate::app::validation::{read_canonical_object, read_json_body};
use crate::faults::{report_missing_record, report_unexpected_fault, Fault};
use crate::transport::{Libretto, Request, Route};
use crate::wire::{
    AttachGuardBody, AttachGuardView, HealthView, PipelineGuardView,
    PipelineHandlerView, PipelineView, ReplaceHandlerBody, ReplaceHandlerView,
};
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;

pub const HEALTH_OK_STATUS: &str = "ok";
pub const UNKNOWN_ROUTE_REASON: &str = "route not found";

/// The Door: decodes wire payloads, calls one `PipelineService` method, and returns a wire view or `Fault`.
/// Imports no HTTP server framework and no Wasm engine types.
#[derive(Clone)]
pub struct PipelineDoor {
    pub service: Arc<PipelineService>,
}

impl PipelineDoor {
    /// Declares the complete API Libretto: every door, its happy status, and the unknown-route fallback.
    pub fn declare_pipeline_routes(&self) -> Libretto {
        let h1 = self.clone();
        let h2 = self.clone();
        let h3 = self.clone();
        let h4 = self.clone();
        let h5 = self.clone();
        let h6 = self.clone();

        Libretto {
            routes: vec![
                Route {
                    method: "GET",
                    pattern: "/health",
                    handle: answer_with(STATUS_OK, move |req| h1.show_pipeline_health(req)),
                },
                Route {
                    method: "POST",
                    pattern: "/hello",
                    handle: answer_with(STATUS_OK, move |req| h2.greet_hello_caller(req)),
                },
                Route {
                    method: "GET",
                    pattern: "/admin/pipeline",
                    handle: answer_with(STATUS_OK, move |req| h3.show_pipeline_state(req)),
                },
                Route {
                    method: "POST",
                    pattern: "/admin/pipeline/guards",
                    handle: answer_with(STATUS_OK, move |req| h4.attach_pipeline_guard(req)),
                },
                Route {
                    method: "PUT",
                    pattern: "/admin/pipeline/handler",
                    handle: answer_with(STATUS_OK, move |req| h5.replace_pipeline_handler(req)),
                },
            ],
            unknown: answer_with(STATUS_OK, move |req| h6.refuse_unknown_route(req)),
        }
    }

    /// Shows active liveness and pipeline generation.
    pub fn show_pipeline_health(&self, _req: Request) -> Result<HealthView, Fault> {
        let (version, guards) = self.service.read_active_health();
        Ok(HealthView {
            status: HEALTH_OK_STATUS.to_string(),
            pipeline_version: version,
            guards,
        })
    }

    /// Greets a caller through the active Wasm guard-and-handler chain.
    pub fn greet_hello_caller(&self, req: Request) -> Result<Value, Fault> {
        let body = read_canonical_object(&req)?;
        read_guest_object(&self.service.greet_hello_caller(&body)?)
    }

    /// Shows administrative metadata for the active handler and attached guards.
    pub fn show_pipeline_state(&self, _req: Request) -> Result<PipelineView, Fault> {
        let state = self.service.read_pipeline_state();
        Ok(render_pipeline_view(state))
    }

    /// Hot-attaches an admitted guard module to the live pipeline.
    pub fn attach_pipeline_guard(&self, req: Request) -> Result<AttachGuardView, Fault> {
        let body: AttachGuardBody = read_json_body(&req)?;
        let (version, attached) = self
            .service
            .attach_admitted_guard(Path::new(&body.module_dir))?;
        Ok(AttachGuardView {
            pipeline_version: version,
            attached,
        })
    }

    /// Hot-replaces the active primary handler module without dropping in-flight traffic.
    pub fn replace_pipeline_handler(&self, req: Request) -> Result<ReplaceHandlerView, Fault> {
        let body: ReplaceHandlerBody = read_json_body(&req)?;
        let (version, replaced) = self
            .service
            .replace_admitted_handler(Path::new(&body.module_dir))?;
        Ok(ReplaceHandlerView {
            pipeline_version: version,
            replaced,
        })
    }

    /// Answers any request targeting an undeclared route.
    pub fn refuse_unknown_route(&self, _req: Request) -> Result<(), Fault> {
        Err(report_missing_record(UNKNOWN_ROUTE_REASON))
    }
}

/// A handler answers with a JSON object; anything else is a broken guest.
fn read_guest_object(output: &str) -> Result<Value, Fault> {
    serde_json::from_str::<Value>(output)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(report_unexpected_fault)
}

fn render_pipeline_view(state: PipelineState) -> PipelineView {
    let guards = state
        .guards
        .into_iter()
        .map(|g| PipelineGuardView {
            name: g.name,
            version: g.version,
            sha256: g.sha256,
            quarantined: g.quarantined,
        })
        .collect();

    PipelineView {
        pipeline_version: state.version,
        handler: PipelineHandlerView {
            name: state.handler_name,
            version: state.handler_version,
            sha256: state.handler_sha256,
        },
        guards,
    }
}
