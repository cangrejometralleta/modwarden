use crate::app::answers::answer_with;
use crate::app::service::{PipelineService, PipelineState};
use crate::app::status::STATUS_OK;
use crate::app::validation::{read_canonical_object, read_json_body};
use crate::faults::{
    refuse_invalid_input, report_missing_record, report_unexpected_fault, Fault,
};
use crate::manifest::RouteId;
use crate::transport::{Libretto, Request, Route};
use crate::wire::{
    AttachGuardBody, AttachGuardView, HealthView, PipelineGuardView,
    PipelineHandlerView, PipelineView, ReplaceHandlerBody, ReplaceHandlerView, RouteHealthView,
    RoutePipelineView,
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
    /// Declares the complete API Libretto: one door per served route, the host's own doors,
    /// and the unknown-route fallback.
    pub fn declare_pipeline_routes(&self) -> Libretto {
        let health = self.clone();
        let state = self.clone();
        let attach = self.clone();
        let replace = self.clone();
        let unknown = self.clone();

        let mut routes = vec![
            Route {
                method: "GET",
                pattern: "/health".to_string(),
                handle: answer_with(STATUS_OK, move |req| health.show_pipeline_health(req)),
            },
            Route {
                method: "GET",
                pattern: "/admin/pipeline".to_string(),
                handle: answer_with(STATUS_OK, move |req| state.show_pipeline_state(req)),
            },
            Route {
                method: "POST",
                pattern: "/admin/pipeline/guards".to_string(),
                handle: answer_with(STATUS_OK, move |req| attach.attach_pipeline_guard(req)),
            },
            Route {
                method: "PUT",
                pattern: "/admin/pipeline/handler".to_string(),
                handle: answer_with(STATUS_OK, move |req| replace.replace_pipeline_handler(req)),
            },
        ];
        routes.extend(self.service.table.list().map(|(id, _)| self.declare_business_route(id)));

        Libretto {
            routes,
            unknown: answer_with(STATUS_OK, move |req| unknown.refuse_unknown_route(req)),
        }
    }

    fn declare_business_route(&self, id: &RouteId) -> Route {
        let door = self.clone();
        let route = id.clone();
        Route {
            method: id.method.as_str(),
            pattern: id.path.clone(),
            handle: answer_with(STATUS_OK, move |req| door.serve_business_route(&route, req)),
        }
    }

    /// Shows active liveness and every pipeline's generation.
    pub fn show_pipeline_health(&self, _req: Request) -> Result<HealthView, Fault> {
        let pipelines = self
            .service
            .read_active_health()
            .into_iter()
            .map(|health| RouteHealthView {
                route: health.route.to_string(),
                pipeline_version: health.version,
                guards: health.guards,
            })
            .collect();
        Ok(HealthView {
            status: HEALTH_OK_STATUS.to_string(),
            pipelines,
        })
    }

    /// Sends a canonical body through one route's Wasm guard-and-handler chain.
    pub fn serve_business_route(&self, route: &RouteId, req: Request) -> Result<Value, Fault> {
        let body = read_canonical_object(&req)?;
        read_guest_object(&self.service.run_route(route, &body)?)
    }

    /// Shows administrative metadata for every handler and its attached guards.
    pub fn show_pipeline_state(&self, _req: Request) -> Result<PipelineView, Fault> {
        let pipelines = self
            .service
            .read_pipeline_state()
            .into_iter()
            .map(render_pipeline_view)
            .collect();
        Ok(PipelineView { pipelines })
    }

    /// Hot-attaches an admitted guard module to the live pipeline.
    pub fn attach_pipeline_guard(&self, req: Request) -> Result<AttachGuardView, Fault> {
        let body: AttachGuardBody = read_json_body(&req)?;
        let route: RouteId = body
            .route
            .parse()
            .map_err(|_| refuse_invalid_input("route must look like \"PUT /profile\""))?;
        let (version, attached) = self
            .service
            .attach_admitted_guard(&route, Path::new(&body.module_dir))?;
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

fn render_pipeline_view(state: PipelineState) -> RoutePipelineView {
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

    RoutePipelineView {
        route: state.route.to_string(),
        pipeline_version: state.version,
        handler: PipelineHandlerView {
            name: state.handler_name,
            version: state.handler_version,
            sha256: state.handler_sha256,
        },
        guards,
    }
}
