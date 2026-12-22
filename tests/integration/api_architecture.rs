use crate::common;

use modwarden::admission::admit;
use modwarden::admission::review::{FakeReviewer, Verdict};
use modwarden::admission::store::AdmissionStore;
use modwarden::app::service::{PipelineHandle, PipelineService};
use modwarden::app::status::{
    read_fault_status, STATUS_BAD_REQUEST, STATUS_FORBIDDEN, STATUS_INTERNAL_ERROR,
    STATUS_NOT_FOUND, STATUS_SERVICE_UNAVAILABLE,
};
use modwarden::events::MemorySink;
use modwarden::faults::{
    read_fault_reason, refuse_forbidden_module, refuse_invalid_input, report_missing_record,
    report_unavailable_provider, report_unexpected_fault, INTERNAL_REASON,
};
use modwarden::handler::PipelineDoor;
use modwarden::monitor::{Monitor, DEFAULT_BASELINE_RUNS};
use modwarden::runtime::caps::seed_demo_hello_kv;
use modwarden::runtime::{Runtime, RuntimeConfig};
use modwarden::server::dispatch_libretto;
use modwarden::transport::{Request, MAX_BODY_BYTES};
use std::sync::Arc;
use tempfile::TempDir;

#[test]
fn read_fault_status_maps_every_business_fault_in_one_place() {
    assert_eq!(
        read_fault_status(&refuse_invalid_input("bad field")),
        STATUS_BAD_REQUEST
    );
    assert_eq!(
        read_fault_status(&refuse_forbidden_module("not admitted")),
        STATUS_FORBIDDEN
    );
    assert_eq!(
        read_fault_status(&report_missing_record("missing")),
        STATUS_NOT_FOUND
    );
    assert_eq!(
        read_fault_status(&report_unavailable_provider("down")),
        STATUS_SERVICE_UNAVAILABLE
    );

    let unexpected = report_unexpected_fault();
    assert_eq!(read_fault_status(&unexpected), STATUS_INTERNAL_ERROR);
    assert_eq!(read_fault_reason(&unexpected), INTERNAL_REASON);
}

#[test]
fn pipeline_door_libretto_runs_without_http_server_and_refuses_unknown_routes() {
    let state_dir = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    seed_demo_hello_kv(state_dir.path()).unwrap();

    let hello_dir = mod_tmp.path().join("hello");
    std::fs::create_dir_all(hello_dir.join("src")).unwrap();
    std::fs::write(hello_dir.join("module.wasm"), common::guest_wasm("hello")).unwrap();
    std::fs::copy(
        common::guest_dir("hello").join("module.toml"),
        hello_dir.join("module.toml"),
    )
    .unwrap();
    std::fs::copy(
        common::guest_dir("hello").join("src").join("lib.rs"),
        hello_dir.join("src").join("lib.rs"),
    )
    .unwrap();

    let store = AdmissionStore::open(state_dir.path()).unwrap();
    admit(&hello_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap();

    let runtime = Arc::new(
        Runtime::new(RuntimeConfig {
            state_dir: state_dir.path().to_path_buf(),
        })
        .unwrap(),
    );
    let handler = runtime.load_admitted(&hello_dir).unwrap();
    let pipeline = Arc::new(PipelineHandle::new(handler, store.clone()));
    let monitor = Arc::new(Monitor::new(
        state_dir.path(),
        store,
        DEFAULT_BASELINE_RUNS,
    ));
    let door = PipelineDoor {
        service: Arc::new(PipelineService {
            runtime,
            pipeline,
            monitor,
            sink: Arc::new(MemorySink::new()),
        }),
    };
    let libretto = door.declare_pipeline_routes();

    // 1. Happy route via pure transport::Request (no socket / no axum)
    let hello_resp = dispatch_libretto(
        &libretto,
        Request {
            method: "POST".to_string(),
            path: "/hello".to_string(),
            body: br#"{"name":"joaco"}"#.to_vec(),
        },
    );
    assert_eq!(hello_resp.status, 200);
    assert_eq!(hello_resp.body["greeting"], "Hello, Joaco!");

    // 2. Unknown route answers 404 JSON {"error": "route not found"}
    let unknown_resp = dispatch_libretto(
        &libretto,
        Request {
            method: "GET".to_string(),
            path: "/does-not-exist".to_string(),
            body: Vec::new(),
        },
    );
    assert_eq!(unknown_resp.status, 404);
    assert_eq!(unknown_resp.body["error"], "route not found");

    // 3. Oversized payload (> MAX_BODY_BYTES) answers 400 JSON {"error": "request body too large"}
    let oversized_resp = dispatch_libretto(
        &libretto,
        Request {
            method: "POST".to_string(),
            path: "/hello".to_string(),
            body: vec![b'a'; MAX_BODY_BYTES + 1],
        },
    );
    assert_eq!(oversized_resp.status, 400);
    assert_eq!(oversized_resp.body["error"], "request body too large");
}
