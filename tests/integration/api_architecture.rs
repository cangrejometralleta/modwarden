use crate::common;

use modwarden::admission::admit;
use modwarden::admission::review::{FakeReviewer, Verdict};
use modwarden::admission::store::AdmissionStore;
use modwarden::app::providers::{LoadedModule, ModuleHost};
use modwarden::app::service::{PipelineHandle, PipelineService};
use modwarden::app::validation::canonicalize_object;
use modwarden::app::status::{
    read_fault_status, STATUS_BAD_REQUEST, STATUS_FORBIDDEN, STATUS_INTERNAL_ERROR,
    STATUS_NOT_FOUND, STATUS_SERVICE_UNAVAILABLE,
};
use modwarden::events::MemorySink;
use modwarden::faults::{
    read_fault_reason, refuse_forbidden_module, refuse_invalid_input, report_missing_record,
    report_unavailable_provider, report_unexpected_fault, Fault, INTERNAL_REASON,
};
use modwarden::handler::PipelineDoor;
use modwarden::manifest::ModuleRole;
use modwarden::monitor::{Monitor, DEFAULT_BASELINE_RUNS};
use modwarden::runtime::caps::seed_demo_hello_kv;
use modwarden::runtime::host_wasm::WasmModuleHost;
use modwarden::runtime::{Runtime, RuntimeConfig};
use modwarden::server::dispatch_libretto;
use modwarden::transport::{Request, MAX_BODY_BYTES};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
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
    let pipeline = Arc::new(PipelineHandle::new(handler));
    let monitor = Arc::new(Monitor::new(
        state_dir.path(),
        store,
        DEFAULT_BASELINE_RUNS,
    ));
    let host = Arc::new(WasmModuleHost {
        runtime,
        monitor,
        sink: Arc::new(MemorySink::new()),
    });
    let door = PipelineDoor {
        service: Arc::new(PipelineService { host, pipeline }),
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

    // Wrong body shapes are refused by the guest, never a 5xx
    for bad in [
        r#"{}"#,
        r#"{"name":1}"#,
        r#"{"name":{"a":"b"}}"#,
        r#"{"name":"joaco","x":1}"#,
    ] {
        let resp = dispatch_libretto(
            &libretto,
            Request {
                method: "POST".to_string(),
                path: "/hello".to_string(),
                body: bad.as_bytes().to_vec(),
            },
        );
        assert_eq!(resp.status, 400, "{bad}");
    }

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

type FakeFn = Arc<dyn Fn(&str) -> Result<String, Fault> + Send + Sync>;

#[derive(Default)]
struct FakeModuleHost {
    admitted: Mutex<HashMap<String, LoadedModule>>,
    quarantined: Mutex<HashSet<String>>,
}

impl FakeModuleHost {
    fn register_module(
        &self,
        dir_key: &str,
        name: &str,
        version: &str,
        role: ModuleRole,
        sha256: &str,
        logic: impl Fn(&str) -> Result<String, Fault> + Send + Sync + 'static,
    ) -> LoadedModule {
        let func: FakeFn = Arc::new(logic);
        let loaded = LoadedModule::new(name, version, role, sha256, Arc::new(func));
        self.admitted
            .lock()
            .unwrap()
            .insert(dir_key.to_string(), loaded.clone());
        loaded
    }

    fn mark_quarantined(&self, sha256: &str) {
        self.quarantined.lock().unwrap().insert(sha256.to_string());
    }
}

impl ModuleHost for FakeModuleHost {
    fn load_module(&self, dir: &Path) -> Result<LoadedModule, Fault> {
        let key = dir.to_string_lossy().to_string();
        self.admitted
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .ok_or_else(|| refuse_forbidden_module("no admission record"))
    }

    fn check_quarantined(&self, sha256: &str) -> bool {
        self.quarantined.lock().unwrap().contains(sha256)
    }

    fn run_module(
        &self,
        module: &LoadedModule,
        input: &str,
        _trigger: &str,
    ) -> Result<String, Fault> {
        let func = module
            .read_artifact::<FakeFn>()
            .ok_or_else(report_unexpected_fault)?;
        func(input)
    }
}

#[test]
fn pipeline_service_swaps_guards_and_replaces_handler_live_without_wasmtime() {
    let host = Arc::new(FakeModuleHost::default());
    let v1 = host.register_module(
        "mods/hello-v1",
        "hello",
        "0.1.0",
        ModuleRole::Handler,
        "sha-v1",
        |input| Ok(format!("v1:{input}")),
    );
    host.register_module(
        "mods/trim-guard",
        "trim-guard",
        "0.1.0",
        ModuleRole::Guard,
        "sha-guard",
        |input| Ok(input.trim().to_string()),
    );
    host.register_module(
        "mods/hello-v2",
        "hello",
        "0.2.0",
        ModuleRole::Handler,
        "sha-v2",
        |input| Ok(format!("v2:{}", input.trim())),
    );

    let service = PipelineService {
        host: host.clone(),
        pipeline: Arc::new(PipelineHandle::new(v1)),
    };

    assert_eq!(service.greet_hello_caller("  joaco  ").unwrap(), "v1:  joaco  ");

    let (ver_after_guard, attached) = service
        .attach_admitted_guard(Path::new("mods/trim-guard"))
        .unwrap();
    assert_eq!(ver_after_guard, 2);
    assert_eq!(attached, "trim-guard");
    assert_eq!(service.greet_hello_caller("  joaco  ").unwrap(), "v1:joaco");

    host.mark_quarantined("sha-guard");
    let (health_ver, active_guards) = service.read_active_health();
    assert_eq!(health_ver, 2);
    assert!(active_guards.is_empty());
    assert_eq!(service.greet_hello_caller("  joaco  ").unwrap(), "v1:  joaco  ");

    let (ver_after_replace, replaced) = service
        .replace_admitted_handler(Path::new("mods/hello-v2"))
        .unwrap();
    assert_eq!(ver_after_replace, 3);
    assert_eq!(replaced, "hello");

    let state = service.read_pipeline_state();
    assert_eq!(state.version, 3);
    assert_eq!(state.handler_version, "0.2.0");
    assert_eq!(state.handler_sha256, "sha-v2");
    assert!(state.guards.is_empty());
    assert_eq!(service.greet_hello_caller("  joaco  ").unwrap(), "v2:joaco");
}

#[test]
fn pipeline_service_refuses_wrong_roles_and_unadmitted_modules_through_provider() {
    let host = Arc::new(FakeModuleHost::default());
    let v1 = host.register_module(
        "mods/hello-v1",
        "hello",
        "0.1.0",
        ModuleRole::Handler,
        "sha-v1",
        |input| Ok(input.to_string()),
    );
    host.register_module(
        "mods/guard-1",
        "guard-1",
        "0.1.0",
        ModuleRole::Guard,
        "sha-g1",
        |input| Ok(input.to_string()),
    );

    let service = PipelineService {
        host,
        pipeline: Arc::new(PipelineHandle::new(v1)),
    };

    let unadmitted = service
        .replace_admitted_handler(Path::new("mods/missing"))
        .unwrap_err();
    assert_eq!(read_fault_status(&unadmitted), STATUS_FORBIDDEN);

    let handler_as_guard = service
        .attach_admitted_guard(Path::new("mods/hello-v1"))
        .unwrap_err();
    assert_eq!(read_fault_status(&handler_as_guard), STATUS_BAD_REQUEST);

    let guard_as_handler = service
        .replace_admitted_handler(Path::new("mods/guard-1"))
        .unwrap_err();
    assert_eq!(read_fault_status(&guard_as_handler), STATUS_BAD_REQUEST);
}

#[test]
fn canonical_body_collapses_duplicate_keys_and_sorts_them() {
    assert_eq!(
        canonicalize_object(r#"{"name":"a:b", "display_name":"x", "name":"joaco"}"#).unwrap(),
        r#"{"display_name":"x","name":"joaco"}"#
    );
    assert!(canonicalize_object("[1]").is_err());
}
