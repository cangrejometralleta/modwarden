use crate::common;

use modwarden::admission::admit;
use modwarden::admission::review::{FakeReviewer, Verdict};
use modwarden::admission::store::AdmissionStore;
use modwarden::app::providers::{LoadedModule, ModuleHost};
use modwarden::app::service::PipelineService;
use modwarden::bundle::{write_bundle, Bundle, PatchInfo};
use modwarden::cases::{Expect, GuardCase};
use modwarden::events::MemorySink;
use modwarden::faults::Fault;
use modwarden::follow::{Follower, FollowerConfig};
use modwarden::manifest::{ModuleRole, RouteId};
use modwarden::monitor::{ActionRequired, Alert, Monitor, Severity, DEFAULT_BASELINE_RUNS};
use modwarden::postmortem::{PostmortemContext, PostmortemSynthesizer, SpecGuardPostmortem};
use modwarden::runtime::caps::seed_demo_hello_kv;
use modwarden::runtime::host_wasm::WasmModuleHost;
use modwarden::runtime::{Runtime, RuntimeConfig};
use modwarden::server::PipelineTable;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::TempDir;

const ATTACK: &str = r#"{"name":"{{kv:secret:api_token}}"}"#;
const VALID: &str = r#"{"name":"joaco"}"#;

struct Replica {
    follower: Follower,
    service: PipelineService,
    route: RouteId,
    handler_sha: String,
    /// Stands for the read-only checkout the sync job keeps.
    checkout: TempDir,
    _state: TempDir,
    _modules: TempDir,
}

impl Replica {
    fn start() -> Self {
        common::ensure_guests_built();
        let state = TempDir::new().unwrap();
        let modules = TempDir::new().unwrap();
        let checkout = TempDir::new().unwrap();
        seed_demo_hello_kv(state.path()).unwrap();

        let hello = modules.path().join("hello");
        std::fs::create_dir_all(hello.join("src")).unwrap();
        std::fs::write(hello.join("module.wasm"), common::guest_wasm("hello")).unwrap();
        for file in ["module.toml", "src/lib.rs"] {
            std::fs::copy(common::guest_dir("hello").join(file), hello.join(file)).unwrap();
        }
        let reviewer = Arc::new(FakeReviewer(Verdict::Approve));
        let store = AdmissionStore::open(state.path()).unwrap();
        admit(&hello, reviewer.as_ref(), &store, false).unwrap();

        let runtime = Arc::new(
            Runtime::new(RuntimeConfig {
                state_dir: state.path().to_path_buf(),
            })
            .unwrap(),
        );
        let handler: LoadedModule = runtime.load_admitted(&hello).unwrap().into();
        let route = handler.route.as_ref().unwrap().id();
        let handler_sha = handler.sha256.clone();
        let table = Arc::new(PipelineTable::open(vec![handler]).unwrap());
        let monitor = Arc::new(Monitor::new(state.path(), store, DEFAULT_BASELINE_RUNS));

        let root = common::repo_root();
        let follower = Follower::new(
            FollowerConfig {
                source_dir: checkout.path().to_path_buf(),
                state_dir: state.path().to_path_buf(),
                wit_dir: root.join("wit"),
                guards_dir: modules.path().join("guards"),
                target_dir: Some(root.join("guests").join("target")),
            },
            runtime.clone(),
            table.clone(),
            reviewer,
        );
        let service = PipelineService {
            host: Arc::new(WasmModuleHost {
                runtime,
                monitor,
                sink: Arc::new(MemorySink::new()),
            }),
            table,
        };
        Self {
            follower,
            service,
            route,
            handler_sha,
            checkout,
            _state: state,
            _modules: modules,
        }
    }

    fn publish(&self, bundle: &Bundle) -> PathBuf {
        write_bundle(&self.checkout.path().join("hotpatch"), bundle).unwrap()
    }

    fn reconcile(&mut self) {
        self.follower.reconcile().unwrap();
    }

    fn run(&self, input: &str) -> Result<String, Fault> {
        self.service.run_route(&self.route, input)
    }

    fn guard_count(&self) -> usize {
        let pipeline = self.service.table.find(&self.route).unwrap();
        pipeline.snapshot().guards.len()
    }

    fn version(&self) -> u64 {
        self.service
            .table
            .find(&self.route)
            .unwrap()
            .snapshot()
            .version
    }
}

/// The bundle the reference synthesizer would publish for the hello endpoint.
fn reference_bundle(handler_sha: &str) -> Bundle {
    let ctx = PostmortemContext {
        route: "POST /hello".parse().unwrap(),
        alert: Alert {
            id: uuid::Uuid::new_v4(),
            ts: chrono::Utc::now(),
            run_id: uuid::Uuid::new_v4(),
            module: "hello".to_string(),
            wasm_sha256: handler_sha.to_string(),
            severity: Severity::High,
            rule: "sensitive-kv".to_string(),
            detail: String::new(),
            trigger_input: Some(ATTACK.to_string()),
            action_required: ActionRequired::PostmortemRemediation,
            route: Some("POST /hello".to_string()),
        },
        events: Vec::new(),
        spec_markdown: String::new(),
        handler_source: String::new(),
        wit: String::new(),
        cases: Vec::new(),
        feedback: None,
    };
    let artifact = SpecGuardPostmortem.synthesize(&ctx).unwrap();
    Bundle {
        guard_name: artifact.guard_name,
        lib_rs: artifact.guard_lib_rs,
        manifest_toml: artifact.guard_manifest_toml,
        cases: vec![GuardCase {
            body: serde_json::from_str(ATTACK).unwrap(),
            expect: Expect::Refuse,
        }],
        report_md: artifact.report_markdown,
        patch: PatchInfo {
            route: "POST /hello".to_string(),
            handler_sha256: handler_sha.to_string(),
            rule: "sensitive-kv".to_string(),
            created_at: chrono::Utc::now(),
            replaces: None,
        },
    }
}

#[test]
fn a_published_guard_is_attached_once_and_detached_when_removed() {
    let mut replica = Replica::start();
    assert!(
        replica.run(ATTACK).is_ok(),
        "the flaw should be open before the patch"
    );
    let dir = replica.publish(&reference_bundle(&replica.handler_sha));

    replica.reconcile();
    replica.reconcile();

    assert_eq!(replica.guard_count(), 1);
    assert!(replica.run(ATTACK).is_err());
    assert!(replica.run(VALID).is_ok());

    std::fs::remove_dir_all(dir).unwrap();
    replica.reconcile();
    assert_eq!(replica.guard_count(), 0);
}

#[test]
fn a_missing_checkout_does_not_drop_protection() {
    let mut replica = Replica::start();
    replica.publish(&reference_bundle(&replica.handler_sha));
    replica.reconcile();

    std::fs::remove_dir_all(replica.checkout.path()).unwrap();
    replica.reconcile();

    assert_eq!(replica.guard_count(), 1);
}

#[test]
fn a_bundle_written_for_another_handler_is_ignored() {
    let mut replica = Replica::start();
    replica.publish(&reference_bundle("some-other-handler"));

    replica.reconcile();

    assert_eq!(replica.guard_count(), 0);
}

#[test]
fn a_guard_that_fails_its_cases_on_this_replica_is_never_attached() {
    let mut replica = Replica::start();
    let mut bundle = reference_bundle(&replica.handler_sha);
    bundle.cases.push(GuardCase {
        body: json!({"name": "mallory"}),
        expect: Expect::Refuse,
    });
    replica.publish(&bundle);

    replica.reconcile();

    assert_eq!(replica.guard_count(), 0);
    assert_eq!(replica.version(), 1);
}

#[test]
fn correcting_the_cases_of_a_refused_patch_gets_it_another_look() {
    let mut replica = Replica::start();
    let good = reference_bundle(&replica.handler_sha);
    let mut wrong = good.clone();
    wrong.cases.push(GuardCase {
        body: json!({"name": "mallory"}),
        expect: Expect::Refuse,
    });
    let dir = replica.publish(&wrong);
    replica.reconcile();
    assert_eq!(replica.guard_count(), 0);

    std::fs::write(
        dir.join("cases.json"),
        serde_json::to_string(&good.cases).unwrap(),
    )
    .unwrap();
    replica.reconcile();

    assert_eq!(replica.guard_count(), 1);
}

#[test]
fn a_bundle_that_replaces_another_swaps_the_guard() {
    let mut replica = Replica::start();
    let first = reference_bundle(&replica.handler_sha);
    replica.publish(&first);
    replica.reconcile();

    let mut better = first.clone();
    better.guard_name = "hello-input-guard-2".to_string();
    better.lib_rs = format!("// Improved by hand.\n{}", better.lib_rs);
    better.patch.replaces = Some(first.guard_name.clone());
    replica.publish(&better);
    replica.reconcile();
    replica.reconcile();

    assert_eq!(replica.guard_count(), 1);
    assert!(replica.run(ATTACK).is_err());
}

/// Admits everything and rewrites every body, like a guard that only misbehaves in production.
struct RewritingHost;

impl ModuleHost for RewritingHost {
    fn load_module(&self, _dir: &Path) -> Result<LoadedModule, Fault> {
        unreachable!("not used")
    }

    fn check_quarantined(&self, _sha256: &str) -> bool {
        false
    }

    fn run_module(
        &self,
        _module: &LoadedModule,
        _route: &RouteId,
        input: &str,
        _trigger: &str,
    ) -> Result<String, Fault> {
        Ok(format!("{input} "))
    }
}

#[test]
fn a_followed_guard_that_changes_the_request_refuses_it() {
    let replica = Replica::start();
    let guard = LoadedModule::new("g", "0.1.0", ModuleRole::Guard, "sha", Arc::new(()))
        .with_origin("origin", true);
    let pipeline = replica.service.table.find(&replica.route).unwrap();
    pipeline.prepend_guard(guard).unwrap();
    let service = PipelineService {
        host: Arc::new(RewritingHost),
        table: replica.service.table.clone(),
    };

    assert!(service.run_route(&replica.route, VALID).is_err());
}
