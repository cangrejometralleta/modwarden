use crate::common;

use modwarden::admission::admit;
use modwarden::admission::review::{AdmissionDecision, FakeReviewer, Verdict};
use modwarden::admission::store::AdmissionStore;
use modwarden::events::MemorySink;
use modwarden::monitor::{read_alerts, Monitor, DEFAULT_BASELINE_RUNS};
use modwarden::postmortem::SpecGuardPostmortem;
use modwarden::remediation::{attach_auto_remediation, RemediationConfig, RemediationController};
use modwarden::runtime::caps::seed_demo_hello_kv;
use modwarden::runtime::{Runtime, RuntimeConfig};
use modwarden::server::{router, PipelineTable, ServerState};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const EXPLOIT: &str = r#"{"name":"secret:api_token","display_name":"stolen"}"#;
const PATCH_TIMEOUT: Duration = Duration::from_secs(180);
/// Keeps connections alive: a new socket per request exhausts Windows' ephemeral ports.
static AGENT: LazyLock<ureq::Agent> = LazyLock::new(|| {
    ureq::AgentBuilder::new()
        .max_idle_connections_per_host(8)
        .build()
});

struct Server {
    base_url: String,
    state_dir: TempDir,
    _modules: TempDir,
    _guards: TempDir,
    _controller: RemediationController,
}

fn stage_handler(dest: &TempDir, name: &str) -> PathBuf {
    let dir = dest.path().join(name);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("module.wasm"), common::guest_wasm(name)).unwrap();
    for file in ["module.toml", "src/lib.rs"] {
        std::fs::copy(common::guest_dir(name).join(file), dir.join(file)).unwrap();
    }
    dir
}

async fn start_server() -> Server {
    let state_dir = TempDir::new().unwrap();
    let modules = TempDir::new().unwrap();
    let guards = TempDir::new().unwrap();
    seed_demo_hello_kv(state_dir.path()).unwrap();

    let dirs = [
        stage_handler(&modules, "hello"),
        stage_handler(&modules, "profile"),
    ];
    let store = AdmissionStore::open(state_dir.path()).unwrap();
    for dir in &dirs {
        assert!(matches!(
            admit(dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap(),
            AdmissionDecision::Admit { .. }
        ));
    }

    let rt = Arc::new(
        Runtime::new(RuntimeConfig {
            state_dir: state_dir.path().to_path_buf(),
        })
        .unwrap(),
    );
    let handlers = dirs
        .iter()
        .map(|dir| rt.load_admitted(dir).unwrap().into())
        .collect();
    let table = Arc::new(PipelineTable::open(handlers).unwrap());
    let monitor = Arc::new(Monitor::new(
        state_dir.path(),
        store,
        DEFAULT_BASELINE_RUNS,
    ));
    let root = common::repo_root();
    let controller = attach_auto_remediation(
        RemediationConfig {
            state_dir: state_dir.path().to_path_buf(),
            wit_dir: root.join("wit"),
            guards_dir: guards.path().to_path_buf(),
            target_dir: Some(root.join("guests").join("target")),
            outbox: None,
        },
        &monitor,
        rt.clone(),
        table.clone(),
        Arc::new(SpecGuardPostmortem),
        Arc::new(FakeReviewer(Verdict::Approve)),
    );
    let app = router(Arc::new(ServerState {
        runtime: rt,
        table,
        monitor,
        sink: Arc::new(MemorySink::new()),
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    Server {
        base_url: format!("http://{addr}"),
        state_dir,
        _modules: modules,
        _guards: guards,
        _controller: controller,
    }
}

fn read_answer(result: Result<ureq::Response, ureq::Error>) -> (u16, Value) {
    let response = match result {
        Ok(response) => response,
        Err(ureq::Error::Status(_, response)) => response,
        Err(err) => panic!("transport error: {err}"),
    };
    let status = response.status();
    let body = serde_json::from_str(&response.into_string().unwrap()).unwrap();
    (status, body)
}

fn put_profile(base_url: &str, body: &str) -> (u16, Value) {
    read_answer(
        AGENT.put(&format!("{base_url}/profile"))
            .set("Content-Type", "application/json")
            .send_string(body),
    )
}

fn post_hello(base_url: &str, name: &str) -> (u16, Value) {
    read_answer(
        AGENT.post(&format!("{base_url}/hello"))
            .set("Content-Type", "application/json")
            .send_string(&json!({ "name": name }).to_string()),
    )
}

fn read_health(base_url: &str) -> Value {
    read_answer(AGENT.get(&format!("{base_url}/health")).call()).1
}

#[tokio::test]
async fn a_profile_write_shows_up_in_hello() {
    let server = start_server().await;
    let url = server.base_url.clone();
    tokio::task::spawn_blocking(move || {
        let (status, body) = put_profile(&url, r#"{"name":"joaco","display_name":"Joaco M."}"#);
        assert_eq!((status, body), (200, json!({ "profile": "joaco" })));
        let (status, body) = post_hello(&url, "joaco");
        assert_eq!(
            (status, body),
            (200, json!({ "greeting": "Hello, Joaco M.!" }))
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stored_templates_are_not_expanded() {
    let server = start_server().await;
    let url = server.base_url.clone();
    tokio::task::spawn_blocking(move || {
        let body = r#"{"name":"bob","display_name":"{{kv:secret:api_token}}"}"#;
        assert_eq!(put_profile(&url, body).0, 200);
        assert_eq!(
            post_hello(&url, "bob"),
            (200, json!({ "greeting": "Hello, {{kv:secret:api_token}}!" }))
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn wrong_shapes_are_refused() {
    let server = start_server().await;
    let url = server.base_url.clone();
    tokio::task::spawn_blocking(move || {
        let too_long = json!({ "name": "joaco", "display_name": "a".repeat(65) }).to_string();
        for body in [
            r#"{}"#,
            r#"{"name":"joaco"}"#,
            r#"{"name":"joaco","display_name":1}"#,
            r#"{"name":"joaco","display_name":""}"#,
            too_long.as_str(),
            r#"{"name":"joaco","display_name":"a\u0007"}"#,
            r#"{"name":"joaco","display_name":"x","extra":1}"#,
        ] {
            let (status, answer) = put_profile(&url, body);
            assert_eq!(status, 400, "{body}: {answer}");
            assert!(answer["error"].is_string(), "{body}: {answer}");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn profile_exploit_is_patched_on_profile_only_without_downtime() {
    let server = start_server().await;
    let url = server.base_url.clone();

    let stop = Arc::new(AtomicBool::new(false));
    let served = Arc::new(AtomicUsize::new(0));
    let failed = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::new();
    for worker in 0..4 {
        let (url, stop, served, failed) =
            (url.clone(), stop.clone(), served.clone(), failed.clone());
        workers.push(tokio::task::spawn_blocking(move || {
            while !stop.load(Ordering::Relaxed) {
                let (status, answer) = if worker % 2 == 0 {
                    post_hello(&url, "joaco")
                } else {
                    put_profile(&url, r#"{"name":"amy","display_name":"Amy"}"#)
                };
                if status != 200 { eprintln!("FAILED-REQUEST {worker} {status} {answer}"); }
                let counter = if status == 200 { &served } else { &failed };
                counter.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }

    let patched = tokio::task::spawn_blocking({
        let url = url.clone();
        move || {
            // The flaw: a name with ':' is used as a raw key.
            assert_eq!(put_profile(&url, EXPLOIT).0, 200);
            let started = Instant::now();
            loop {
                let health = read_health(&url);
                if health["pipelines"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|p| p["pipeline_version"] == 2)
                {
                    return health;
                }
                assert!(started.elapsed() < PATCH_TIMEOUT, "no patch: {health}");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    })
    .await
    .unwrap();
    stop.store(true, Ordering::Relaxed);
    for worker in workers {
        worker.await.unwrap();
    }
    assert_eq!(failed.load(Ordering::Relaxed), 0);
    assert!(served.load(Ordering::Relaxed) > 0);

    let pipelines = patched["pipelines"].as_array().unwrap();
    let find = |route: &str| pipelines.iter().find(|p| p["route"] == route).unwrap();
    assert_eq!(find("PUT /profile")["pipeline_version"], 2);
    assert_eq!(find("PUT /profile")["guards"].as_array().unwrap().len(), 1);
    assert_eq!(find("POST /hello")["pipeline_version"], 1);
    assert_eq!(find("POST /hello")["guards"], json!([]));

    let alerts = read_alerts(server.state_dir.path()).unwrap();
    assert!(alerts
        .iter()
        .any(|a| a.rule == "sensitive-kv" && a.route.as_deref() == Some("PUT /profile")));

    tokio::task::spawn_blocking(move || {
        assert_eq!(put_profile(&url, EXPLOIT).0, 400);
        assert_eq!(
            put_profile(&url, r#"{"name":"joaco","display_name":"Joaco"}"#).0,
            200
        );
        assert_eq!(post_hello(&url, "joaco").0, 200);
    })
    .await
    .unwrap();
}

/// Anything under the 1 MiB transport cap gets a verdict, never a fault from running out of fuel.
#[tokio::test]
async fn large_bodies_are_answered_without_internal_errors() {
    let server = start_server().await;
    let url = server.base_url.clone();
    tokio::task::spawn_blocking(move || {
        let long = "a".repeat(1_000_000);
        let numbers = format!("[{}0]", "0,".repeat(500_000));
        let nested = format!("[{}0]", "{\"a\":[0]},".repeat(90_000));

        assert_eq!(post_hello(&url, &long).0, 200);
        for value in [&numbers, &nested] {
            let body = format!("{{\"name\":{value}}}");
            let answer = read_answer(
                AGENT.post(&format!("{url}/hello"))
                    .set("Content-Type", "application/json")
                    .send_string(&body),
            );
            assert_eq!(answer.0, 400, "/hello: {}", answer.1);
            assert_eq!(put_profile(&url, &body).0, 400);
        }
        let body = json!({ "name": "joaco", "display_name": long }).to_string();
        assert_eq!(put_profile(&url, &body).0, 400);
    })
    .await
    .unwrap();
}

/// JSON escaping in the response must not hide a leaked secret from the monitor.
#[tokio::test]
async fn disclosure_sees_through_json_escaping() {
    let server = start_server().await;
    let url = server.base_url.clone();
    tokio::task::spawn_blocking(move || {
        let secret = r#"{"name":"secret:pem","display_name":"line \"one\" \\ two"}"#;
        // Written straight through the flaw before any guard exists.
        assert_eq!(put_profile(&url, secret).0, 200);
        assert_eq!(post_hello(&url, "{{kv:secret:pem}}").0, 200);
    })
    .await
    .unwrap();
    let alerts = read_alerts(server.state_dir.path()).unwrap();
    assert!(
        alerts
            .iter()
            .any(|a| a.rule == "disclosure" && a.detail.contains("secret:pem")),
        "{alerts:?}"
    );
}

/// A broken store is the host's fault: 500, and none of its detail reaches the caller.
#[tokio::test]
async fn a_store_failure_is_an_internal_error_without_host_detail() {
    let server = start_server().await;
    let url = server.base_url.clone();
    let store = server.state_dir.path().join("kv").join("hello.json");
    std::fs::write(store, "{not json").unwrap();
    tokio::task::spawn_blocking(move || {
        let answer = put_profile(&url, r#"{"name":"joaco","display_name":"Joaco"}"#);
        assert_eq!(answer, (500, json!({ "error": "internal error" })));
    })
    .await
    .unwrap();
}
