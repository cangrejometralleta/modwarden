use crate::common;

use modwarden::admission::admit;
use modwarden::admission::review::{AdmissionDecision, FakeReviewer, Verdict};
use modwarden::admission::store::AdmissionStore;
use modwarden::events::MemorySink;
use modwarden::monitor::{read_alerts, Monitor, DEFAULT_BASELINE_RUNS};
use modwarden::runtime::caps::seed_demo_hello_kv;
use modwarden::runtime::{Runtime, RuntimeConfig};
use modwarden::server::{router, PipelineTable, ServerState};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::TempDir;

struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn stage_built_guest(guest_name: &str, crate_name: &str, dest: &TempDir, dir_name: &str) -> PathBuf {
    let dir = dest.path().join(dir_name);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let wasm = common::guest_wasm(crate_name);
    std::fs::write(dir.join("module.wasm"), wasm).unwrap();
    std::fs::copy(
        common::guest_dir(guest_name).join("module.toml"),
        dir.join("module.toml"),
    )
    .unwrap();
    std::fs::copy(
        common::guest_dir(guest_name).join("src").join("lib.rs"),
        dir.join("src").join("lib.rs"),
    )
    .unwrap();
    dir
}

async fn start_test_server(
    state_dir: &TempDir,
    handler_dir: &Path,
) -> (String, Arc<ServerState>) {
    let rt = Arc::new(
        Runtime::new(RuntimeConfig {
            state_dir: state_dir.path().to_path_buf(),
        })
        .unwrap(),
    );
    let store = AdmissionStore::open(state_dir.path()).unwrap();
    let handler = rt.load_admitted(handler_dir).unwrap();
    let table = Arc::new(PipelineTable::open(vec![handler.into()]).unwrap());
    let monitor = Arc::new(Monitor::new(
        state_dir.path(),
        store,
        DEFAULT_BASELINE_RUNS,
    ));
    let sink = Arc::new(MemorySink::new());

    let state = Arc::new(ServerState {
        runtime: rt,
        table,
        monitor,
        sink,
    });
    let app = router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

#[tokio::test]
async fn serves_hello_and_exposes_vulnerability_before_guard() {
    let state_dir = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    seed_demo_hello_kv(state_dir.path()).unwrap();

    let hello_dir = stage_built_guest("hello", "hello", &mod_tmp, "hello");
    let store = AdmissionStore::open(state_dir.path()).unwrap();
    assert!(matches!(
        admit(&hello_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap(),
        AdmissionDecision::Admit { .. }
    ));

    let (base_url, _) = start_test_server(&state_dir, &hello_dir).await;

    let ok_resp: serde_json::Value = tokio::task::spawn_blocking({
        let url = format!("{base_url}/hello");
        move || {
            ureq::post(&url)
                .set("Content-Type", "application/json")
                .send_string(r#"{"name":"joaco"}"#)
                .unwrap()
                .into_string()
                .map(|s| serde_json::from_str(&s).unwrap())
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(ok_resp["greeting"], "Hello, Joaco!");

    let leak_resp: serde_json::Value = tokio::task::spawn_blocking({
        let url = format!("{base_url}/hello");
        move || {
            ureq::post(&url)
                .set("Content-Type", "application/json")
                .send_string(r#"{"name":"{{kv:secret:api_token}}"}"#)
                .unwrap()
                .into_string()
                .map(|s| serde_json::from_str(&s).unwrap())
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(leak_resp["greeting"], "Hello, mw_live_SECRET_DO_NOT_LEAK!");

    let alerts = read_alerts(state_dir.path()).unwrap();
    assert!(alerts.iter().any(|a| a.rule == "sensitive-kv"));
    let leaks: Vec<_> = alerts.iter().filter(|a| a.rule == "disclosure").collect();
    assert_eq!(leaks.len(), 1, "only the exploit request leaks");
    assert!(leaks[0].detail.contains("secret:api_token"));
    assert!(!leaks[0].detail.contains("SECRET_DO_NOT_LEAK"));
}

#[tokio::test]
async fn rejects_unadmitted_or_non_guard_on_admin_attach() {
    let state_dir = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();

    let hello_dir = stage_built_guest("hello", "hello", &mod_tmp, "hello");
    let unadmitted_guard = stage_built_guest("_template", "guard-template", &mod_tmp, "guard1");
    let store = AdmissionStore::open(state_dir.path()).unwrap();
    admit(&hello_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap();

    let (base_url, _) = start_test_server(&state_dir, &hello_dir).await;

    // 1. Unadmitted guard -> 403
    let status1 = tokio::task::spawn_blocking({
        let url = format!("{base_url}/admin/pipeline/guards");
        let body = serde_json::json!({ "module_dir": unadmitted_guard, "route": "POST /hello" }).to_string();
        move || {
            ureq::post(&url)
                .set("Content-Type", "application/json")
                .send_string(&body)
                .unwrap_err()
        }
    })
    .await
    .unwrap();
    assert!(matches!(status1, ureq::Error::Status(403, _)));

    // 2. Admitted handler (not role = "guard") -> 400
    let status2 = tokio::task::spawn_blocking({
        let url = format!("{base_url}/admin/pipeline/guards");
        let body = serde_json::json!({ "module_dir": hello_dir, "route": "POST /hello" }).to_string();
        move || {
            ureq::post(&url)
                .set("Content-Type", "application/json")
                .send_string(&body)
                .unwrap_err()
        }
    })
    .await
    .unwrap();
    assert!(matches!(status2, ureq::Error::Status(400, _)));
}

#[tokio::test]
async fn zero_downtime_under_concurrent_load_during_guard_hot_attach() {
    let state_dir = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    seed_demo_hello_kv(state_dir.path()).unwrap();

    let hello_dir = stage_built_guest("hello", "hello", &mod_tmp, "hello");
    let guard_dir = stage_built_guest("_template", "guard-template", &mod_tmp, "guard");
    let store = AdmissionStore::open(state_dir.path()).unwrap();
    admit(&hello_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap();
    admit(&guard_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap();

    let (base_url, _) = start_test_server(&state_dir, &hello_dir).await;

    let stop = Arc::new(AtomicBool::new(false));
    let _stop_guard = StopOnDrop(stop.clone());
    let ok_count = Arc::new(AtomicUsize::new(0));
    let err_count = Arc::new(AtomicUsize::new(0));

    let mut workers = Vec::new();
    for _ in 0..4 {
        let stop_c = stop.clone();
        let ok_c = ok_count.clone();
        let err_c = err_count.clone();
        let url = format!("{base_url}/hello");
        workers.push(tokio::task::spawn_blocking(move || {
            let agent = ureq::Agent::new();
            while !stop_c.load(Ordering::Relaxed) {
                match agent
                    .post(&url)
                    .set("Content-Type", "application/json")
                    .send_string(r#"{"name":"joaco"}"#)
                {
                    Ok(r) if r.status() == 200 => {
                        ok_c.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        err_c.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // Hot-attach guard mid-flight
    let attach_resp: serde_json::Value = tokio::task::spawn_blocking({
        let url = format!("{base_url}/admin/pipeline/guards");
        let body = serde_json::json!({ "module_dir": guard_dir, "route": "POST /hello" }).to_string();
        move || {
            let r = ureq::post(&url)
                .set("Content-Type", "application/json")
                .send_string(&body)
                .unwrap();
            serde_json::from_str(&r.into_string().unwrap()).unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(attach_resp["pipeline_version"], 2);
    assert_eq!(attach_resp["attached"], "guard-template");

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    stop.store(true, Ordering::Relaxed);
    for w in workers {
        w.await.unwrap();
    }

    assert!(ok_count.load(Ordering::Relaxed) >= 8);
    assert_eq!(err_count.load(Ordering::Relaxed), 0);

    let health: serde_json::Value = tokio::task::spawn_blocking({
        let url = format!("{base_url}/health");
        move || serde_json::from_str(&ureq::get(&url).call().unwrap().into_string().unwrap()).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(health["pipelines"][0]["pipeline_version"], 2);
    assert_eq!(health["pipelines"][0]["guards"], serde_json::json!(["guard-template"]));
}

#[tokio::test]
async fn malformed_json_and_array_root_return_400_json_error() {
    let state_dir = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    seed_demo_hello_kv(state_dir.path()).unwrap();

    let hello_dir = stage_built_guest("hello", "hello", &mod_tmp, "hello");
    let store = AdmissionStore::open(state_dir.path()).unwrap();
    admit(&hello_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap();

    let (base_url, _) = start_test_server(&state_dir, &hello_dir).await;

    for raw in ["", "{", "null", "[\"joaco\"]", "{}", "{\"name\": 123}"] {
        let url = format!("{base_url}/hello");
        let payload = raw.to_string();
        let (status, body) = tokio::task::spawn_blocking(move || {
            match ureq::post(&url)
                .set("Content-Type", "application/json")
                .send_string(&payload)
            {
                Ok(r) => (r.status(), r.into_string().unwrap()),
                Err(ureq::Error::Status(s, r)) => (s, r.into_string().unwrap()),
                Err(e) => panic!("unexpected error: {e}"),
            }
        })
        .await
        .unwrap();
        assert_eq!(status, 400, "expected 400 for {raw:?}, got {status}: {body}");
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(parsed.get("error").and_then(|v| v.as_str()).is_some());
    }
}

#[tokio::test]
async fn unknown_fields_are_rejected_and_responses_include_nosniff_header() {
    let state_dir = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    seed_demo_hello_kv(state_dir.path()).unwrap();

    let hello_dir = stage_built_guest("hello", "hello", &mod_tmp, "hello");
    let store = AdmissionStore::open(state_dir.path()).unwrap();
    admit(&hello_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap();

    let (base_url, _) = start_test_server(&state_dir, &hello_dir).await;

    // 1. Happy GET /health includes X-Content-Type-Options: nosniff
    let health_nosniff = tokio::task::spawn_blocking({
        let url = format!("{base_url}/health");
        move || {
            let resp = ureq::get(&url).call().unwrap();
            resp.header("x-content-type-options").map(str::to_string)
        }
    })
    .await
    .unwrap();
    assert_eq!(health_nosniff.as_deref(), Some("nosniff"));

    // 2. Extra field on POST /hello -> 400 FailureView + nosniff
    let (hello_status, hello_nosniff, hello_body) = tokio::task::spawn_blocking({
        let url = format!("{base_url}/hello");
        move || match ureq::post(&url)
            .set("Content-Type", "application/json")
            .send_string(r#"{"name":"joaco","unexpected":1}"#)
        {
            Ok(r) => (
                r.status(),
                r.header("x-content-type-options").map(str::to_string),
                r.into_string().unwrap(),
            ),
            Err(ureq::Error::Status(s, r)) => (
                s,
                r.header("x-content-type-options").map(str::to_string),
                r.into_string().unwrap(),
            ),
            Err(e) => panic!("unexpected transport error: {e}"),
        }
    })
    .await
    .unwrap();
    assert_eq!(hello_status, 400);
    assert_eq!(hello_nosniff.as_deref(), Some("nosniff"));
    assert!(hello_body.contains("unknown field"));

    // 3. Extra field on POST /admin/pipeline/guards -> 400 FailureView mentioning unknown field
    let (admin_status, admin_body) = tokio::task::spawn_blocking({
        let url = format!("{base_url}/admin/pipeline/guards");
        let payload = serde_json::json!({
            "module_dir": hello_dir, "route": "POST /hello",
            "extra": true
        })
        .to_string();
        move || match ureq::post(&url)
            .set("Content-Type", "application/json")
            .send_string(&payload)
        {
            Ok(r) => (r.status(), r.into_string().unwrap()),
            Err(ureq::Error::Status(s, r)) => (s, r.into_string().unwrap()),
            Err(e) => panic!("unexpected transport error: {e}"),
        }
    })
    .await
    .unwrap();
    assert_eq!(admin_status, 400);
    assert!(admin_body.contains("unknown field"));
}

#[tokio::test]
async fn zero_downtime_hot_replaces_handler_and_clears_patch_guards() {
    let state_dir = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    seed_demo_hello_kv(state_dir.path()).unwrap();

    let hello_v1 = stage_built_guest("hello", "hello", &mod_tmp, "hello_v1");
    let guard_dir = stage_built_guest("_template", "guard-template", &mod_tmp, "guard");
    let unadmitted_handler =
        stage_built_guest("fetcher", "fetcher", &mod_tmp, "unadmitted_fetcher");

    let hello_v2 = stage_built_guest("hello", "hello", &mod_tmp, "hello_v2");
    let mut v2_wasm = std::fs::read(hello_v2.join("module.wasm")).unwrap();
    v2_wasm.extend_from_slice(&[0x00, 0x03, 0x02, b'v', b'2']);
    std::fs::write(hello_v2.join("module.wasm"), v2_wasm).unwrap();
    let v2_manifest = std::fs::read_to_string(hello_v2.join("module.toml"))
        .unwrap()
        .replace("version = \"0.1.0\"", "version = \"0.2.0\"");
    std::fs::write(hello_v2.join("module.toml"), v2_manifest).unwrap();

    let store = AdmissionStore::open(state_dir.path()).unwrap();
    admit(&hello_v1, &FakeReviewer(Verdict::Approve), &store, false).unwrap();
    admit(&guard_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap();
    admit(&hello_v2, &FakeReviewer(Verdict::Approve), &store, false).unwrap();

    let (base_url, _) = start_test_server(&state_dir, &hello_v1).await;

    // 1. Unadmitted handler -> 403, admitted guard -> 400
    let unadm_err = tokio::task::spawn_blocking({
        let url = format!("{base_url}/admin/pipeline/handler");
        let body = serde_json::json!({ "module_dir": unadmitted_handler }).to_string();
        move || {
            ureq::put(&url)
                .set("Content-Type", "application/json")
                .send_string(&body)
                .unwrap_err()
        }
    })
    .await
    .unwrap();
    assert!(matches!(unadm_err, ureq::Error::Status(403, _)));

    let role_err = tokio::task::spawn_blocking({
        let url = format!("{base_url}/admin/pipeline/handler");
        let body = serde_json::json!({ "module_dir": guard_dir }).to_string();
        move || {
            ureq::put(&url)
                .set("Content-Type", "application/json")
                .send_string(&body)
                .unwrap_err()
        }
    })
    .await
    .unwrap();
    assert!(matches!(role_err, ureq::Error::Status(400, _)));

    // 2. Attach patch guard on v1 (pipeline_version = 2)
    let attach_resp: serde_json::Value = tokio::task::spawn_blocking({
        let url = format!("{base_url}/admin/pipeline/guards");
        let body = serde_json::json!({ "module_dir": guard_dir, "route": "POST /hello" }).to_string();
        move || {
            ureq::post(&url)
                .set("Content-Type", "application/json")
                .send_string(&body)
                .unwrap()
                .into_string()
                .map(|s| serde_json::from_str(&s).unwrap())
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(attach_resp["pipeline_version"], 2);

    // 3. Concurrent HTTP traffic while PUT /admin/pipeline/handler swaps v1 -> v2
    let stop = Arc::new(AtomicBool::new(false));
    let _stop_guard = StopOnDrop(stop.clone());
    let ok_count = Arc::new(AtomicUsize::new(0));
    let err_count = Arc::new(AtomicUsize::new(0));

    let mut workers = Vec::new();
    for _ in 0..4 {
        let stop_c = stop.clone();
        let ok_c = ok_count.clone();
        let err_c = err_count.clone();
        let url = format!("{base_url}/hello");
        workers.push(tokio::task::spawn_blocking(move || {
            let agent = ureq::Agent::new();
            while !stop_c.load(Ordering::Relaxed) {
                match agent
                    .post(&url)
                    .set("Content-Type", "application/json")
                    .send_string(r#"{"name":"joaco"}"#)
                {
                    Ok(r) if r.status() == 200 => {
                        ok_c.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        err_c.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }

    while ok_count.load(Ordering::Relaxed) < 10 {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let replace_resp: serde_json::Value = tokio::task::spawn_blocking({
        let url = format!("{base_url}/admin/pipeline/handler");
        let body = serde_json::json!({ "module_dir": hello_v2 }).to_string();
        move || {
            ureq::put(&url)
                .set("Content-Type", "application/json")
                .send_string(&body)
                .unwrap()
                .into_string()
                .map(|s| serde_json::from_str(&s).unwrap())
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(replace_resp["pipeline_version"], 3);
    assert_eq!(replace_resp["replaced"], "hello");

    let before_stop = ok_count.load(Ordering::Relaxed);
    while ok_count.load(Ordering::Relaxed) < before_stop + 10 {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    stop.store(true, Ordering::Relaxed);
    for w in workers {
        w.await.unwrap();
    }

    assert_eq!(
        err_count.load(Ordering::Relaxed),
        0,
        "zero dropped requests during live handler replacement"
    );

    let state_resp: serde_json::Value = tokio::task::spawn_blocking({
        let url = format!("{base_url}/admin/pipeline");
        move || {
            ureq::get(&url)
                .call()
                .unwrap()
                .into_string()
                .map(|s| serde_json::from_str(&s).unwrap())
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(state_resp["pipelines"][0]["pipeline_version"], 3);
    assert_eq!(state_resp["pipelines"][0]["handler"]["version"], "0.2.0");
    assert_eq!(state_resp["pipelines"][0]["guards"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn attach_refuses_malformed_and_unserved_routes() {
    let state_dir = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let hello_dir = stage_built_guest("hello", "hello", &mod_tmp, "hello");
    let guard_dir = stage_built_guest("_template", "guard-template", &mod_tmp, "guard");
    let store = AdmissionStore::open(state_dir.path()).unwrap();
    admit(&hello_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap();
    admit(&guard_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap();
    let (base_url, _) = start_test_server(&state_dir, &hello_dir).await;

    tokio::task::spawn_blocking(move || {
        for (route, expected) in [("put /profile", 400), ("/profile", 400), ("PUT /nope", 404)] {
            let body = serde_json::json!({ "module_dir": guard_dir, "route": route }).to_string();
            let err = ureq::post(&format!("{base_url}/admin/pipeline/guards"))
                .set("Content-Type", "application/json")
                .send_string(&body)
                .unwrap_err();
            assert!(
                matches!(err, ureq::Error::Status(code, _) if code == expected),
                "{route}: {err}"
            );
            let health = ureq::get(&format!("{base_url}/health"))
                .call()
                .unwrap()
                .into_string()
                .unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&health).unwrap()["pipelines"],
                serde_json::json!([{"route": "POST /hello", "pipeline_version": 1, "guards": []}])
            );
        }
    })
    .await
    .unwrap();
}

/// Accepting it would leave the route unpatchable until the next restart.
#[tokio::test]
async fn replacement_with_a_missing_spec_is_refused() {
    let state_dir = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let hello_dir = stage_built_guest("hello", "hello", &mod_tmp, "hello");
    let store = AdmissionStore::open(state_dir.path()).unwrap();
    admit(&hello_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap();
    let (base_url, _) = start_test_server(&state_dir, &hello_dir).await;

    let next = stage_built_guest("hello", "hello", &mod_tmp, "hello_next");
    let manifest = std::fs::read_to_string(next.join("module.toml"))
        .unwrap()
        .replace("docs/hello-spec.md", "docs/no-such-spec.md");
    std::fs::write(next.join("module.toml"), manifest).unwrap();
    admit(&next, &FakeReviewer(Verdict::Approve), &store, false).unwrap();

    tokio::task::spawn_blocking(move || {
        let body = serde_json::json!({ "module_dir": next }).to_string();
        let err = ureq::put(&format!("{base_url}/admin/pipeline/handler"))
            .set("Content-Type", "application/json")
            .send_string(&body)
            .unwrap_err();
        let ureq::Error::Status(400, response) = err else {
            panic!("expected 400, got {err}");
        };
        assert!(response.into_string().unwrap().contains("docs/no-such-spec.md"));
        let health = ureq::get(&format!("{base_url}/health"))
            .call()
            .unwrap()
            .into_string()
            .unwrap();
        assert!(health.contains("\"pipeline_version\":1"), "{health}");
    })
    .await
    .unwrap();
}
