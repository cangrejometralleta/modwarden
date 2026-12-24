use crate::common;

use modwarden::admission::admit;
use modwarden::admission::review::{FakeReviewer, Verdict};
use modwarden::admission::store::AdmissionStore;
use modwarden::bundle::{list_bundle_dirs, read_bundle};
use modwarden::events::MemorySink;
use modwarden::hash::sha256_hex;
use modwarden::monitor::{Monitor, DEFAULT_BASELINE_RUNS};
use modwarden::postmortem::{
    MaliciousPostmortem, PostmortemArtifact, PostmortemContext, PostmortemSynthesizer,
    SpecGuardPostmortem,
};
use modwarden::remediation::{attach_auto_remediation, RemediationConfig, RemediationController};
use modwarden::runtime::caps::seed_demo_hello_kv;
use modwarden::runtime::{Runtime, RuntimeConfig};
use modwarden::server::{router, PipelineTable, ServerState};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;

struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

struct CountingSynthesizer<S> {
    inner: S,
    calls: AtomicUsize,
}

impl<S: PostmortemSynthesizer> CountingSynthesizer<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl<S: PostmortemSynthesizer> PostmortemSynthesizer for CountingSynthesizer<S> {
    fn synthesize(&self, ctx: &PostmortemContext) -> anyhow::Result<PostmortemArtifact> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.synthesize(ctx)
    }
}

fn stage_hello(dest: &TempDir) -> PathBuf {
    let dir = dest.path().join("hello");
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("module.wasm"), common::guest_wasm("hello")).unwrap();
    std::fs::copy(
        common::guest_dir("hello").join("module.toml"),
        dir.join("module.toml"),
    )
    .unwrap();
    std::fs::copy(
        common::guest_dir("hello").join("src").join("lib.rs"),
        dir.join("src").join("lib.rs"),
    )
    .unwrap();
    dir
}

async fn start_auto_server(
    state_dir: &TempDir,
    guards_dir: &TempDir,
    handler_dir: &Path,
    synthesizer: Arc<dyn PostmortemSynthesizer>,
) -> (String, RemediationController) {
    start_publishing_server(state_dir, guards_dir, handler_dir, synthesizer, None).await
}

async fn start_publishing_server(
    state_dir: &TempDir,
    guards_dir: &TempDir,
    handler_dir: &Path,
    synthesizer: Arc<dyn PostmortemSynthesizer>,
    outbox: Option<PathBuf>,
) -> (String, RemediationController) {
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

    let root = common::repo_root();
    let controller = attach_auto_remediation(
        RemediationConfig {
            state_dir: state_dir.path().to_path_buf(),
            wit_dir: root.join("wit"),
            guards_dir: guards_dir.path().to_path_buf(),
            target_dir: Some(root.join("guests").join("target")),
            outbox,
        },
        &monitor,
        rt.clone(),
        table.clone(),
        synthesizer,
        Arc::new(FakeReviewer(Verdict::Approve)),
    );

    let state = Arc::new(ServerState {
        runtime: rt,
        table,
        monitor,
        sink: Arc::new(MemorySink::new()),
    });
    let app = router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (format!("http://{addr}"), controller)
}

#[tokio::test]
async fn exploit_storm_coalesces_to_single_postmortem_and_auto_patches_zero_downtime() {
    let state_dir = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let guards_tmp = TempDir::new().unwrap();
    seed_demo_hello_kv(state_dir.path()).unwrap();

    let hello_dir = stage_hello(&mod_tmp);
    let store = AdmissionStore::open(state_dir.path()).unwrap();
    admit(&hello_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap();

    let counting_synth = Arc::new(CountingSynthesizer::new(SpecGuardPostmortem));
    let (base_url, _controller) =
        start_auto_server(&state_dir, &guards_tmp, &hello_dir, counting_synth.clone()).await;

    // 1. Start continuous valid background load
    let stop = Arc::new(AtomicBool::new(false));
    let _stop_guard = StopOnDrop(stop.clone());
    let ok_count = Arc::new(AtomicUsize::new(0));
    let err_count = Arc::new(AtomicUsize::new(0));
    let mut load_workers = Vec::new();
    for _ in 0..3 {
        let stop_c = stop.clone();
        let ok_c = ok_count.clone();
        let err_c = err_count.clone();
        let url = format!("{base_url}/hello");
        load_workers.push(tokio::task::spawn_blocking(move || {
            let agent = ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(5))
                .build();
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
                std::thread::sleep(Duration::from_millis(5));
            }
        }));
    }

    // 2. Fire 20 concurrent exploit requests — zero manual CLI/admin calls!
    let mut exploit_tasks = Vec::new();
    for _ in 0..20 {
        let url = format!("{base_url}/hello");
        exploit_tasks.push(tokio::task::spawn_blocking(move || {
            let _ = ureq::post(&url)
                .set("Content-Type", "application/json")
                .send_string(r#"{"name":"{{kv:secret:api_token}}"}"#);
        }));
    }
    for t in exploit_tasks {
        t.await.unwrap();
    }

    // 3. Wait until background event worker attaches the guard (pipeline_version == 2)
    let mut patched = false;
    for _ in 0..240 {
        let health: serde_json::Value = tokio::task::spawn_blocking({
            let url = format!("{base_url}/health");
            move || {
                serde_json::from_str(&ureq::get(&url).call().unwrap().into_string().unwrap())
                    .unwrap()
            }
        })
        .await
        .unwrap();
        if health["pipelines"][0]["pipeline_version"] == 2 {
            patched = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(patched, "expected auto-remediation to advance pipeline_version to 2");

    // 4. Fire 5 more exploit requests AFTER patch -> all blocked with 400, still only 1 synthesis!
    for _ in 0..5 {
        let err = tokio::task::spawn_blocking({
            let url = format!("{base_url}/hello");
            move || {
                ureq::post(&url)
                    .set("Content-Type", "application/json")
                    .send_string(r#"{"name":"{{kv:secret:api_token}}"}"#)
                    .unwrap_err()
            }
        })
        .await
        .unwrap();
        assert!(matches!(err, ureq::Error::Status(400, _)));
    }

    assert_eq!(
        counting_synth.call_count(),
        1,
        "20 concurrent exploits must coalesce to exactly 1 postmortem synthesis"
    );

    stop.store(true, Ordering::Relaxed);
    for w in load_workers {
        w.await.unwrap();
    }
    assert!(ok_count.load(Ordering::Relaxed) >= 6);
    assert_eq!(err_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn rejected_auto_postmortem_does_not_loop_per_request() {
    let state_dir = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let guards_tmp = TempDir::new().unwrap();
    seed_demo_hello_kv(state_dir.path()).unwrap();

    let hello_dir = stage_hello(&mod_tmp);
    let store = AdmissionStore::open(state_dir.path()).unwrap();
    admit(&hello_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap();

    let counting_malicious = Arc::new(CountingSynthesizer::new(MaliciousPostmortem));
    let (base_url, controller) = start_auto_server(
        &state_dir,
        &guards_tmp,
        &hello_dir,
        counting_malicious.clone(),
    )
    .await;

    for _ in 0..10 {
        let url = format!("{base_url}/hello");
        tokio::task::spawn_blocking(move || {
            let _ = ureq::post(&url)
                .set("Content-Type", "application/json")
                .send_string(r#"{"name":"{{kv:secret:api_token}}"}"#);
        })
        .await
        .unwrap();
    }

    drop(controller);
    assert_eq!(
        counting_malicious.call_count(),
        modwarden::postmortem::SYNTHESIS_ATTEMPTS,
        "rejected postmortem for (rule, version) must not re-invoke LLM per request"
    );
}

struct RecordingSynthesizer {
    sources: Mutex<Vec<String>>,
}

impl PostmortemSynthesizer for RecordingSynthesizer {
    fn synthesize(&self, ctx: &PostmortemContext) -> anyhow::Result<PostmortemArtifact> {
        self.sources.lock().unwrap().push(ctx.handler_source.clone());
        SpecGuardPostmortem.synthesize(ctx)
    }
}

#[tokio::test]
async fn remediation_reads_the_source_of_the_replaced_handler() {
    let state_dir = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let guards_tmp = TempDir::new().unwrap();
    seed_demo_hello_kv(state_dir.path()).unwrap();

    let hello_v1 = stage_hello(&mod_tmp);
    let v2_tmp = TempDir::new().unwrap();
    let hello_v2 = stage_hello(&v2_tmp);
    let mut wasm = std::fs::read(hello_v2.join("module.wasm")).unwrap();
    wasm.extend_from_slice(&[0x00, 0x03, 0x02, b'v', b'2']);
    std::fs::write(hello_v2.join("module.wasm"), wasm).unwrap();
    let lib = hello_v2.join("src").join("lib.rs");
    let source = std::fs::read_to_string(&lib).unwrap();
    std::fs::write(&lib, format!("// v2-source\n{source}")).unwrap();

    let store = AdmissionStore::open(state_dir.path()).unwrap();
    admit(&hello_v1, &FakeReviewer(Verdict::Approve), &store, false).unwrap();
    admit(&hello_v2, &FakeReviewer(Verdict::Approve), &store, false).unwrap();

    let recording = Arc::new(RecordingSynthesizer {
        sources: Mutex::new(Vec::new()),
    });
    let (base_url, controller) =
        start_auto_server(&state_dir, &guards_tmp, &hello_v1, recording.clone()).await;

    tokio::task::spawn_blocking(move || {
        ureq::put(&format!("{base_url}/admin/pipeline/handler"))
            .set("Content-Type", "application/json")
            .send_string(&serde_json::json!({ "module_dir": hello_v2 }).to_string())
            .unwrap();
        ureq::post(&format!("{base_url}/hello"))
            .set("Content-Type", "application/json")
            .send_string(r#"{"name":"{{kv:secret:api_token}}"}"#)
            .unwrap();
    })
    .await
    .unwrap();

    drop(controller);
    let sources = recording.sources.lock().unwrap();
    assert_eq!(sources.len(), 1);
    assert!(sources[0].starts_with("// v2-source"));
}

/// Swaps the handler while its guard is being synthesized, as a slow LLM allows.
struct ReplacingSynthesizer {
    swap: std::sync::OnceLock<(String, PathBuf)>,
}

impl PostmortemSynthesizer for ReplacingSynthesizer {
    fn synthesize(&self, ctx: &PostmortemContext) -> anyhow::Result<PostmortemArtifact> {
        let (base_url, module_dir) = self.swap.get().expect("swap target");
        ureq::put(&format!("{base_url}/admin/pipeline/handler"))
            .set("Content-Type", "application/json")
            .send_string(&serde_json::json!({ "module_dir": module_dir }).to_string())?;
        SpecGuardPostmortem.synthesize(ctx)
    }
}

#[tokio::test]
async fn a_guard_for_a_replaced_handler_is_not_attached() {
    let state_dir = TempDir::new().unwrap();
    let mod_tmp = TempDir::new().unwrap();
    let guards_tmp = TempDir::new().unwrap();
    seed_demo_hello_kv(state_dir.path()).unwrap();

    let hello_dir = stage_hello(&mod_tmp);
    let store = AdmissionStore::open(state_dir.path()).unwrap();
    admit(&hello_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap();

    let synthesizer = Arc::new(ReplacingSynthesizer {
        swap: std::sync::OnceLock::new(),
    });
    let (base_url, controller) =
        start_auto_server(&state_dir, &guards_tmp, &hello_dir, synthesizer.clone()).await;
    synthesizer
        .swap
        .set((base_url.clone(), hello_dir.clone()))
        .unwrap();

    tokio::task::spawn_blocking(move || {
        ureq::post(&format!("{base_url}/hello"))
            .set("Content-Type", "application/json")
            .send_string(r#"{"name":"{{kv:secret:api_token}}"}"#)
            .unwrap();
        // Dropping the controller waits for the queued incident to finish.
        drop(controller);
        let health = ureq::get(&format!("{base_url}/health"))
            .call()
            .unwrap()
            .into_string()
            .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&health).unwrap()["pipelines"],
            serde_json::json!([{"route": "POST /hello", "pipeline_version": 2, "guards": []}])
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn only_an_attached_guard_reaches_the_outbox() {
    for (synthesizer, expected) in [
        (Arc::new(SpecGuardPostmortem) as Arc<dyn PostmortemSynthesizer>, 1),
        (Arc::new(MaliciousPostmortem), 0),
    ] {
        let state_dir = TempDir::new().unwrap();
        let mod_tmp = TempDir::new().unwrap();
        let guards_tmp = TempDir::new().unwrap();
        let outbox = TempDir::new().unwrap();
        seed_demo_hello_kv(state_dir.path()).unwrap();
        let hello_dir = stage_hello(&mod_tmp);
        let store = AdmissionStore::open(state_dir.path()).unwrap();
        admit(&hello_dir, &FakeReviewer(Verdict::Approve), &store, false).unwrap();

        let (base_url, controller) = start_publishing_server(
            &state_dir,
            &guards_tmp,
            &hello_dir,
            synthesizer,
            Some(outbox.path().to_path_buf()),
        )
        .await;
        let url = format!("{base_url}/hello");
        tokio::task::spawn_blocking(move || {
            let _ = ureq::post(&url)
                .set("Content-Type", "application/json")
                .send_string(r#"{"name":"{{kv:secret:api_token}}"}"#);
        })
        .await
        .unwrap();
        // Waits for the worker to finish the incident.
        tokio::task::spawn_blocking(move || drop(controller))
            .await
            .unwrap();

        let bundles = list_bundle_dirs(outbox.path()).unwrap();
        assert_eq!(bundles.len(), expected);
        for dir in bundles {
            let bundle = read_bundle(&dir).unwrap();
            let handler_wasm = std::fs::read(hello_dir.join("module.wasm")).unwrap();
            assert_eq!(bundle.patch.route, "POST /hello");
            assert_eq!(bundle.patch.handler_sha256, sha256_hex(&handler_wasm));
            assert!(bundle.cases.len() >= 2);
        }
    }
}
