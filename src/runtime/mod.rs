pub mod caps;
pub mod host_wasm;

use crate::admission::store::AdmissionStore;
use crate::events::{
    CallDecision, Cap, Event, EventKind, EventSink, SensitiveRead, TrapReason,
};
use crate::hash::sha256_hex;
use crate::manifest::Manifest;
use chrono::Utc;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use thiserror::Error;
use uuid::Uuid;
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Config, Engine, ResourceLimiter, Store, Trap};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

wasmtime::component::bindgen!({
    path: "wit",
    world: "module",
});

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub state_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct RunOutcome {
    pub run_id: Uuid,
    pub result: Result<String, RunError>,
    /// Values of sensitive KV keys read during the run; in memory only, never serialized.
    pub sensitive_reads: Vec<SensitiveRead>,
}

#[derive(Debug, Error, Clone)]
pub enum RunError {
    #[error("module not admitted: {0}")]
    NotAdmitted(String),
    #[error("failed to load module: {0}")]
    Load(String),
    #[error("module trapped: {0:?}")]
    Trap(TrapReason),
    #[error("guest returned error: {0}")]
    Guest(String),
}

pub struct PreparedModule {
    pub manifest: Manifest,
    pub wasm_sha256: String,
    pub component: Component,
    /// Directory the module was admitted from; empty for modules compiled from bytes.
    pub source_dir: PathBuf,
    module_pre: ModulePre<HostState>,
}

pub struct Runtime {
    engine: Engine,
    linker: Linker<HostState>,
    state_dir: PathBuf,
    store: AdmissionStore,
    stop_ticker: Arc<AtomicBool>,
    ticker_handle: Option<JoinHandle<()>>,
}

struct HostLimiter {
    max_bytes: usize,
    mem_denied: bool,
    peak_bytes: usize,
}

impl ResourceLimiter for HostLimiter {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.max_bytes {
            self.mem_denied = true;
            Ok(false)
        } else {
            self.peak_bytes = self.peak_bytes.max(desired);
            Ok(true)
        }
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        Ok(desired <= 10_000)
    }
}

pub(crate) struct HostState {
    pub(crate) manifest: Manifest,
    pub(crate) sink: Arc<dyn EventSink>,
    pub(crate) run_id: Uuid,
    #[allow(dead_code)]
    pub(crate) state_dir: PathBuf,
    wasi: WasiCtx,
    table: ResourceTable,
    limiter: HostLimiter,
    pub(crate) sensitive_reads: Vec<SensitiveRead>,
}

impl HostState {
    pub(crate) fn emit_cap(&self, cap: Cap, target: impl Into<String>, decision: CallDecision) {
        self.sink.emit(Event {
            ts: Utc::now(),
            module: self.manifest.name.clone(),
            run_id: self.run_id,
            kind: EventKind::CapCall {
                cap,
                target: target.into(),
                decision,
            },
        });
    }
}

impl WasiView for HostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl Runtime {
    pub fn new(cfg: RuntimeConfig) -> anyhow::Result<Self> {
        let mut config = Config::new();
        config.wasm_component_model(true);
        config.consume_fuel(true);
        config.epoch_interruption(true);

        let engine = Engine::new(&config)?;
        let linker = build_host_linker(&engine)?;
        let stop_ticker = Arc::new(AtomicBool::new(false));
        let engine_clone = engine.clone();
        let stop_clone = stop_ticker.clone();

        let ticker_handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(10));
                engine_clone.increment_epoch();
            }
        });

        let store = AdmissionStore::open(&cfg.state_dir)?;

        Ok(Self {
            engine,
            linker,
            state_dir: cfg.state_dir,
            store,
            stop_ticker,
            ticker_handle: Some(ticker_handle),
        })
    }

    pub fn compile(
        &self,
        wasm: &[u8],
        manifest: Manifest,
        wasm_sha256: String,
    ) -> anyhow::Result<Arc<PreparedModule>> {
        self.compile_from(PathBuf::new(), wasm, manifest, wasm_sha256)
    }

    fn compile_from(
        &self,
        source_dir: PathBuf,
        wasm: &[u8],
        manifest: Manifest,
        wasm_sha256: String,
    ) -> anyhow::Result<Arc<PreparedModule>> {
        let component = Component::from_binary(&self.engine, wasm)?;
        let module_pre = prepare_module_pre(&self.linker, &component)?;
        Ok(Arc::new(PreparedModule {
            manifest,
            wasm_sha256,
            component,
            source_dir,
            module_pre,
        }))
    }

    pub fn execute(
        &self,
        wasm: &[u8],
        manifest: &Manifest,
        input: &str,
        sink: Arc<dyn EventSink>,
    ) -> RunOutcome {
        let run_id = Uuid::new_v4();
        let prepared = match self.compile(wasm, manifest.clone(), String::new()) {
            Ok(prepared) => prepared,
            Err(e) => {
                return RunOutcome {
                    run_id,
                    result: Err(RunError::Load(e.to_string())),
                    sensitive_reads: Vec::new(),
                }
            }
        };
        self.execute_prepared_with_id(&prepared, input, sink, run_id)
    }

    pub fn is_quarantined(&self, wasm_sha256: &str) -> bool {
        self.store.is_quarantined(wasm_sha256)
    }

    pub fn load_admitted(&self, module_dir: &Path) -> Result<Arc<PreparedModule>, RunError> {
        let wasm_path = module_dir.join("module.wasm");
        let manifest_path = module_dir.join("module.toml");

        let wasm = std::fs::read(&wasm_path)
            .map_err(|e| RunError::NotAdmitted(format!("missing module.wasm: {e}")))?;
        let manifest_bytes = std::fs::read(&manifest_path)
            .map_err(|e| RunError::NotAdmitted(format!("missing module.toml: {e}")))?;
        let manifest_str = std::str::from_utf8(&manifest_bytes)
            .map_err(|e| RunError::NotAdmitted(format!("invalid module.toml utf8: {e}")))?;
        let manifest = Manifest::from_toml_str(manifest_str)
            .map_err(|e| RunError::NotAdmitted(format!("invalid manifest: {e}")))?;

        let wasm_sha = sha256_hex(&wasm);
        let manifest_sha = sha256_hex(&manifest_bytes);

        if self.store.is_quarantined(&wasm_sha) {
            return Err(RunError::NotAdmitted("module is quarantined".to_string()));
        }
        let Some(rec) = self.store.lookup(&wasm_sha) else {
            return Err(RunError::NotAdmitted("no admission record".to_string()));
        };
        if rec.manifest_sha256 != manifest_sha {
            return Err(RunError::NotAdmitted(
                "manifest hash mismatch after admission".to_string(),
            ));
        }

        self.compile_from(module_dir.to_path_buf(), &wasm, manifest, wasm_sha)
            .map_err(|e| RunError::Load(e.to_string()))
    }

    pub fn run(&self, module_dir: &Path, input: &str, sink: Arc<dyn EventSink>) -> RunOutcome {
        match self.load_admitted(module_dir) {
            Ok(prepared) => self.execute_prepared(&prepared, input, sink),
            Err(err) => RunOutcome {
                run_id: Uuid::new_v4(),
                result: Err(err),
                sensitive_reads: Vec::new(),
            },
        }
    }

    pub fn execute_prepared(
        &self,
        module: &PreparedModule,
        input: &str,
        sink: Arc<dyn EventSink>,
    ) -> RunOutcome {
        self.execute_prepared_with_id(module, input, sink, Uuid::new_v4())
    }

    fn execute_prepared_with_id(
        &self,
        module: &PreparedModule,
        input: &str,
        sink: Arc<dyn EventSink>,
        run_id: Uuid,
    ) -> RunOutcome {
        let started = Instant::now();
        let max_bytes = (module.manifest.limits.memory_mib as usize) * 1024 * 1024;
        let state = HostState {
            manifest: module.manifest.clone(),
            sink: sink.clone(),
            run_id,
            state_dir: self.state_dir.clone(),
            wasi: WasiCtxBuilder::new().build(),
            table: ResourceTable::new(),
            limiter: HostLimiter {
                max_bytes,
                mem_denied: false,
                peak_bytes: 0,
            },
            sensitive_reads: Vec::new(),
        };

        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limiter);
        let initial_fuel = module.manifest.limits.fuel;
        if let Err(e) = store.set_fuel(initial_fuel) {
            return RunOutcome {
                run_id,
                result: Err(RunError::Load(e.to_string())),
                sensitive_reads: Vec::new(),
            };
        }
        let ticks = (module.manifest.limits.timeout_ms / 10).max(1);
        store.set_epoch_deadline(ticks);

        let instance = match module.module_pre.instantiate(&mut store) {
            Ok(i) => i,
            Err(e) => {
                return RunOutcome {
                    run_id,
                    result: Err(RunError::Load(e.to_string())),
                    sensitive_reads: Vec::new(),
                }
            }
        };

        let call_res = instance.call_run(&mut store, input);
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let fuel_remaining = store.get_fuel().unwrap_or(0);
        let fuel_used = initial_fuel.saturating_sub(fuel_remaining);
        let peak_memory_bytes = store.data().limiter.peak_bytes as u64;
        let sensitive_reads = store.data().sensitive_reads.clone();

        let result = match call_res {
            Ok(Ok(val)) => {
                sink.emit(Event {
                    ts: Utc::now(),
                    module: module.manifest.name.clone(),
                    run_id,
                    kind: EventKind::Finished {
                        fuel_used,
                        elapsed_ms,
                        peak_memory_bytes,
                    },
                });
                Ok(val)
            }
            Ok(Err(guest_err)) => {
                sink.emit(Event {
                    ts: Utc::now(),
                    module: module.manifest.name.clone(),
                    run_id,
                    kind: EventKind::Finished {
                        fuel_used,
                        elapsed_ms,
                        peak_memory_bytes,
                    },
                });
                Err(RunError::Guest(guest_err))
            }
            Err(err) => {
                let reason = classify_trap(&err, store.data().limiter.mem_denied);
                sink.emit(Event {
                    ts: Utc::now(),
                    module: module.manifest.name.clone(),
                    run_id,
                    kind: EventKind::Trap {
                        reason: reason.clone(),
                    },
                });
                Err(RunError::Trap(reason))
            }
        };

        RunOutcome {
            run_id,
            result,
            sensitive_reads,
        }
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.stop_ticker.store(true, Ordering::Relaxed);
        if let Some(handle) = self.ticker_handle.take() {
            let _ = handle.join();
        }
    }
}

fn build_host_linker(engine: &Engine) -> anyhow::Result<Linker<HostState>> {
    let mut linker = Linker::new(engine);
    wasmtime_wasi::p2::add_to_linker_sync(&mut linker)?;
    Module::add_to_linker::<HostState, wasmtime::component::HasSelf<HostState>>(
        &mut linker,
        |state| state,
    )?;
    Ok(linker)
}

fn prepare_module_pre(
    linker: &Linker<HostState>,
    component: &Component,
) -> anyhow::Result<ModulePre<HostState>> {
    let instance_pre = linker.instantiate_pre(component)?;
    let module_pre = ModulePre::new(instance_pre)?;
    Ok(module_pre)
}

fn classify_trap(err: &wasmtime::Error, mem_denied: bool) -> TrapReason {
    if mem_denied {
        return TrapReason::Memory;
    }
    if let Some(trap) = err.downcast_ref::<Trap>() {
        return match trap {
            Trap::OutOfFuel => TrapReason::OutOfFuel,
            Trap::Interrupt => TrapReason::Timeout,
            Trap::MemoryOutOfBounds => TrapReason::Memory,
            other => TrapReason::Other(other.to_string()),
        };
    }
    let msg = err.to_string();
    if msg.contains("out of fuel") {
        TrapReason::OutOfFuel
    } else if msg.contains("interrupt") {
        TrapReason::Timeout
    } else {
        TrapReason::Other(msg)
    }
}
