# Build, Test, and `target/` Disk Usage Investigation

Measured on `main` (`x86_64-pc-windows-msvc`, `rustc 1.100.1`, `cargo 1.100.1`, 6 logical cores, `[profile.dev] debug = "line-tables-only"`).

## 1. Executive Summary

- **Test suite status:** All **105 integration tests** pass (`0` failures; **95** at the time of the initial benchmark below, plus **10** security/fuzzing tests added in `2f1bb46`..`0803664`; `src/lib.rs`, `src/main.rs`, and doc-tests each contain `0` tests).
- **Applied optimizations & measured before/after impact (95-test baseline):**

| Metric | Before | After | Improvement |
|---|---:|---:|---|
| **Cold test build** (`cargo test --all --no-run`) | **241.1s** (508 units, 19 binaries) | **~150s** (3 binaries) | **~1.6× faster** |
| **Warm incremental test build** (touch 1 `src/*.rs` file) | **43.3s** (18 binaries via `link.exe`) | **6.53s** (2 binaries via `rust-lld.exe`; test-only relink **3.83s**) | **6.6× faster** (**20×** vs. pre-`12e2e8e` 133s) |
| **Warm 95-test execution** (`cargo test --all`) | **25.64s** (`12×` guest `cargo` checks) | **6.5s** (`5.85s` in `libtest`, `1×` guest `cargo` check; `17.7s` on first post-link Defender scan) | **3.9× faster** |
| **`target/` total disk usage** | **30.86 GB** (`2.30 GB` active `modwarden` artifacts) | **2.24 GB** (`0.27 GB` active `modwarden` artifacts) | **13.8× smaller** (**-28.6 GB**) |

- **Additional CI reliability bugs caught and fixed during consolidation:**
  1. `StopOnDrop` RAII guards added to background HTTP load threads in `auto_remediation`, `postmortem`, and `live_pipeline` tests so an assertion failure can never deadlock `#[tokio::test]` runtime shutdown.
  2. `build_guard_crate` (`src/postmortem.rs`) now forwards the workspace `.cargo/config.toml` via `--config` when sharing `CARGO_TARGET_DIR = guests/target` from `%TEMP%`, preventing host proc-macro (`wit-bindgen`) fingerprint ping-pong between `guests/` and synthesized guards.

---

## 2. Compilation & Linking Breakdown

### 2.1 Cold Build (`241.1s`, 508 units)

From `cargo test --all --no-run --timings`:

| Rank | Unit | Total | Frontend | Codegen | Why it is expensive |
|---:|---|---:|---:|---:|---|
| 1 | `cranelift-codegen v0.138.2` (+ build script) | **89.1s** (59.7s + 29.4s) | 25.6s | 34.1s | Full x64 + Pulley ISA codegen & regalloc |
| 2 | `wasmtime v51.0.2` | **39.1s** | 22.7s | 16.4s | Default features enabled (33 features: `async`, `gc`, `pulley`, `wat`, `coredump`, `profiling`, `addr2line`, `pooling-allocator`, …) |
| 3 | `wasmparser v0.263.0` (×2 feature sets) | **47.7s** (35.1s + 12.6s) | 15.0s | 32.6s | Compiled twice with different feature sets |
| 4 | `object v0.40.0` | **31.6s** | 9.2s | 22.4s | Pulled in with full read/write formats (COFF/ELF/Mach-O/PE/XCOFF) |
| 5 | `wasmtime-wasi v51.0.2` | **30.7s** | 28.2s | 2.6s | Default features build `p1`, `p2`, and `p3` (host only uses sync `p2`) |
| 6 | `cranelift-assembler-x64 v0.138.2` | **29.2s** | 12.3s | 16.9s | x64 backend assembler |
| 7 | `futures-util v0.3.34` | **29.0s** | 9.4s | 19.6s | Async combinators |
| 8 | `wasmprinter` + `wast` + `pulley-interpreter` | **46.0s** | 36.8s | 9.2s | Unused text-format & Pulley interpreter features from `wasmtime` defaults |
| 9 | `httpmock v0.7` (`async-std`, `hyper 0.14`, `http 0.2`) | **~25s+** | — | — | Pulls an entire second async runtime and legacy `hyper 0.14` stack alongside `tokio` + `axum` (`hyper 1.x`) |
| — | **`modwarden v0.1.0` (`lib`)** | **8.4s** | 3.7s | 4.7s | All first-party library code |

### 2.2 Warm Incremental Rebuild (`43.3s` after touching `src/monitor.rs`)

Touching a single source file recompiles `modwarden` (`lib`) in **1.9s** (`1.1s` frontend + `0.8s` codegen), which then unblocks **18 downstream binary link jobs** running MSVC `link.exe` concurrently across 6 cores:

| Target kind | Count | Individual unit durations | Notes |
|---|---:|---|---|
| Wasmtime-heavy integration tests | 7 | `live_pipeline` (29.4s), `auto_remediation` (29.4s), `postmortem` (28.4s), `run_gate` (25.8s), `caps` (8.5s), `runtime_limits` (5.8s), `api_architecture` (4.5s) | Each produces a `~46–51 MB` `.exe` + `~187–205 MB` `.pdb` |
| Medium/light integration tests | 8 | `llm_providers` (26.5s), `monitor` (25.5s), `review` (6.7s), `manifest` (5.8s), `admission_static` (5.2s), `detectors` (3.4s), `guests_build` (1.6s), `cli` (1.2s) | Contend with the heavy `link.exe` processes for disk I/O and CPU |
| `modwarden` (`bin`) | 1 | `9.2s` | `49 MB` `.exe` + `200 MB` `.pdb` |
| Empty unit-test harnesses (`lib` + `bin`) | 2 | `4.1s` (`bin` test) + `3.2s` (`lib` test) | Both contain **0 tests** (`running 0 tests`) |

**Root architectural cause:** Because `monitor`, `detectors`, `manifest`, `events`, `faults`, and `wire` live in the same library crate as `runtime` (`wasmtime`) and `server` (`axum`), any edit to pure domain/monitor logic invalidates `libmodwarden.rlib` and forces MSVC `link.exe` to re-link every Wasmtime/Axum binary.

---

## 3. Test Execution Breakdown (`25.6s` warm)

Per-suite execution time inside `cargo test --all`:

| Test binary | Tests | `libtest` time | Primary bottleneck |
|---|---:|---:|---|
| `tests/postmortem.rs` | 4 | **3.92s** | Spawns `cargo build --release --target wasm32-wasip2` twice (`build_guard_crate`) + unoptimized Cranelift JIT |
| `tests/auto_remediation.rs` | 2 | **3.87s** | Spawns `cargo build --release --target wasm32-wasip2` twice contending on `guests/target` lock + Cranelift JIT |
| `tests/caps.rs` | 8 | **3.25s** | 9 calls to `rt.execute(&wasm, …)` compiling Wasm components from scratch with **`cranelift-codegen` at `opt-level = 0`** |
| `tests/runtime_limits.rs` | 6 | **2.88s** | 6 unoptimized Cranelift JIT compilations + `200ms` timeout trap test |
| `tests/live_pipeline.rs` | 4 | **2.85s** | Unoptimized Cranelift JIT + concurrent load `sleep` windows |
| `tests/review.rs` | 7 | **2.36s** | `ollama_unreachable_flags` dials `http://127.0.0.1:9`, hitting Windows `~2s` TCP SYN retransmission timeout |
| `tests/cli.rs` | 4 | **1.44s** | Spawns `modwarden.exe` (`49 MB`) 9 times and JIT-compiles guest modules per `run` |
| `tests/api_architecture.rs` | 2 | **0.86s** | 1 unoptimized Cranelift JIT compile |
| `tests/run_gate.rs` | 5 | **0.75s** | 2 unoptimized Cranelift JIT compiles |
| `tests/llm_providers.rs` | 6 | **0.38s** | Mock HTTP + static admission |
| `tests/admission_static.rs` | 5 | **0.30s** | `0.24s` spent in `ensure_guests_built` subprocess |
| `tests/guests_build.rs` | 1 | **0.30s** | `0.24s` spent in `ensure_guests_built` subprocess |
| `tests/monitor.rs` | 21 | **0.09s** | Pure Rust logic |
| `tests/detectors.rs` | 13 | **0.00s** | Pure Rust logic |
| `tests/manifest.rs` | 7 | **0.00s** | Pure Rust logic |
| Process startup + 12× `ensure_guests_built` overhead | — | **~7.3s** | `BUILD_ONCE` (`std::sync::Once` in `tests/common/mod.rs`) is per-process, so `cargo build` is invoked **12 times** across test binaries; newly linked `~50 MB` `.exe` files also incur Windows Defender first-run scanning |

---

## 4. Why `target/` Reached `30.86 GB` (and What Is Leaking)

### 4.1 Breakdown of `target/` (`30.86 GB`)

| Path | Size | Active vs. Stale |
|---|---:|---|
| `target/debug/build/modwarden/` (82 hash dirs) | **13.91 GB** | **~2.30 GB active** (19 current targets), **~11.61 GB stale** (63 old hash dirs, mostly pre-`line-tables-only` with `450–496 MB` PDBs and `254–261 MB` `.rlib`s) |
| `target/debug/build/<deps>/` | **~12.7 GB** | **~1.8 GB active**, **~10.9 GB stale** (`wasmtime` ×17 copies = 1.78 GB, `cranelift-codegen` ×22 = 1.67 GB, `wasmtime-wasi` ×9 = 1.50 GB, `wasmtime-environ` ×14 = 0.73 GB, `wasmparser` ×17 = 0.66 GB, `wit-parser` ×14 = 0.57 GB, …) |
| `target/debug/incremental/` (80 session dirs) | **~2.5 GB** | **~0.18 GB active** (`modwarden` session is `96 MB` with `line-tables-only`), **~2.3 GB stale** (7 old `modwarden-*` sessions at `250–304 MB` each) |
| `target/release/` | **1.67 GB** | Release host builds from demo scripts (`demo/*.ps1`) |
| `target/wasm32-wasip2/` | **0.02 GB** | Guest Wasm builds |

**Why it ballooned without a test cleanup bug in `target/`:**
Cargo **never deletes previous `-C metadata=<hash>` artifacts** in `target/` automatically when `Cargo.toml` dependencies, `[profile.*]` settings (e.g. commit `12e2e8e` switching `debug = "line-tables-only"`), features, or environment flags change:
- Per Cargo's `[cache]` reference (`doc/book/src/reference/config.md`), Cargo's automatic garbage collection **only cleans the global cache in `~/.cargo`** (registry indexes and downloaded crate sources after 1–3 months); tracking and auto-cleaning local build artifacts is not yet implemented upstream ([`rust-lang/cargo#13136`](https://github.com/rust-lang/cargo/issues/13136), with only manual unstable `-Z gc` available).
- Per Cargo's *Build cache* reference (`doc/book/src/reference/build-cache.md`), **Cargo 1.100.0** changed the internal `build-dir` layout ([`rust-lang/cargo#15010`](https://github.com/rust-lang/cargo/issues/15010)), placing intermediate per-metadata artifacts under `<build-dir>/debug/build/<crate>/<hash>/` rather than the pre-1.100 `target/debug/deps/` layout.
- In a typical single-binary crate, stale hashes cost tens of megabytes; here, **18 binaries linking `wasmtime`** multiplied every metadata-hash change into **2.3 GB to 4.5 GB** of new `.exe`/`.pdb`/`.rlib` outputs while keeping every older generation on disk.

### 4.2 Actual Artifact Leak Found in `guests/target/` (`build_guard_crate`)

Temporary directories created by tests (`tempfile::TempDir`) and demo scripts (`$env:TEMP\modwarden-live-*`) **are** cleaned up properly.

However, there **is** an unbounded artifact leak inside `guests/target/`:

1. `tests/postmortem.rs`, `tests/auto_remediation.rs`, `modwarden serve`, and `modwarden postmortem` pass `target_dir = Some("guests/target")` into `build_guard_crate` (`src/postmortem.rs`) so Cargo can reuse the precompiled `wit-bindgen` dependency cache.
2. Inside `build_guard_crate`, the generated `Cargo.toml` sets `package.name` to `artifact.guard_name.replace('-', "_")`, which embeds a fresh random alert UUID prefix on every run (`guard_<8-hex>`, `evil_guard_<8-hex>`).
3. Because every synthesized guard has a brand-new Cargo crate name, Cargo never overwrites old outputs in `guests/target/wasm32-wasip2/release/` and `deps/` — it appends new `.wasm`, `.d`, and fingerprint files forever (**432 `*guard*` files / 8.1 MB** accumulated so far).

**Fix for the `guests/target` leak:** Use a constant Cargo package name (e.g. `name = "modwarden_synthesized_guard"`) inside the ephemeral `Cargo.toml` generated by `build_guard_crate` (since `build_guard_crate` immediately copies the compiled `.wasm` to `<guard_dir>/module.wasm` and admission/runtime identity comes from `module.toml` + `wasm_sha256`, not the internal Cargo crate name), while serializing or isolating concurrent `CARGO_TARGET_DIR` writers in tests.

---

## 5. Recommended Remediation Plan (Ordered by ROI)

1. **Reclaim ~25+ GB immediately (`cargo clean` or `cargo sweep`):**
   - A one-time `cargo clean -p modwarden` (or full `cargo clean` before applying profile/feature changes below) drops `target/` from **30.86 GB** down to **~1.5–4.3 GB**.
2. **Low-risk Cargo & linker configuration (no architecture changes):**
   - Enable `rust-lld` on Windows MSVC in `.cargo/config.toml` (`linker = "rust-lld.exe"`) — cuts Windows linking and PDB write times by ~3x–5x.
   - Set `test = false` on `[[bin]] modwarden` and `doctest = false` on `[lib]` (until unit/doc tests exist) to drop two empty binary targets.
   - Add `[profile.dev.package.cranelift-codegen] opt-level = 2` (and `regalloc2`) in `Cargo.toml` so Wasm JIT compilation during tests runs 5x–10x faster.
   - Trim `wasmtime` and `wasmtime-wasi` features (`default-features = false`, keeping only synchronous `cranelift`, `runtime`, `component-model`, `std`, and WASI `p2`) — cuts cold CI builds dramatically.
   - Replace `httpmock` in `[dev-dependencies]` with a lightweight in-process `tokio::net::TcpListener` / `axum` test helper to drop `async-std` and `hyper 0.14`.
3. **Consolidate `tests/*.rs` into 1–2 integration test binaries:**
   - Grouping the 15 `tests/*.rs` files as submodules of a single `tests/integration.rs` (plus optional `tests/cli.rs`) cuts incremental link targets from **18 binaries to 2–3**, reduces steady-state `target/debug` size from **~4.3 GB to ~0.9 GB**, and runs `ensure_guests_built()` **once** instead of 12 times.
4. **Workspace split (`modwarden-core` / `modwarden-monitor` vs. `modwarden-host`):**
   - Extracting pure deterministic crates (`manifest`, `events`, `detectors`, `monitor`, `admission::inspect`, `admission::store`, `wire`, `faults`) out of the `wasmtime`/`axum` host crate ensures edits and tests in monitor/policy code compile and run in **~1–2s** with ~20 MB binaries instead of ~250 MB Wasmtime binaries.
5. **Stop `guests/target` guard accumulation:**
   - Give synthesized guard `Cargo.toml` a constant package name (or per-test isolated copy/cleanup) so `guests/target` stays bounded across unlimited postmortem runs.

---

## 6. Context7 Cross-Check (Cargo 1.100 & Wasmtime 51 Docs)

Cross-checking this report and the current configuration against upstream documentation via Context7 (`/rust-lang/cargo`, `/websites/doc_rust-lang_cargo`, `/bytecodealliance/wasmtime`, `/websites/rs_wasmtime`):

1. **Confirmed upstream recommendations:**
   - **Dev debug profile (`Cargo.toml`):** Matches Cargo's *Build Performance Guide* verbatim (`[profile.dev] debug = "line-tables-only"` + `[profile.dev.package."*"] debug = false`). Cargo also suggests an optional `[profile.debugging]` (`inherits = "dev"`, `debug = true`) so opting into full symbols via `--profile debugging` never mutates `[profile.dev]` metadata hashes.
   - **Single integration test harness (`tests/integration.rs`):** Matches Cargo's `cargo-targets` reference verbatim; Cargo also notes `CARGO_BIN_EXE_<name>` forces `[[bin]] modwarden` to build alongside integration tests, explaining why warm incremental test builds link exactly 2 binaries (`modwarden` + `integration`).
   - **Scoped Windows LLD linker (`.cargo/config.toml`):** Scoping `linker = "rust-lld.exe"` to `[target.x86_64-pc-windows-msvc]` aligns with Cargo's linker guidance (`x86_64-unknown-linux-gnu` already uses a fast linker path by default).
   - **No automatic `target/` GC (`cargo#13136`) & Cargo 1.100 `build-dir` layout (`cargo#15010`):** Confirmed in Cargo's official book (§4.1 above).
2. **Additional runtime & test optimization surfaced by Wasmtime 51 docs (`Linker` + `InstancePre` / `ModulePre`, applied in `src/runtime/mod.rs`):**
   - Wasmtime's *Fast Instantiation* guide (`docs/examples-fast-instantiation.md`) and `wasmtime::component::bindgen!` docs recommend populating `Linker<T>` **once** per `Engine` and pre-resolving imports/exports ahead of time via `Linker::instantiate_pre(&component)` wrapped in `ModulePre::new(instance_pre)`.
   - Previously, `PreparedModule` cached only the compiled `Component`, while `Runtime::execute_prepared_with_id` rebuilt `Linker::new(&self.engine)`, registered all WASI Preview 2 sync host functions (`wasmtime_wasi::p2::add_to_linker_sync`), registered `Module::add_to_linker`, and re-ran WIT import type-checking and export lookup (`Module::instantiate`) **on every single request and every guard/handler hop**.
   - **Applied fix & measured delta:** `Runtime::new` now builds `Linker<HostState>` once (`build_host_linker`) and `Runtime::compile` caches `ModulePre<HostState>` (`prepare_module_pre`) on `PreparedModule` so each request only runs `module.module_pre.instantiate(&mut store)`. Across the full 105-test suite (dominated by `cargo build --target wasm32-wasip2` subprocesses in postmortem/prompt-injection tests), warm `libtest` wall time dropped from **`15.93s` to `14.33s` (`-1.60s`, ~10% faster)** while removing all per-request linker allocation and WIT type-checking from the HTTP hot path.
3. **Wasmtime Cargo feature trade-offs (`docs/examples-minimal.md` & `docs/examples-fast-instantiation.md`):**
   - `parallel-compilation` is the sole dependency pulling `rayon` (`rayon` + `rayon-core` + `crossbeam-*`) into `Cargo.lock`; because `modwarden`'s guest components are small single-entrypoint Wasm binaries (`~12–80 KB`), `parallel-compilation` trades extra cold host compile time for multi-function parallel JIT.
   - Disabling `pooling-allocator` saves cold host compile time (appropriate for dev/CLI builds), whereas high-concurrency production deployments can pair `InstancePre` with `PoolingAllocationConfig` and `memory_init_cow(true)`.
