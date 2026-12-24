---
description: "Core workflow, module lifecycle, testing, and Git versioning rules for modwarden."
trigger: always_on
---

# modwarden Workflow & Guardrails

**Core principle:** *The LLM judges and synthesizes; it does not enforce.* Capability boundaries are enforced deterministically at the `wasmtime` host boundary and via SHA-256-bound admission records.

## 1. Dynamic Module Creation & Roles

- **WIT contract:** All guest modules target `wit/modwarden.wit` (`modwarden:host@0.1.0`, world `module`) and compile to `wasm32-wasip2`.
- **Manifest (`module.toml`):** Every module declares `name`, `version`, `role` (`"handler"` or `"guard"`), `capabilities` (`net`, `kv`, `log`), and `limits` (`fuel`, `memory_mib`, `timeout_ms`).
- **Guard policy:** Modules with `role = "guard"` are statically forbidden from declaring or importing `net` or `kv` (`log` only). Never relax this check.
- **Postmortem synthesis (`src/postmortem.rs`, `src/remediation.rs`):** When `sensitive-kv` fires on a `handler`, `modwarden` keeps the handler online and emits a non-blocking `PostmortemRemediation` event from `Monitor`. `RemediationController` (`attach_auto_remediation`, enabled by default in `modwarden serve`) coalesces incidents by `(alert.rule, route, pipeline_version)` so concurrent exploit bursts trigger **at most one** `LlmPostmortem` synthesis per route generation (never per request), compiles the guard to `wasm32-wasip2`, passes it through full admission, and atomically prepends it in-memory.
- **LLM providers & secrets (`src/llm/`, `src/settings.rs`, `.env.example`):** Precedence runs strictly `CLI (--api-key / --reviewer / --synthesizer / --model / --api-url) > exported env (OPENAI_API_KEY / ANTHROPIC_API_KEY / GEMINI_API_KEY / GOOGLE_API_KEY / MODWARDEN_PROVIDER) > .env > default`. Never log or commit `.env` or raw API tokens (`Debug` masks tokens as `[REDACTED]`).

## 2. Admission, Live Loading & Zero Downtime

- **Build & admit:**
  - `modwarden build <dir>` compiles `wasm32-wasip2` and copies `module.wasm`.
  - `modwarden admit <dir>` runs static `wasmparser` import inspection first; only if static checks pass does it invoke the reviewer (`ollama` or `fake-*`). Reviewer errors or invalid JSON fail closed to `Flag` (`NeedsHuman`), never `Approve`.
  - Admission records bind `wasm_sha256` and `manifest_sha256` in `<state>/admitted/`.
- **Live pipeline (`src/server.rs`):**
  - `modwarden serve <handler_dir>...` executes one `[guards...] -> handler` pipeline per route (declared in each `[route]`), each with an atomic `Arc<PipelineSnapshot>`.
  - `POST /admin/pipeline/guards` (body `{module_dir, route}`) loads and precompiles the admitted guard **before** swapping the `Arc` pointer, ensuring **zero dropped requests** for concurrent traffic.
- **Monitor (`src/monitor.rs`):**
  - `denied-call` (High) quarantines rogue modules immediately and detaches quarantined guards.
  - `sensitive-kv` (High) alerts without quarantining a `handler` so live remediation can proceed without downtime.
  - `taint-sink` (High) flags capability targets whose KV prefix or net host is shaped by the request input; `disclosure` (High) flags responses that contain a sensitive KV value read during the run or control characters. Both map like `sensitive-kv` (handler: postmortem, guard: quarantine); `disclosure` only requests a postmortem when no other rule in the same run already did, and it never blocks the in-flight response.
  - `memory-anomaly` (Medium, alert-only) flags peak linear memory or fuel above 4x the module's 5-run baseline (with floors). Rule names are descriptive only (no `R<n>` prefixes); see `docs/monitor-rules.md`.

## 3. Rust API Design (Go / Dove Canon Patterns)

Follow the Go API design patterns from `like-to-move-it` (`examples/school/go`):

- **Three-beat functions & naming:** Keep functions to three beats (*Receive, Transform, Return*; explicit error checks do not count against the three) and name functions `verb_noun[_context]` (≤ 3 words). Give meaningful literals named constants.
- **Wire contract (`src/wire.rs`):** All HTTP request/response DTOs (`*Body`, `*View`, `FailureView`) live in `src/wire.rs` and import zero HTTP framework or Wasmtime types. Never bind domain entities directly to the wire.
- **Business faults & single status mapper (`src/faults.rs`, `src/app/status.rs`):** Domain and service code return `Fault` (`FaultKind` + caller-safe reason; `Unexpected` always masks internals with `"internal error"`). `read_fault_status` in `src/app/status.rs` is the **only** function in the codebase that maps a `Fault` to an HTTP status number.
- **Framework-free Door & Libretto (`src/transport.rs`, `src/app/answers.rs`, `src/handler.rs`):**
  - Handlers on `PipelineDoor` take `transport::Request` and return `Result<View, Fault>` — they never reference HTTP status codes, headers, or `axum`.
  - Routes declare their happy status in `declare_pipeline_routes()` via `answer_with(STATUS_OK, ...)`, including an `unknown` fallback (`404` JSON `FailureView`).
- **Isolated HTTP adapter (`src/server.rs`):** `src/server.rs` is the **only** file allowed to import `axum`; it bounds request bodies (`MAX_BODY_BYTES + 1`) and dispatches every request to `Libretto`.

## 4. Testing & Verification

Before committing any change:
1. Run `cargo test --all` (covers `manifest`, `guests_build`, `runtime_limits`, `caps`, `admission_static`, `run_gate`, `review`, `monitor`, `live_pipeline`, `postmortem`, `cli`).
2. For HTTP/API or pipeline changes, run the demos (`.\demo\redteam.ps1` and `.\demo\live-postmortem.ps1`, or `.sh` on Linux) and verify `valid_failed=0` and `400` JSON `{"error": "..."}` responses on invalid/malformed inputs.
3. For Ollama changes, verify against local Ollama (`http://localhost:11434`) when a model is available.

## 5. Git Versioning & Cleanliness

- Commit each logical unit of work atomically on `main` with a clear message so any change can be reverted cleanly (`git revert <sha>`).
- Never commit build artifacts, runtime state, or secrets: `/target`, `/guests/target`, `/guests/*/module.wasm`, `/.modwarden`, and `.env` are gitignored (`.env.example` is the committed contract).
- Generated temporary guards used during tests or demos must live in temp directories or be cleaned up so `guests/` stays clean.
