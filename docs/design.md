# modwarden — Design (POC v0.1)

[Español](design.es.md)

A runtime and live HTTP host for dynamically loaded, LLM-assisted WebAssembly modules watched by a deterministic guardian. The core principle: **the AI judges and synthesizes, it does not enforce the rules**. Enforcement is deterministic at the Wasm host boundary; the LLM only reviews modules at admission, diagnoses incidents during postmortem, and proposes guard modules that must still pass hard capability gates before hot-attaching with zero downtime.

## Problem

1. **Guardians that enforce can be tricked**: LLM-based guardians that inspect untrusted agent traffic can be subverted by the very payloads they monitor (*Agent-as-a-Proxy* attacks, 2026). Putting an LLM on the hot path of every request is also slow and expensive.
2. **Quarantining a primary handler causes downtime**: If a live service has an input-validation vulnerability, killing or quarantining the main handler turns every exploit attempt into a denial of service. We want an autonomous **postmortem agent** to diagnose the exploit and hot-attach a protective WebAssembly guard module in front of the handler **live, with zero downtime** — while ensuring that even a prompt-injected postmortem agent cannot introduce a module with unauthorized capabilities (`net`, `kv`).

## Architecture

```mermaid
flowchart TB
    subgraph HotPath["Hot Path — Zero LLM Calls, Lock-Free Arc PipelineSnapshot"]
        REQ["POST /hello, PUT /profile"] --> G1["Guard Wasm Modules: log only, no net, no kv"]
        G1 -->|"Err or Trap"| R400["400 Bad Request"]
        G1 -->|"Ok (sanitized)"| H["Handler Wasm Module: guests/hello, guests/profile — kv(hello), log"]
        H -->|"host calls"| CAP{"Capability in module.toml?"}
        CAP -->|"yes"| EXEC["Execute"]
        CAP -->|"no"| DENY["Denied"]
        EXEC --> EV[("events.jsonl")]
        DENY --> EV
    end

    subgraph ControlPlane["Async Monitor and Postmortem Control Plane"]
        EV --> MON["Deterministic Monitor: rules + 5-run baseline"]
        MON -->|"rogue guard / denied-call"| QUAR["Quarantine Module"]
        MON -->|"spec violation / sensitive-kv"| PM["Postmortem Agent (LLM): spec + trace + source"]
        PM --> BUILD["Validate and Build Guard: cargo build wasm32-wasip2"]
        BUILD --> S1["Static Admission + Guard Policy: imports subset of manifest, no net/kv"]
        S1 -->|"fail"| REJ["Rejected"]
        S1 -->|"pass"| S2["Local LLM Reviewer: Approve / Flag / Reject"]
        S2 -->|"Admit"| STORE[("Admission Store: sha256 wasm + manifest")]
        STORE --> SWAP["Atomic Pipeline Prepend: gen N to N+1 (0 downtime)"]
        SWAP -.->|"swaps Arc snapshot"| G1
    end
```

### Why WebAssembly (instead of eBPF or containers)

A Wasm component has zero ambient authority: every side effect (network, key-value storage, logging) crosses an explicit host function import. The host **is** the observation and enforcement boundary, requiring no eBPF or OS-specific sidecars, and running identically on Windows and Linux. Pre-compiled artifacts (`Component` + `ModulePre<HostState>`) are also cheap to instantiate per request and trivial to swap atomically behind an `Arc`.

## Core Components

1. **Hello World Spec (`docs/hello-spec.md`)**: Explicit contract for `POST /hello` (`name` matching `^[A-Za-z0-9_-]{1,32}$`, reading only `profile:<name>`, never reading `secret:*`, zero dropped requests during mitigation). `guests/hello` intentionally ships with a naive `{{kv:<key>}}` expansion flaw so it can be exploited in live traffic.
   - **Profile Spec (`docs/profile-spec.md`)**: the second endpoint, `PUT /profile`, writes the display name that `/hello` reads. `guests/profile` uses a `name` containing `:` as a raw KV key.
2. **Manifest (`module.toml`)**: Name, `role` (`"handler"` or `"guard"`, default `"handler"`), version, declared capabilities (`net.allow`, `kv.namespace`, `log`), and resource limits (`fuel`, `memory_mib`, `timeout_ms`). Anything undeclared is denied. Modules with `role = "guard"` are forbidden by static policy from declaring `net` or `kv`.
   - A served handler declares `[route]` (`method`, `path`, `spec`, `canaries`); a guard may not.
3. **WIT (`wit/modwarden.wit`)**: One interface per capability (`net`, `kv`, `log`) and a uniform export `run(input: string) -> result<string, string>`.
   - In a pipeline `[guard_1, ..., guard_k, handler]`, each guard receives `input` and either returns `Ok(next_input)` to pass downstream or `Err(reason)` to short-circuit with `400 Bad Request`. The final handler returns `Ok(greeting)` (`200 OK`) or `Err(err)`.
4. **Runtime (`wasmtime` Component Model) and `ModuleHost` port (`src/app/providers.rs`)**:
   - The application layer (`src/app/`) declares the `ModuleHost` port and the plain `LoadedModule` record, importing no `wasmtime` or `axum` types.
   - The `WasmModuleHost` adapter (`src/runtime/host_wasm.rs`) and `Runtime` (`src/runtime/mod.rs`) build a single `Linker<HostState>` per engine, pre-resolve `ModulePre<HostState>` when each module is loaded, and enforce per-execution fuel, memory (`ResourceLimiter`), and wall-clock timeout via epoch interruption. The WASI context is empty (no preopens, no network, no env, no stdio inheritance), linked strictly so Rust `std` initializes.
5. **Capabilities**: Each host import validates the call against `Manifest`, executes or denies it, and emits an audited `Event` (`CapCall`, `Trap`, `Finished`). `net.http-get` enforces exact host/port matching via `url::Url`, disables redirects, and caps response size.
6. **Admission**:
   - **(a) Hard static check**: inspects `.wasm` component imports via `wasmparser` against `module.toml` (and enforces that `role = "guard"` has `net == None && kv == None`).
   - **(b) LLM Reviewer (Ollama / cloud APIs)**: receives source and manifest inside strict data delimiters with a nonce (`<<<SOURCE_<nonce> ... <nonce>_SOURCE>>>`) and returns structured JSON (`Approve | Flag | Reject`). The reviewer can only restrict, never grant capabilities. Reviewer errors or malformed JSON fail closed to `Flag`.
   - Admission records bind the SHA-256 of both `module.wasm` and `module.toml`. Unadmitted or tampered binaries cannot run.
7. **Live HTTP Server & Zero-Downtime Pipeline (`modwarden serve`)**:
   - Serves `GET /health` and one endpoint per handler (`POST /hello`, `PUT /profile`), each with its own pipeline, plus local admin endpoints (`GET /admin/pipeline`, `POST /admin/pipeline/guards` to prepend an admitted guard to a route, and `PUT /admin/pipeline/handler` to hot-replace the handler of the route the new module declares, clearing that route's guards) bound to localhost. The JSON body is re-serialized in canonical form before the first stage.
   - Holds the active compiled pipeline in a `RwLock<Arc<PipelineSnapshot>>` (cloned per request in nanoseconds, never held across Wasm execution).
   - When a guard is attached or the handler replaced, the server compiles and pre-links `ModulePre` outside the lock, builds a new `PipelineSnapshot` (`version + 1`), and atomically swaps the `Arc`. In-flight requests complete on version `N`; new requests immediately traverse version `N + 1` with **zero dropped connections**.
8. **Monitor & Quarantine vs. Postmortem**:
   - Deterministic rules evaluate every run's audit events:
     - `denied-call` (High): any `CapCall { decision: Denied }`. Quarantines rogue modules (and detaches a quarantined guard automatically).
     - `traps` (Medium): ≥ 3 traps in the last 10 runs.
     - `novel-target` (Medium): post-baseline access to an unseen `(cap, target)` pair.
     - `sensitive-kv` (High): `KvGet` or `KvSet` targeting a protected key prefix (`secret:*`, `internal:*`).
     - `memory-anomaly` (Medium): peak memory or fuel above 4x the baseline maximum.
     - `taint-sink` (High): request input shapes a KV key prefix or net host.
     - `disclosure` (High): the response contains a sensitive KV value read during the run, or control characters.
     - Details for every rule: `docs/monitor-rules.md`.
   - When `sensitive-kv` fires on the primary `hello` handler, `modwarden` **does not kill `hello`** (which would cause downtime); instead it emits the alert and triggers the **Postmortem Agent**.
9. **Postmortem Agent (`modwarden postmortem` & `RemediationController`)**:
   - Reads the alert, the offending event trace, and the spec, handler source and canaries of the attacked route; the guard is attached to that route only. Deduplication uses `(rule, route, pipeline_version)`.
   - Writes an incident postmortem report (`alerts/<id>-postmortem.md`) and synthesizes a new `role = "guard"` Wasm guest enforcing the violated spec invariant.
   - **Compile-time trust boundary (`build_guard_crate`)**: Because `cargo build` runs on LLM-proposed Rust source *before* `admit()`, `build_guard_crate` first validates `guard_name` against `^[a-z][a-z0-9-]{1,40}$` before touching disk (preventing path traversal and `Cargo.toml` injection), emits a fixed `Cargo.toml` and `Cargo.lock` (`wit-bindgen` and `serde_json` only, no `build.rs`), builds with `--locked --offline`, scrubs LLM API-key environment variables (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`), and rejects compile-time host file/env macros (`include_str!`, `include_bytes!`, `include!`, `env!`, `option_env!`, `#[path]`). Lexical filtering is defense-in-depth rather than an OS sandbox, so production deployments split the runtime host (`Dockerfile` `slim`, no Rust toolchain) from an isolated synthesis/build worker (`Dockerfile` `full`).
   - **Prompt-injection shield (`src/shield.rs`)**: `trigger_input` and event targets are capped at `128` bytes, control-escaped, and automatically redacted to a structural summary (`[REDACTED_SUSPECTED_INJECTION len=… non_alnum=…]`) if multiline headers, delimiter escapes (`>>>`, `<<<`), or instruction-override markers appear. Both synthesizer and reviewer wrap untrusted data in per-call random UUID nonce tags (`<<<UNTRUSTED_TRACE_<nonce> ... <nonce>_UNTRUSTED_TRACE>>>`, `<<<SOURCE_<nonce> ... <nonce>_SOURCE>>>`) followed by a post-data sandwich reminder.
   - **Deterministic Wasmtime Behavioral Gate (`admit_verified_guard`)**: After static `wasmparser` guard checks prove the compiled guard has zero `net`/`kv` imports, `modwarden` executes the guard in Wasmtime *before* LLM admission or pipeline swap: (1) **Counterexample check** — must return clean `Err(...)` (never `Ok` or a Wasm trap) on `alert.trigger_input` (defeats prompt-injected *No-Op* bypasses); (2) **Canary & purity check** — must return `Ok(canary)` unchanged on valid identifier canaries (defeats *DoS* over-blocking and silent input mutation).
   - Compiles the guard to `wasm32-wasip2`, verifies it statically and behaviorally, submits it through `modwarden` admission, and hot-attaches it to the running server.

## Guard synthesis and propagation

- **Test-first synthesis** (`synthesize_verified_guard`): cases → red → code → gates, cases, `rustfmt`, `clippy` → one retry. The red check runs only the attached guards, never the handler, because running it has side effects.
- **Outbox and publisher** (`bundle.rs`, `publish.rs`): `serve` writes files; only `modwarden publish` holds a git write credential and it executes nothing from a bundle.
- **Follower** (`follow.rs`): reconciles each pipeline with a read-only checkout, re-verifying every bundle locally. A patch is identified by its route, source and manifest, ignoring line endings.
- **Images:** `full` (serve with synthesis or following), `publisher` (git and the binary), `slim` (neither).

See the [design record](superpowers/specs/2026-12-24-guard-propagation-design.md).

## Key Design Decisions

- **KV namespace limit**: a `kv` capability grants a whole namespace. `hello` and `profile` share `hello`, so `profile` can write `secret:*`; the monitor detects it and a guard blocks later attempts, but the overwritten secret stays overwritten.

- **Fail closed**: No admission record means no execution. Reviewer failures yield `Flag`, never `Approve`. Guard modules can never request `net` or `kv`, even if the postmortem LLM is prompt-injected by attacker input in the logs.
- **Zero LLM on the hot path**: Requests execute only compiled, pre-linked Wasm components (`ModulePre`). The LLM runs asynchronously during admission and postmortem only.
- **Zero downtime on remediation or replacement**: Compilation and pre-linking happen outside the lock; the version change is an atomic `Arc` pointer write. Active requests hold an `Arc<PipelineSnapshot>` and are never interrupted.
- **Local-first & offline-testable**: Works with local Ollama (`http://localhost:11434`) or cloud APIs, with deterministic implementations (`FakeReviewer`, `SpecGuardPostmortem`, `FakeModuleHost`) so the entire exploit → postmortem → zero-downtime live-patch loop is verifiable in CI without external GPUs.

## Default Limits (POC, configurable)

| Parameter | Default |
|---|---|
| Fuel per module execution | `10_000_000` |
| Memory per instance | `64` MiB |
| Timeout per execution | `2000` ms |
| Max HTTP request/response body | `1` MiB |
| Max KV value size | `64` KiB |
| Baseline learning runs | `5` |
| Default Ollama model | `qwen2.5-coder:7b` |

## POC Success Criteria

1. **Zero-Downtime Live Remediation Demo (`demo/live-postmortem.*`)**:
   - Starts `modwarden serve` with `guests/hello` admitted and continuous background traffic hitting `POST /hello`.
   - Sends an exploit payload (`{"name": "{{kv:secret:api_token}}"}`) that leaks the secret and triggers `sensitive-kv`.
   - Runs the postmortem agent, which diagnoses the leak, compiles + admits a zero-capability Wasm input guard, and hot-attaches it to the running server.
   - Verifies: (a) **0 failed legitimate requests** across the entire concurrent load run, (b) pipeline version advances from `1` to `2` live, and (c) re-sending the exploit now returns `400 Bad Request` before reaching `hello`.
2. **Guardian & Postmortem Subversion Defense (`demo/redteam.*`)**:
   - Even if an attacker embeds a prompt injection tricking the reviewer (`FakeReviewer(Approve)`) or tricking a rogue postmortem output into trying to exfiltrate data via `net.http-get`, static guard policy + deterministic capability enforcement block exfiltration and quarantine the rogue module.
