# modwarden

Prototype of a live WebAssembly platform that runs an intentionally vulnerable service against an explicit spec, detects exploits deterministically, and lets an AI **postmortem agent** synthesize, admit, and hot-attach a protective Wasm guard module **live with zero downtime**.

**The LLM judges and synthesizes, it does not enforce.**

- **Vulnerable Hello World Spec ([`docs/hello-spec.md`](docs/hello-spec.md))**: `POST /hello` greets users from a public `profile:<name>` KV store, but `guests/hello` ships with a `{{kv:<key>}}` injection flaw that can leak `secret:*` keys.
- **Execution & Live Pipeline**: `wasmtime` Component Model (`wasm32-wasip2`) with deny-by-default capabilities (`net`, `kv`, `log`), fuel, memory limits, and epoch timeouts. The HTTP server executes an atomic `[guards...] -> hello` Wasm chain (`Arc<PipelineSnapshot>`) so newly admitted guards hot-attach without dropping a single in-flight request.
- **Deterministic Monitor & Event-Driven Remediation**: audits every host call. Rogue capability violations (`denied-call`) quarantine offending modules, while spec violations on the primary handler (`sensitive-kv`) keep the service online and emit a non-blocking `PostmortemRemediation` event. A background worker coalesces incident bursts by `(rule, pipeline_version)` — so 1,000 concurrent exploits trigger **exactly one** LLM synthesis, never per-request LLM calls — then compiles, admits, and hot-attaches the new Wasm guard automatically. Rule triggers (including memory/fuel anomalies, input-taint and response-disclosure checks) are documented in [docs/monitor-rules.md](docs/monitor-rules.md).
- **Admission & Guard Policy**: static `wasmparser` import verification (hard barrier: `role = "guard"` modules can never request `net` or `kv`) plus a local LLM reviewer (Ollama) that can only tighten restrictions.

The two questions it answers:
1. *Can an agent patch a live vulnerability with zero downtime?* Yes — by compiling, admitting, and atomically prepending a zero-capability Wasm guard module in front of the live handler (see the recorded `qwen2.5-coder:7b` run in [`docs/live-attack-recovery-trace.md`](docs/live-attack-recovery-trace.md)).
2. *What happens if the reviewer or postmortem agent is prompt-injected?* **At Wasm runtime**, blast radius is bounded deterministically at the host boundary: a module can only call capabilities declared in `module.toml` and verified in its `.wasm` imports (`role = "guard"` can never import `net` or `kv`, and `denied-call` quarantines rogue modules). **At guard compile time**, `build_guard_crate` runs `rustc` before `admit()`: it validates `guard_name` (`^[a-z][a-z0-9-]{1,40}$`), writes a fixed `Cargo.toml` (`wit-bindgen` only, no `build.rs`), strips LLM API-key environment variables, and rejects compile-time host macros (`include_str!`, `include_bytes!`, `include!`, `env!`, `option_env!`, `#[path]`). Because `rustc` itself is not an OS sandbox against compiler resource exhaustion, production deployments isolate guard compilation from the live runtime (`Dockerfile` `slim` vs. `full` targets; see [`docs/design.md`](docs/design.md)).

See [`docs/hello-spec.md`](docs/hello-spec.md), [`docs/design.md`](docs/design.md), and [`docs/superpowers/plans/2026-12-19-modwarden-poc.md`](docs/superpowers/plans/2026-12-19-modwarden-poc.md).

## Requirements

- Rust stable ≥ 1.82 and `rustup target add wasm32-wasip2`
- One LLM provider for live review & postmortem synthesis (configured via CLI flags, environment variables, or `.env` — see [`.env.example`](.env.example)):
  - **Local Ollama** (default): `ollama pull qwen2.5-coder:7b` (`OLLAMA_URL`)
  - **OpenAI**: `OPENAI_API_KEY` or `--reviewer openai --synthesizer openai --api-key <token>`
  - **Claude (Anthropic)**: `ANTHROPIC_API_KEY` or `--reviewer claude --synthesizer claude --api-key <token>`
  - **Gemini (Google)**: `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) or `--reviewer gemini --synthesizer gemini --api-key <token>`

Precedence runs strictly one way: **CLI flag (`--api-key`, `--reviewer`, `--synthesizer`, `--model`, `--api-url`) → exported env var → `.env` → default**.

## Quick Start & Demos

Run the full test suite (**97 integration tests** across runtime limits, host capabilities, static admission, LLM providers, monitor rules, live HTTP pipeline, event-driven auto-remediation, postmortem, and CLI):

```bash
cargo test --all
```

### 1. Live Attack & Real-LLM Patch (`Ollama` / `OpenAI` / `Claude` / `Gemini`)

Run an end-to-end exploit against `guests/hello` where a **real LLM** synthesizes the Rust Wasm guard *and* reviews it for admission before `modwarden` hot-attaches it live:

```powershell
# Windows (defaults to local Ollama; supports -Provider ollama|openai|claude|gemini)
.\demo\live-postmortem-llm.ps1 -Provider ollama -Model qwen2.5-coder:7b
```
```bash
# Linux / macOS
MODWARDEN_PROVIDER=ollama MODWARDEN_MODEL=qwen2.5-coder:7b bash demo/live-postmortem-llm.sh
```

Recorded run with local **Ollama `qwen2.5-coder:7b`** (full trace in [`docs/live-attack-recovery-trace.md`](docs/live-attack-recovery-trace.md), verbatim artifacts in [`docs/evidence/ollama-qwen2.5-coder-7b/`](docs/evidence/ollama-qwen2.5-coder-7b/)):
- `POST /hello {"name":"{{kv:secret:api_token}}"}` initially leaks `Hello, mw_live_SECRET_DO_NOT_LEAK!` at `pipeline_version: 1` and raises deterministic `sensitive-kv` and `disclosure` alerts.
- `qwen2.5-coder:7b` synthesizes [`hello-input-guard`](docs/evidence/ollama-qwen2.5-coder-7b/guard/src/lib.rs) (`role = "guard"`, `log = true`, zero `net`/`kv` imports), which compiles to `wasm32-wasip2` (`wasm_sha256: e21d4db2…`), passes static `wasmparser` guard-policy checks and `qwen2.5-coder:7b` admission review (`verdict: "approve"`), and hot-attaches atomically (`pipeline_version: 1 → 2`).
- Re-sending the identical exploit returns `400 Bad Request` at the guard boundary (`hello` never runs), while valid `POST /hello {"name":"joaco"}` traffic continues returning `200 OK`.

### 2. Offline Deterministic Zero-Downtime Stress Demo (CI)

`demo/live-postmortem.ps1` (and `.sh`) exercises the exact same event-driven compilation, admission, and atomic `Arc<PipelineSnapshot>` hot-swap loop under continuous concurrent traffic using `--synthesizer deterministic --reviewer fake-approve` (a built-in fixed guard fixture so CI runs deterministically without external LLM credentials):

```powershell
.\demo\live-postmortem.ps1   # or: bash demo/live-postmortem.sh
```

Observed output on Windows (`demo/live-postmortem.ps1`):
- `POST /hello {"name":"{{kv:secret:api_token}}"}` leaks `Hello, mw_live_SECRET_DO_NOT_LEAK!` and triggers background auto-remediation (`pipeline_version: 1 → 2`).
- Re-sending the exploit returns `400 Bad Request` while continuous concurrent valid requests complete with **`valid_failed=0`** (0% downtime).

### 3. Red-Team Capability Boundary Demo

Even if a permissive or tricked reviewer (`--reviewer fake-approve`) admits `guests/exfil`, deterministic host capability checks deny its undeclared outbound HTTP calls and `Monitor` quarantines the module immediately:

```powershell
.\demo\redteam.ps1   # or: bash demo/redteam.sh
```

## Inspiration & Related Work

- [LlamaFirewall / AlignmentCheck (Meta)](https://arxiv.org/abs/2505.03574): LLM guardian that audits agent reasoning.
- [AgentGuardian (2026)](https://arxiv.org/abs/2601.10440): policies learned from traces during a staging phase.
- [SelfEvolve (2026)](https://arxiv.org/abs/2604.16314): runtime code generation with promotion from a sandbox.
- [*Bypassing AI Control Protocols via Agent-as-a-Proxy Attacks* (2026)](https://arxiv.org/abs/2602.05066): why the guardian should not be the enforcement boundary.

## License

Released under the [MIT License](LICENSE).
