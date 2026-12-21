# modwarden

Prototype of a live WebAssembly platform that runs an intentionally vulnerable service against an explicit spec, detects exploits deterministically, and lets an AI **postmortem agent** synthesize, admit, and hot-attach a protective Wasm guard module **live with zero downtime**.

**The LLM judges and synthesizes, it does not enforce.**

- **Vulnerable Hello World Spec ([`docs/hello-spec.md`](docs/hello-spec.md))**: `POST /hello` greets users from a public `profile:<name>` KV store, but `guests/hello` ships with a `{{kv:<key>}}` injection flaw that can leak `secret:*` keys.
- **Execution & Live Pipeline**: `wasmtime` Component Model (`wasm32-wasip2`) with deny-by-default capabilities (`net`, `kv`, `log`), fuel, memory limits, and epoch timeouts. The HTTP server executes an atomic `[guards...] -> hello` Wasm chain (`Arc<PipelineSnapshot>`) so newly admitted guards hot-attach without dropping a single in-flight request.
- **Deterministic Monitor & Event-Driven Remediation**: audits every host call. Rogue capability violations (`denied-call`) quarantine offending modules, while spec violations on the primary handler (`sensitive-kv`) keep the service online and emit a non-blocking `PostmortemRemediation` event. A background worker coalesces incident bursts by `(rule, pipeline_version)` — so 1,000 concurrent exploits trigger **exactly one** LLM synthesis, never per-request LLM calls — then compiles, admits, and hot-attaches the new Wasm guard automatically. Rule triggers (including memory/fuel anomalies, input-taint and response-disclosure checks) are documented in [docs/monitor-rules.md](docs/monitor-rules.md).
- **Admission & Guard Policy**: static `wasmparser` import verification (hard barrier: `role = "guard"` modules can never request `net` or `kv`) plus a local LLM reviewer (Ollama) that can only tighten restrictions.

The two questions it answers:
1. *Can an agent patch a live vulnerability with zero downtime?* Yes — by compiling, admitting, and atomically prepending a zero-capability Wasm guard module in front of the live handler.
2. *What happens if the reviewer or postmortem agent is prompt-injected?* Nothing serious — what a module can do is bounded by its manifest and static role policy at the Wasm host boundary, not the LLM's opinion.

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

Run the full test suite (60 integration tests across runtime limits, host capabilities, static admission, LLM providers, monitor rules, live HTTP pipeline, event-driven auto-remediation, postmortem, and CLI):

```bash
cargo test --all
```

Run the **zero-downtime live postmortem demo**:

```powershell
# Windows
.\demo\live-postmortem.ps1
```
```bash
# Linux / macOS
bash demo/live-postmortem.sh
```

Observed output on Windows (`demo/live-postmortem.ps1`):
- `POST /hello {"name":"{{kv:secret:api_token}}"}` initially leaks `Hello, mw_live_SECRET_DO_NOT_LEAK!` and raises `sensitive-kv`.
- `modwarden postmortem` synthesizes, compiles, admits, and hot-attaches `guard-96cfefa1` (`pipeline_version: 1 → 2`).
- Re-sending the exploit returns `400 Bad Request` while **7,670** concurrent valid requests complete with **0 failures** (0% downtime).

Run the **red-team defense demo** (a tricked reviewer admits `guests/exfil`, yet host capability checks block exfiltration and quarantine it):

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
