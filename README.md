# modwarden

[![CI](https://github.com/cangrejometralleta/modwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/cangrejometralleta/modwarden/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Putting an LLM in front of every HTTP request is slow and vulnerable to prompt injection, while killing a compromised handler to stop an exploit causes immediate downtime. **modwarden** runs HTTP handlers as deny-by-default WebAssembly components (`wasmtime`, `wasm32-wasip2`), detects exploits deterministically at the host boundary, and lets an off-path AI agent synthesize, verify, and hot-attach a zero-capability Wasm guard live — **without dropping a single valid request**.

> **Core rule:** *The LLM judges and synthesizes; it never enforces.* Capability limits are enforced deterministically by `wasmparser`, SHA-256 admission records, and the `wasmtime` host linker.

![Live exploit, exposure window, and zero-downtime AI hot-patch](docs/assets/live-demo.gif)

---

## How It Works

```mermaid
flowchart TB
    subgraph HotPath["Hot Path — Zero LLM Calls, Lock-Free Arc PipelineSnapshot"]
        REQ["POST /hello (JSON name)"] --> G1["Guard Wasm Modules: log only, no net, no kv"]
        G1 -->|"Err or Trap"| R400["400 Bad Request"]
        G1 -->|"Ok (sanitized)"| H["Handler Wasm Module: guests/hello — kv(hello), log"]
        H -->|"host calls"| CAP{"Capability in module.toml?"}
        CAP -->|"yes"| EXEC["Execute"]
        CAP -->|"no"| DENY["Denied"]
        EXEC --> EV[("events.jsonl")]
        DENY --> EV
    end

    subgraph ControlPlane["Async Monitor and Postmortem Control Plane"]
        EV --> MON["Deterministic Monitor: rules + 5-run baseline"]
        MON -->|"rogue guard / denied-call"| QUAR["Quarantine Module"]
        MON -->|"handler exploit / sensitive-kv"| PM["Postmortem Agent (LLM) — coalesced by (rule, gen)"]
        PM --> BUILD["Validate and Build Guard: cargo build wasm32-wasip2"]
        BUILD --> S1["Static Admission + Guard Policy: imports subset of manifest, no net/kv"]
        S1 -->|"fail"| REJ["Rejected (stays on gen N)"]
        S1 -->|"pass"| S2["LLM Reviewer: Approve / Flag / Reject"]
        S2 -->|"Admit"| STORE[("Admission Store: sha256 wasm + manifest")]
        STORE --> SWAP["Atomic Pipeline Prepend: gen N to N+1 (0 downtime)"]
        SWAP -.->|"swaps Arc snapshot"| G1
    end
```

---

## Uptime vs. Propagation Under Attack (Measured with `qwen2.5-coder:7b`)

`guests/hello` intentionally ships with a `{{kv:<key>}}` template-injection bug against [`docs/hello-spec.md`](docs/hello-spec.md) (`POST /hello {"name":"{{kv:secret:api_token}}"}` leaks `secret:api_token`). In a recorded continuous-traffic run against local **Ollama `qwen2.5-coder:7b`** ([full trace & verbatim artifacts](docs/live-attack-recovery-trace.md) · [promoted `guests/hello-input-guard` branch diff](https://github.com/cangrejometralleta/modwarden/compare/main...demo/llm-hotpatch-hello-input-guard)):

| Phase | Pipeline | Continuous Valid Traffic | Exploit Behavior | Why |
|---|---|---|---|---|
| **1. Exposure window** (`t = 0s .. 155s`) | `v1` (`guards: []`) | **`4,900` OK / `0` failed** | **Propagates (`200 OK`)** while LLM synthesizes | `sensitive-kv` keeps the handler online (no self-inflicted DoS); **24 alerts across 8 exploits coalesce into 1 LLM call** |
| **2. Atomic hot-swap** (`t = 155.3s`) | **`v1 → v2`** (`["hello-input-guard"]`) | **0 dropped requests** | Cutover in nanoseconds | Guard (`wasm32-wasip2`) is precompiled and verified (`wasmparser` + `qwen2.5-coder:7b` review) *before* swapping the `Arc` pointer |
| **3. Mitigated** (`t > 155.3s`) | `v2` (`["hello-input-guard"]`) | **`4,930` OK / `0` failed (0% downtime)** | **Blocked (`400 Bad Request`)** | Guard rejects malicious input in Wasm (`<1 ms`, zero LLM on hot path); `hello` is never invoked |
| **4. If AI patch fails or is malicious** | Stays at `v1` | **Service stays UP (`0` failed)** | **Continues propagating** until valid patch / human review | Prompt-injected guards (e.g. requesting `net`) are deterministically rejected at static admission — zero privilege escalation, zero crash |

---

## Quick Start

**Requirements:** Rust stable ≥ 1.82 and `rustup target add wasm32-wasip2`.

### 1. Run the Test Suite (105 Integration Tests)

```bash
cargo test --all
```

Covers manifest policy, Wasm fuel/memory/timeout limits, deny-by-default `net`/`kv`/`log` capabilities, static `wasmparser` guard inspection, SHA-256 run gates, OpenAI/Claude/Gemini/Ollama providers, deterministic monitor rules ([`docs/monitor-rules.md`](docs/monitor-rules.md)), zero-downtime live pipeline swaps, event-driven auto-remediation coalescing, and pre-build `guard_name`/host-macro security checks.

### 2. Live Attack & Real-LLM Patch (`Ollama` / `OpenAI` / `Claude` / `Gemini`)

Configure any provider via CLI flags, environment variables, or `.env` (see [`.env.example`](.env.example); precedence: `CLI → env → .env → default Ollama`):
- **Ollama (local default):** `ollama pull qwen2.5-coder:7b`
- **Cloud APIs:** `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `GEMINI_API_KEY` (`GOOGLE_API_KEY`)

```powershell
# Windows (PowerShell)
.\demo\live-postmortem-llm.ps1 -Provider ollama -Model qwen2.5-coder:7b
```
```bash
# Linux / macOS
MODWARDEN_PROVIDER=ollama MODWARDEN_MODEL=qwen2.5-coder:7b bash demo/live-postmortem-llm.sh
```

### 3. Offline Deterministic CI Demos (No LLM Required)

```powershell
# Zero-downtime hot-swap stress test (--synthesizer deterministic --reviewer fake-approve)
.\demo\live-postmortem.ps1   # or: bash demo/live-postmortem.sh

# Red-team defense: tricked reviewer admits guests/exfil, host denies net & quarantines it
.\demo\redteam.ps1           # or: bash demo/redteam.sh
```

---

## Security & Trust Boundaries

- **Prompt-injection & alignment defense (`src/shield.rs` + Wasmtime Behavioral Gate):** Untrusted `trigger_input` and event targets are length-capped (`128 B`), control-escaped, and redacted to deterministic structural summaries whenever injection or delimiter-escape markers (`>>>`, `ignore`, `system:`, newlines) appear, then wrapped in per-call random UUID nonce tags (`<<<UNTRUSTED_TRACE_<nonce> ... <nonce>_UNTRUSTED_TRACE>>>`) with a post-data sandwich reminder. Before any synthesized guard reaches admission or hot-swap, `verify_guard_behavior` executes it in Wasmtime to enforce: **(1) Counterexample rejection** (must return clean `Err` on the triggering exploit — blocks *No-Op* and trapping guards), **(2) Canary survival** (must allow valid identifier canaries — blocks *DoS* guards), and **(3) Input purity** (`Ok(out)` must equal `in` — blocks *Mutator* guards).
- **Guard compile-time boundary (`cargo build`):** Because `rustc` compiles LLM-proposed Rust source before `admit()`, `build_guard_crate` validates `guard_name` (`^[a-z][a-z0-9-]{1,40}$`) before touching disk, generates a fixed `Cargo.toml` (`wit-bindgen` only, no `build.rs`), strips LLM API-key env vars, and rejects host-inclusion macros (`include_str!`, `include_bytes!`, `include!`, `env!`, `option_env!`, `#[path]`). Because lexical checks are not an OS sandbox against `rustc` resource exhaustion, production deployments separate the runtime host (`Dockerfile` `slim`, no Rust toolchain) from an isolated build worker (`Dockerfile` `full`).

## Documentation

- [`docs/live-attack-recovery-trace.md`](docs/live-attack-recovery-trace.md) — Exact exploit HTTP request, host event trace, exposure-window telemetry, and [`qwen2.5-coder:7b` evidence bundle](docs/evidence/ollama-qwen2.5-coder-7b/)
- [`docs/design.md`](docs/design.md) — Architecture, capability model, admission pipeline, and resource limits
- [`docs/monitor-rules.md`](docs/monitor-rules.md) — Deterministic monitor rules (`denied-call`, `traps`, `novel-target`, `sensitive-kv`, `memory-anomaly`, `taint-sink`, `disclosure`)
- [`docs/hello-spec.md`](docs/hello-spec.md) — Formal invariants (`I1`–`I4`) for the vulnerable `guests/hello` service
- [`docs/build-and-test-performance.md`](docs/build-and-test-performance.md) — Build, linker, and `target/` footprint benchmarks (`43.3s → 6.5s` incremental builds)

## Inspiration & Related Work

- [LlamaFirewall / AlignmentCheck (Meta)](https://arxiv.org/abs/2505.03574) — LLM guardian auditing agent reasoning
- [AgentGuardian (2026)](https://arxiv.org/abs/2601.10440) — Policies learned from execution traces during staging
- [SelfEvolve (2026)](https://arxiv.org/abs/2604.16314) — Runtime code generation with sandboxed promotion
- [*Bypassing AI Control Protocols via Agent-as-a-Proxy Attacks* (2026)](https://arxiv.org/abs/2602.05066) — Why an LLM guardian must not be the enforcement boundary

## License

Released under the [MIT License](LICENSE).
