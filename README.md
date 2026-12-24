# modwarden

[![CI](https://github.com/cangrejometralleta/modwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/cangrejometralleta/modwarden/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Español](README.es.md)

**modwarden is an HTTP host that patches its own vulnerabilities live, without downtime and without trusting an AI to enforce security.**

It runs request handlers as sandboxed WebAssembly modules. When a handler is exploited, an off-path AI agent writes a small Wasm *guard* that blocks the attack. The host checks that guard with deterministic rules and then swaps it into the running service. Valid requests keep flowing the whole time.

> **Core rule:** *The LLM judges and synthesizes; it never enforces.* Capability limits are enforced deterministically by `wasmparser`, SHA-256 admission records, and the `wasmtime` host linker.

![Live exploit, exposure window, and zero-downtime AI hot-patch](docs/assets/live-demo.gif)

## Contents

- [What is modwarden?](#what-is-modwarden)
- [The problem it solves](#the-problem-it-solves)
- [How it works](#how-it-works)
- [Why Rust and WebAssembly](#why-rust-and-webassembly)
- [Dependency management](#dependency-management)
- [Create, test, propagate](#create-test-propagate)
- [Results: uptime under attack](#results-uptime-under-attack)
- [Quick start](#quick-start)
- [Security and trust boundaries](#security-and-trust-boundaries)
- [Repository layout](#repository-layout)
- [Documentation](#documentation)
- [Inspiration and related work](#inspiration-and-related-work)
- [License](#license)

---

## What is modwarden?

modwarden is a proof of concept for **self-healing services guarded by an AI that has no power to enforce**.

- **Handlers run as WebAssembly components** (`wasmtime`, `wasm32-wasip2`). Each module has no ambient authority: network, key-value storage, and logging are only available if its `module.toml` manifest declares them. Anything undeclared is denied.
- **The host watches every call.** A deterministic monitor reads the audit trail and flags exploit behavior, such as a denied call, a sensitive key read, or repeated traps.
- **An AI agent writes the fix, off the hot path.** When a handler is exploited, a postmortem agent (an LLM) reads the alert, the event trace, and the service spec. It then writes an incident report and a new Wasm *guard* module that rejects the malicious input.
- **Deterministic gates decide whether the fix goes live.** The guard must pass static inspection, a behavioral check in Wasmtime, and an LLM review. Only then is it attached to the running pipeline.

The service never goes down for the patch. If the AI proposes something wrong or malicious, the gates reject it and the service keeps running on its current version.

## The problem it solves

> **When AI can discover and generate attacks, and the major vendors cannot patch them, the only hope is a system that can do it on its own in the meantime.**

1. **An LLM that enforces can be tricked.** A guardian LLM that inspects untrusted traffic can be subverted by the payloads it monitors. Putting an LLM in front of every HTTP request is also slow and expensive.
2. **Killing a compromised handler is a denial of service.** If every exploit attempt gets the handler quarantined, an attacker can take the service down on purpose.

modwarden keeps the LLM out of the request path, so requests cost no LLM calls. The LLM only works on incidents, and its output is held to hard, deterministic rules before it can touch production.

## How it works

1. **Serve.** Requests run through a pipeline `[guard_1 … guard_k, handler]` of Wasm modules. A guard returns `Ok(input)` to pass the request on or `Err(reason)` to answer `400 Bad Request`.
2. **Observe.** Every host call is allowed or denied by the manifest and written to `events.jsonl`.
3. **Detect.** The deterministic monitor ([`docs/monitor-rules.md`](docs/monitor-rules.md)) quarantines misbehaving guards. For a handler exploit such as `sensitive-kv`, it raises an alert and keeps the handler online. Alerts for the same rule and route are coalesced into one LLM call.
4. **Synthesize.** The postmortem agent receives the alert, the trace, the spec, and the handler source. It returns a report and the source of a zero-capability guard (`role = "guard"`, no `net`, no `kv`).
5. **Verify.** The guard is built, then must pass static admission, the Wasmtime behavioral gate, its test cases, the code rules, and the LLM reviewer ([Create, test, propagate](#create-test-propagate)).
6. **Hot-swap.** The pipeline is rebuilt as version `N+1` (either by prepending a guard or by replacing the admitted handler via `PUT /admin/pipeline/handler`) and the `Arc` pointer is swapped atomically. In-flight requests finish on version `N` and new ones use `N+1`, so no connection is dropped.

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
        MON -->|"handler exploit / sensitive-kv"| PM["Postmortem Agent (LLM) — coalesced by (rule, route, gen)"]
        PM --> BUILD["Validate and Build Guard: cargo build wasm32-wasip2"]
        BUILD --> S1["Static Admission + Guard Policy: imports subset of manifest, no net/kv"]
        S1 -->|"fail"| REJ["Rejected (stays on gen N)"]
        S1 -->|"pass"| S2["LLM Reviewer: Approve / Flag / Reject"]
        S2 -->|"Admit"| STORE[("Admission Store: sha256 wasm + manifest")]
        STORE --> SWAP["Atomic Pipeline Prepend: gen N to N+1 (0 downtime)"]
        SWAP -.->|"swaps Arc snapshot"| G1
    end
```

The diagram shows the static admission and LLM review stages. The Wasmtime behavioral gate runs between them. See [Security and trust boundaries](#security-and-trust-boundaries) and [`docs/design.md`](docs/design.md).

### Endpoints and admin API

Each endpoint has its own handler and its own `[guards…] -> handler` pipeline. A handler declares its route in the `[route]` section of `module.toml`; `serve` takes one directory per endpoint, and the set of routes is fixed at startup. A patch applies to the attacked route only.

| Endpoint | Handler | Specification |
|---|---|---|
| `POST /hello` | `guests/hello` | [`docs/hello-spec.md`](docs/hello-spec.md) |
| `PUT /profile` | `guests/profile` | [`docs/profile-spec.md`](docs/profile-spec.md) |

| Admin route | Behavior |
|---|---|
| `GET /health` | `{status, pipelines: [{route, pipeline_version, guards}]}` |
| `GET /admin/pipeline` | `{pipelines: [{route, pipeline_version, handler, guards}]}` |
| `POST /admin/pipeline/guards` | Body is `{module_dir, route}`, for example `"PUT /profile"` |
| `PUT /admin/pipeline/handler` | Body is `{module_dir}`; the route comes from the new module's manifest |

A route the host does not serve is refused with `404` and changes nothing.

**KV namespace limit:** both handlers use the `hello` namespace, and a `kv` capability grants the whole namespace, not particular keys. The manifest cannot stop `profile` from writing `secret:*`; the monitor detects it and a guard blocks later attempts, but whatever was overwritten before the patch stays overwritten.

---

## Why Rust and WebAssembly

The goal is to put AI-written code into a live service without having to believe it. That needs a boundary that can be checked without reading the code's intentions.

| What is needed | What WebAssembly gives |
|---|---|
| A guard cannot do anything it was not given | A component has no ambient authority: every effect crosses a host import |
| Inspect a binary before running it | Imports are declared in the `.wasm`, and `wasmparser` compares them with `module.toml` |
| A broken module does not take the service down | A trap stays inside that request's `Store`, under fuel, memory and time limits |
| Change code without restarting | The component is precompiled and linked aside, then published by swapping an `Arc` pointer |
| The same on Windows and Linux | The `.wasm` and the boundary are identical, with no eBPF or sidecars |

**Rust** is the host language because `wasmtime` embeds in the same process, and the module language because it compiles straight to `wasm32-wasip2`: one toolchain for everything, and a strict compiler that rejects a good share of the faulty code an LLM may propose.

The cost is that every guard has to be compiled. `rustc` runs on untrusted code before any admission, which is why the [compile-time boundary](#2-guard-compile-time-boundary-cargo-build) exists.

## Dependency management

The "magic" is that nothing is resolved at attack time: it was all decided beforehand.

1. **Loading a module needs no dependency lookup.** Each `.wasm` carries its crates inside. All it asks from outside are the `net`, `kv` and `log` functions of [`wit/modwarden.wit`](wit/modwarden.wit) and an empty WASI. The host links them once at load time (`ModulePre`), and no module depends on another.
2. **The LLM does not choose dependencies.** It only writes `lib.rs`. The host supplies `Cargo.toml` and `Cargo.lock`: `wit-bindgen` and `serde_json`, with the whole graph pinned in [`src/guard_cargo.lock`](src/guard_cargo.lock).
3. **Guards build with `--locked --offline`.** Exactly that graph is used, without asking the registry in the middle of an incident.
4. **Crates are downloaded beforehand.** The lockfile only pins versions `guests/` already uses (a test enforces it), so `cargo fetch --locked --manifest-path guests/Cargo.toml` is enough. The `full` image does this when it is built.

To change a guard dependency, update `guests/Cargo.lock` and regenerate `src/guard_cargo.lock` from it.

---

## Create, test, propagate

A guard is written test-first, and a cluster shares it through git.

1. **Cases first.** Before any code, the LLM proposes request bodies with the expected answer (`refuse` or `accept`). The host adds the attack and the route's canaries, which the LLM cannot override.
2. **Red.** At least one `refuse` case must still get past the guards already attached.
3. **Green.** The guard must pass every gate and every case, plus `rustfmt --check` and `clippy -D warnings`. It is written under the project's [code rules](guards/CODE_RULES.md). A refusal is fed back once; a second one publishes nothing.
4. **Attach locally**, then leave a bundle (source, manifest, cases, report) in the outbox.
5. **Publish.** `modwarden publish`, a separate process, commits it to the `hotpatch/guards` branch.
6. **Follow.** Each replica rebuilds the guard, runs the same cases plus its own canaries and reviewer, and attaches it. A `.wasm` from git is never run.

```bash
modwarden serve guests/hello --outbox /outbox --follow-hotpatches /checkout   # no git credential
modwarden publish --outbox /outbox --remote git@example.com:org/repo.git      # write key, no LLM
# /checkout is kept on hotpatch/guards by any git sync job holding a read-only key
```

Humans improve a patch on the branch afterwards: edit it, add a bundle whose `patch.json` says `replaces`, or delete it, which detaches it everywhere. A bundle applies only to the exact handler it was written for, and a followed guard may refuse a request but never change it.

**Who can write that branch can block traffic on every replica.** Protect it like production code.

---

## Results: uptime under attack

Measured against local **Ollama `qwen2.5-coder:7b`**.

`guests/hello` intentionally ships with a `{{kv:<key>}}` template-injection bug against [`docs/hello-spec.md`](docs/hello-spec.md): `POST /hello {"name":"{{kv:secret:api_token}}"}` leaks `secret:api_token`. The run below sent continuous valid traffic while the exploit was active. See the [full trace and verbatim artifacts](docs/live-attack-recovery-trace.md) and the [promoted `guests/hello-input-guard` branch diff](https://github.com/cangrejometralleta/modwarden/compare/main...demo/llm-hotpatch-hello-input-guard).

| Phase | Pipeline | Continuous valid traffic | Exploit behavior | Why |
|---|---|---|---|---|
| **1. Exposure window** (`t = 0s .. 155s`) | `v1` (`guards: []`) | **`4,900` OK / `0` failed** | **Propagates (`200 OK`)** while the LLM synthesizes | `sensitive-kv` keeps the handler online (no self-inflicted DoS); **24 alerts across 8 exploits coalesce into 1 LLM call** |
| **2. Atomic hot-swap** (`t = 155.3s`) | **`v1 → v2`** (`["hello-input-guard"]`) | **0 dropped requests** | Cutover in nanoseconds | The guard (`wasm32-wasip2`) is precompiled, pre-linked (`ModulePre`), and verified (`wasmparser` + `qwen2.5-coder:7b` review) *before* the `Arc` pointer swaps |
| **3. Mitigated** (`t > 155.3s`) | `v2` (`["hello-input-guard"]`) | **`4,930` OK / `0` failed (0% downtime)** | **Blocked (`400 Bad Request`)** | The guard rejects malicious input in Wasm (`<1 ms`, zero LLM on the hot path); `hello` is never invoked |
| **4. If the AI patch fails or is malicious** | Stays at `v1` | **Service stays UP (`0` failed)** | **Continues propagating** until a valid patch or human review | Prompt-injected guards (for example, one requesting `net`) are deterministically rejected at static admission: no privilege escalation, no crash |

---

## Quick start

**Requirements:** Rust stable ≥ 1.82 and `rustup target add wasm32-wasip2`.

### 1. Run the test suite (152 integration tests)

```bash
cargo test --all
```

Covers manifest policy, Wasm fuel/memory/timeout limits, deny-by-default `net`/`kv`/`log` capabilities, static `wasmparser` guard inspection, SHA-256 run gates, OpenAI/Claude/Gemini/Ollama providers, deterministic monitor rules, zero-downtime live swaps of guards and handlers behind the `ModuleHost` port, event-driven auto-remediation coalescing, pre-build `guard_name`/host-macro security checks, and the prompt-injection shield and behavioral gate.

### 2. Live attack and real-LLM patch (`Ollama` / `OpenAI` / `Claude` / `Gemini`)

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

### 3. Offline deterministic CI demos (no LLM required)

```powershell
# Zero-downtime hot-swap stress test (--synthesizer deterministic --reviewer fake-approve)
.\demo\live-postmortem.ps1   # or: bash demo/live-postmortem.sh

# Red-team defense: tricked reviewer admits guests/exfil, host denies net & quarantines it
.\demo\redteam.ps1           # or: bash demo/redteam.sh
```

### CLI overview

`modwarden --help` lists the subcommands:

| Command | Purpose |
|---|---|
| `build <dir>` | Build a guest crate to `wasm32-wasip2` and copy `module.wasm` |
| `admit <dir>` | Run static inspection and LLM review, then record admission |
| `run <dir>` | Execute an admitted module once |
| `serve <dir>...` | Start the live HTTP server, one handler directory per endpoint (event-driven auto-postmortem on by default) |
| `postmortem` | Diagnose an alert, build and admit a Wasm guard, and hot-attach it live |
| `publish --outbox --remote` | Commit attached guards to the `hotpatch/guards` branch |
| `attach <dir> --route` | Hot-attach an already-admitted guard to one route of a running server |
| `alerts` | List recorded alerts |
| `release` | Release a quarantined module (requires `--yes`) |

---

## Security and trust boundaries

Four deterministic layers separate AI-generated output from production. The LLM reviewer runs after the first three gates and can only restrict, never grant.

| Layer | Where | What it stops |
|---|---|---|
| **1. Prompt-injection shield** | `src/shield.rs` | Attacker text in the trace steering the synthesizer or reviewer |
| **2. Compile-time boundary** | `build_guard_crate` in `src/postmortem.rs` | A malicious guard source attacking the build host |
| **3. Static admission and behavioral gate** | `wasmparser` + `verify_guard_behavior` | Guards with forbidden capabilities, or that do nothing, block everything, or alter input |
| **4. Runtime boundary** | `wasmtime` host | Any module reaching beyond its declared capabilities |

### 1. Prompt-injection shield

Untrusted `trigger_input`, event targets, and trap strings go through these steps before reaching an LLM:

- **Length cap and escaping:** capped at `128 B` and control-escaped.
- **Redaction:** replaced with a deterministic structural summary (`[REDACTED_SUSPECTED_INJECTION len=… non_alnum=…]`) whenever injection or delimiter-escape markers (`>>>`, `ignore`, `system:`, newlines) appear.
- **Nonce delimiters:** wrapped in per-call random UUID tags (`<<<UNTRUSTED_TRACE_<nonce> ... <nonce>_UNTRUSTED_TRACE>>>`) so a payload cannot forge the closing delimiter.
- **Sandwich reminder:** followed by a post-data reminder that the block is data, not instructions.

The postmortem synthesizer, the monitor explainer, and the admission reviewer all use it.

### 2. Guard compile-time boundary (`cargo build`)

`rustc` compiles LLM-proposed Rust source before `admit()` runs, so `build_guard_crate` hardens the build:

- validates `guard_name` (`^[a-z][a-z0-9-]{1,40}$`) before touching disk;
- generates a fixed `Cargo.toml` and `Cargo.lock` (`wit-bindgen` and `serde_json` only, no `build.rs`) and builds with `--locked --offline`;
- strips LLM API-key environment variables;
- rejects host-inclusion macros (`include_str!`, `include_bytes!`, `include!`, `env!`, `option_env!`, `#[path]`).

These lexical checks are not an OS sandbox against `rustc` resource exhaustion. In production, separate the runtime host (`Dockerfile` target `slim`, no Rust toolchain) from an isolated build worker (`Dockerfile` target `full`).

### 3. Static admission and Wasmtime behavioral gate

Before any synthesized guard reaches the LLM reviewer or a hot-swap, `verify_guard_behavior` executes it in Wasmtime:

| Check | Requirement | Blocks |
|---|---|---|
| **Counterexample rejection** | Must return a clean `Err` on the triggering exploit | *No-Op* guards and trapping guards |
| **Canary survival** | Must allow valid identifier canaries | *DoS* guards that over-block |
| **Input purity** | `Ok(out)` must equal the input | *Mutator* guards |

Static admission runs first: `wasmparser` verifies the guard's imports are a subset of its manifest and contain no `net` or `kv`. Admission records bind the SHA-256 of both `module.wasm` and `module.toml`, so unadmitted or tampered binaries cannot run.

### 4. Wasm runtime boundary

Guest components run with zero WASI filesystem, network, or env inheritance, bounded linear memory, fuel limits, and 10 ms epoch timeouts. `role = "guard"` modules are statically forbidden from declaring or importing `net` or `kv`. Any denied host call (`denied-call`) immediately quarantines the module's `wasm_sha256`. A panic inside an AI-synthesized guard traps cleanly inside its per-request `wasmtime::Store` (`400 Bad Request`) without affecting concurrent traffic.

---

## Repository layout

| Path | Contents |
|---|---|
| `src/` | The host: `app/` (`ModuleHost` provider and decoupled service), `runtime/` (Wasmtime adapter), admission, monitor, postmortem, remediation, shield, HTTP server, LLM providers (`llm/`, `ollama.rs`) |
| `wit/modwarden.wit` | The Wasm interface: one interface per capability (`net`, `kv`, `log`) and the `run(input) -> result<string, string>` export |
| `guards/` | [Code rules](guards/CODE_RULES.md) that synthesized guards are held to |
| `guests/` | Wasm modules: `hello` and `profile` (the intentionally vulnerable endpoints), `_template`, and fixtures used by tests and demos (`exfil`, `fetcher`, `membomb`, `spin`, `undeclared`) |
| `tests/` | Unified integration tests, including the prompt-injection suite and the seeded contract fuzzer |
| `demo/` | PowerShell and Bash scripts for the live and offline demos |
| `docs/` | Design, monitor rules, spec, OpenAPI specs, and the recorded attack trace and evidence |

## Documentation

- [`docs/design.md`](docs/design.md) — Architecture, capability model, admission pipeline, hot replacement, and resource limits
- [`docs/live-attack-recovery-trace.md`](docs/live-attack-recovery-trace.md) — Exact exploit HTTP request, host event trace, exposure-window telemetry, and [`qwen2.5-coder:7b` evidence bundle](docs/evidence/ollama-qwen2.5-coder-7b/)
- [`docs/monitor-rules.md`](docs/monitor-rules.md) — Deterministic monitor rules (`denied-call`, `traps`, `novel-target`, `sensitive-kv`, `memory-anomaly`, `taint-sink`, `disclosure`)
- [`docs/hello-spec.md`](docs/hello-spec.md) — Formal invariants (`I1`–`I4`) for the vulnerable `guests/hello` service
- [`docs/profile-spec.md`](docs/profile-spec.md) — Invariants (`P1`–`P4`) for the vulnerable `guests/profile` service
- [`docs/build-and-test-performance.md`](docs/build-and-test-performance.md) — Build, linker, `ModulePre`, and `target/` footprint benchmarks (`43.3s → 6.5s` incremental builds)

## Inspiration and related work

- [LlamaFirewall / AlignmentCheck (Meta)](https://arxiv.org/abs/2505.03574) — LLM guardian auditing agent reasoning
- [AgentGuardian (2026)](https://arxiv.org/abs/2601.10440) — Policies learned from execution traces during staging
- [SelfEvolve (2026)](https://arxiv.org/abs/2604.16314) — Runtime code generation with sandboxed promotion
- [*Bypassing AI Control Protocols via Agent-as-a-Proxy Attacks* (2026)](https://arxiv.org/abs/2602.05066) — Why an LLM guardian must not be the enforcement boundary

## License

Released under the [MIT License](LICENSE).
