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
- **Postmortem synthesis (`src/postmortem.rs`):** When `R4-sensitive-kv` fires on a `handler`, `modwarden` keeps the handler online and synthesizes a new `guard` crate (via `SpecGuardPostmortem` or `OllamaPostmortem`), compiles it to `wasm32-wasip2`, and passes it through full admission before attaching.

## 2. Admission, Live Loading & Zero Downtime

- **Build & admit:**
  - `modwarden build <dir>` compiles `wasm32-wasip2` and copies `module.wasm`.
  - `modwarden admit <dir>` runs static `wasmparser` import inspection first; only if static checks pass does it invoke the reviewer (`ollama` or `fake-*`). Reviewer errors or invalid JSON fail closed to `Flag` (`NeedsHuman`), never `Approve`.
  - Admission records bind `wasm_sha256` and `manifest_sha256` in `<state>/admitted/`.
- **Live pipeline (`src/server.rs`):**
  - `modwarden serve <handler_dir>` executes `[guards...] -> handler` using an atomic `Arc<PipelineSnapshot>`.
  - `POST /admin/pipeline/guards` loads and precompiles the admitted guard **before** swapping the `Arc` pointer, ensuring **zero dropped requests** for concurrent traffic.
- **Monitor (`src/monitor.rs`):**
  - `R1-denied` (High) quarantines rogue modules immediately and detaches quarantined guards.
  - `R4-sensitive-kv` (High) alerts without quarantining a `handler` so live remediation can proceed without downtime.

## 3. Testing & Verification

Before committing any change:
1. Run `cargo test --all` (covers `manifest`, `guests_build`, `runtime_limits`, `caps`, `admission_static`, `run_gate`, `review`, `monitor`, `live_pipeline`, `postmortem`, `cli`).
2. For HTTP/API or pipeline changes, run the demos (`.\demo\redteam.ps1` and `.\demo\live-postmortem.ps1`, or `.sh` on Linux) and verify `valid_failed=0` and `400` JSON `{"error": "..."}` responses on invalid/malformed inputs.
3. For Ollama changes, verify against local Ollama (`http://localhost:11434`) when a model is available.

## 4. Git Versioning & Cleanliness

- Commit each logical unit of work atomically on `main` with a clear message so any change can be reverted cleanly (`git revert <sha>`).
- Never commit build artifacts or runtime state: `/target`, `/guests/target`, `/guests/*/module.wasm`, and `/.modwarden` are gitignored.
- Generated temporary guards used during tests or demos must live in temp directories or be cleaned up so `guests/` stays clean.
