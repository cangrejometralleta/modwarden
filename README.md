# modwarden

Prototype of a live WebAssembly platform that runs an intentionally vulnerable service against an explicit spec, detects exploits deterministically, and lets an AI **postmortem agent** synthesize, admit, and hot-attach a protective Wasm guard module **live with zero downtime**.

**The LLM judges and synthesizes, it does not enforce.**

- **Vulnerable Hello World Spec ([`docs/hello-spec.md`](docs/hello-spec.md))**: `POST /hello` greets users from a public `profile:<name>` KV store, but `guests/hello` ships with a `{{kv:<key>}}` injection flaw that can leak `secret:*` keys.
- **Execution & Live Pipeline**: `wasmtime` Component Model with deny-by-default capabilities (`net`, `kv`, `log`), fuel, memory limits, and epoch timeouts. The HTTP server executes an atomic `[guards...] -> hello` Wasm chain (`Arc<PipelineSnapshot>`) so newly admitted guards hot-attach without dropping a single in-flight request.
- **Deterministic Monitor**: audits every host call. Rogue capability violations quarantine offending modules, while spec violations on the primary handler (`R4-sensitive-kv`) keep the service online and trigger the postmortem agent.
- **Admission & Guard Policy**: static `wasmparser` import verification (hard barrier: `role = "guard"` modules can never request `net` or `kv`) plus a local LLM reviewer (Ollama) that can only tighten restrictions.

The two questions it answers:
1. *Can an agent patch a live vulnerability with zero downtime?* Yes — by compiling, admitting, and atomically prepending a zero-capability Wasm guard module in front of the live handler.
2. *What happens if the reviewer or postmortem agent is prompt-injected?* Nothing serious — what a module can do is bounded by its manifest and static role policy at the Wasm host boundary, not the LLM's opinion.

> Status: **spec, design, and plan complete**, ready to build. See [`docs/hello-spec.md`](docs/hello-spec.md), [`docs/design.md`](docs/design.md), and [`docs/superpowers/plans/2026-12-19-modwarden-poc.md`](docs/superpowers/plans/2026-12-19-modwarden-poc.md).

## Requirements (for the build)

- Rust stable ≥ 1.82 and `rustup target add wasm32-wasip2`
- Optional: [Ollama](https://ollama.com) with `ollama pull qwen2.5-coder:7b`

## Intended End-to-End Flow

```bash
# 1. Build, admit, and serve the vulnerable Hello World handler
modwarden build guests/hello
modwarden admit guests/hello --reviewer ollama
modwarden serve guests/hello --addr 127.0.0.1:3000 --seed-demo-kv

# 2. Normal traffic succeeds; an exploit leaks secret:api_token and triggers R4-sensitive-kv
curl -X POST http://127.0.0.1:3000/hello -d '{"name":"joaco"}'
curl -X POST http://127.0.0.1:3000/hello -d '{"name":"{{kv:secret:api_token}}"}'
modwarden alerts

# 3. Postmortem agent diagnoses the incident, builds + admits a Wasm guard, and hot-attaches it live (0 downtime)
modwarden postmortem --server http://127.0.0.1:3000

# 4. Normal traffic never stopped; the exploit now returns 400 Bad Request
curl -X POST http://127.0.0.1:3000/hello -d '{"name":"{{kv:secret:api_token}}"}'
```

## Inspiration & Related Work

- LlamaFirewall / AlignmentCheck (Meta): LLM guardian that audits agent reasoning.
- AgentGuardian (2026): policies learned from traces during a staging phase.
- SelfEvolve (2026): runtime code generation with promotion from a sandbox.
- *Bypassing AI Control Protocols via Agent-as-a-Proxy Attacks* (2026): why the guardian should not be the enforcement boundary.
