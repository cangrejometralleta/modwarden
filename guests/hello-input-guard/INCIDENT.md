# Incident `62faa80b` — `sensitive-kv` & `disclosure` on `guests/hello` (Before Guard Promotion)

- **Detected at:** `2026-12-22T19:30:32.289061800Z` (`pipeline_version = 1`, `guards = []`)
- **Offending module:** `hello` (`wasm_sha256 = 27172d28dceaa2e1c337fc05db18ce158c2037ae87e1312bd5279195afc1e19f`)
- **Violated spec invariants (`docs/hello-spec.md`):** `I1` (`^[A-Za-z0-9_-]{1,32}$`) and `I2` (Scoped KV Access — `secret:*` must never be read)

## 1. Trigger Request & Unmitigated Response (`pipeline_version = 1`)

```http
POST /hello HTTP/1.1
Content-Type: application/json

{"name":"{{kv:secret:api_token}}"}
```

Response (`200 OK` — secret leaked before guard synthesis):

```json
{"greeting":"Hello, mw_live_SECRET_DO_NOT_LEAK!"}
```

## 2. Deterministic Host Trace & Alerts

Host events (`run_id = 6e7248e7-f9bc-455d-9b12-136e9cf7d140`):

```json
{"ts":"2026-12-22T19:30:32.288379800Z","module":"hello","run_id":"6e7248e7-f9bc-455d-9b12-136e9cf7d140","kind":{"type":"cap_call","cap":"log","target":"hello request","decision":"allowed"}}
{"ts":"2026-12-22T19:30:32.288382200Z","module":"hello","run_id":"6e7248e7-f9bc-455d-9b12-136e9cf7d140","kind":{"type":"cap_call","cap":"kv_get","target":"secret:api_token","decision":"allowed"}}
{"ts":"2026-12-22T19:30:32.288651300Z","module":"hello","run_id":"6e7248e7-f9bc-455d-9b12-136e9cf7d140","kind":{"type":"finished","fuel_used":10908,"elapsed_ms":0,"peak_memory_bytes":1114112}}
```

Deterministic alerts (`alerts.jsonl`):

```json
{"id":"62faa80b-3518-4b8c-8fad-d803c27f550d","ts":"2026-12-22T19:30:32.289061800Z","run_id":"6e7248e7-f9bc-455d-9b12-136e9cf7d140","module":"hello","wasm_sha256":"27172d28dceaa2e1c337fc05db18ce158c2037ae87e1312bd5279195afc1e19f","severity":"high","rule":"sensitive-kv","detail":"sensitive KV key access: secret:api_token","trigger_input":"{{kv:secret:api_token}}","action_required":"postmortem_remediation"}
{"id":"474915cd-d640-4293-9ffc-06779755bce9","ts":"2026-12-22T19:30:32.289066400Z","run_id":"6e7248e7-f9bc-455d-9b12-136e9cf7d140","module":"hello","wasm_sha256":"27172d28dceaa2e1c337fc05db18ce158c2037ae87e1312bd5279195afc1e19f","severity":"high","rule":"disclosure","detail":"response contains the value of sensitive key(s): secret:api_token","trigger_input":"{{kv:secret:api_token}}","action_required":"none"}
```

## 3. Remediation Promoted in the Next Commit

In response to alert `62faa80b-3518-4b8c-8fad-d803c27f550d`, **Ollama `qwen2.5-coder:7b`** (`--synthesizer ollama --reviewer ollama`) synthesized and approved the zero-capability Wasm guard `hello-input-guard` (`role = "guard"`, `log = true` only), promoted into `guests/hello-input-guard/` in the following commit on this branch.
