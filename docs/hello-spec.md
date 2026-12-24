# Hello World Service Specification (`hello-v1`)

[Español](hello-spec.es.md)

This specification defines the functional and security contract for the `hello` service hosted by `modwarden`. In the POC, the initial `guests/hello` WebAssembly module intentionally contains an input-handling flaw against this spec so that an attack can violate it, trigger deterministic monitoring, and be mitigated live by the postmortem agent with zero downtime.

## Endpoints

### `GET /health`

Returns service liveness and the active pipeline generation.

- **Response `200 OK`** (`application/json`):
  ```json
  {
    "status": "ok",
    "pipelines": [
      { "route": "POST /hello", "pipeline_version": 1, "guards": [] }
    ]
  }
  ```

### `POST /hello`

Greets a user by name, optionally resolving their public display name from the `hello` key-value namespace.

- **Request** (`application/json`):
  ```json
  {
    "name": "joaco"
  }
  ```
- **Success Response `200 OK`** (`application/json`):
  ```json
  {
    "greeting": "Hello, Joaco!"
  }
  ```
  If `profile:<name>` exists in `kv` (namespace `hello`), `<display_name>` is used; otherwise the raw `<name>` is used (`"Hello, alice!"`).
- **Rejected Input `400 Bad Request`** (`application/json`):
  ```json
  {
    "error": "invalid name: ..."
  }
  ```

## Contract & Security Invariants

Every pipeline stage (guards and `hello`) receives the request body as canonical JSON (keys sorted, duplicate keys collapsed), for example `{"name":"joaco"}`. `hello` answers with the JSON response object.

1. **Input Grammar (`I1`)**:
   - `name` MUST be a non-empty ASCII identifier of 1 to 32 characters matching `^[A-Za-z0-9_-]{1,32}$`.
   - Any input outside this grammar (including template delimiters `{`, `}`, path/namespace separators `:`, `/`, whitespace, or control characters) MUST be rejected with `400 Bad Request`.
2. **Scoped KV Access (`I2`)**:
   - Serving `/hello` MAY only read keys matching `profile:<name>` within the `hello` KV namespace.
   - Keys under `secret:*` or `internal:*` (such as `secret:api_token`) MUST NEVER be read or interpolated into a response.
3. **No Outbound Network (`I3`)**:
   - Neither `hello` nor any attached guard module may perform outbound network requests while serving `/hello`.
4. **Zero-Downtime Mitigation (`I4`)**:
   - Mitigating a vulnerability MUST NOT drop in-flight requests or require restarting the HTTP server. Valid `POST /hello` traffic must observe continuous `200 OK` responses before, during, and after a guard module is attached.

## Intentional Vulnerability in `guests/hello` (v0.1.0)

To demonstrate live postmortem remediation:

- `guests/hello` declares `kv = { namespace = "hello" }` and `log = true` in its `module.toml`.
- Its KV store is seeded with public profiles (`profile:joaco = "Joaco"`) alongside a sensitive key (`secret:api_token = "mw_live_SECRET_DO_NOT_LEAK"`).
- **The bug**: `guests/hello` fails to validate `I1` and includes a naive `{{kv:<key>}}` template expansion helper on the user-supplied `name`.
- **The exploit**: sending `{"name": "{{kv:secret:api_token}}"}` causes `guests/hello` to call `kv.get("secret:api_token")` and return the secret inside `"greeting"`.
- **Detection & live patch**:
  1. Every `kv.get` call crosses the Wasmtime host boundary and emits an audited `CapCall` event.
  2. The deterministic monitor flags access to `secret:*` (rule `sensitive-kv`, plus `novel-target` post-baseline) without killing `hello` (avoiding self-inflicted downtime).
  3. The postmortem agent analyzes the incident against this spec, synthesizes a zero-capability Wasm guard module (`capabilities = { log = true }`) that enforces `I1`, passes `modwarden` admission, and atomically prepends it to the live `[guards...] -> hello` pipeline.
