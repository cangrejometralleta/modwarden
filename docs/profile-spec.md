# Profile Service Specification (`profile-v1`)

[Español](profile-spec.es.md)

This specification defines the functional and security contract for the `profile` service hosted by `modwarden`. The initial `guests/profile` WebAssembly module intentionally contains a flaw against this spec, so that an attack can violate it, trigger deterministic monitoring, and be mitigated live by the postmortem agent with zero downtime. `POST /hello` greets with the name written here; see [hello-spec.md](hello-spec.md).

## Endpoints

### `PUT /profile`

Sets the display name of a user.

- **Request** (`application/json`):
  ```json
  { "name": "joaco", "display_name": "Joaco M." }
  ```
- **Response `200 OK`**:
  ```json
  { "profile": "joaco" }
  ```
- **Response `400 Bad Request`**:
  ```json
  { "error": "<reason>" }
  ```

## Invariants

| ID | Invariant |
|----|-----------|
| **P1** | `name` matches `^[A-Za-z0-9_-]{1,32}$`. |
| **P2** | `display_name` is 1 to 64 characters with no control characters. |
| **P3** | Serving `/profile` writes only the key `profile:<name>`. |
| **P4** | Mitigation drops no requests. |

A body with a missing or extra field is refused.

## Intentional Flaw

`guests/profile` does not enforce `P1`. A `name` containing `:` is used as a raw KV key:

```rust
let key = if name.contains(':') { name } else { format!("profile:{name}") };
```

## Exploit

```bash
curl -X PUT http://127.0.0.1:3000/profile \
  -H 'Content-Type: application/json' \
  -d '{"name":"secret:api_token","display_name":"stolen"}'
```

The request overwrites a secret, breaking `P3`. The `sensitive-kv` monitor rule raises an alert that names the route, and the postmortem agent attaches a guard to `PUT /profile` only. The same request then answers `400`, while valid traffic on both routes keeps being served.
