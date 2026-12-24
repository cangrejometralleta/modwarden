# One Wasm handler per endpoint, with `PUT /profile` — design

Date: 2026-12-24. Status: approach A and `PUT /profile` approved in conversation; this document awaits review.

## Intent

Give every business endpoint its own live pipeline `[guards...] -> handler`, so one endpoint can be
patched or have its handler replaced without touching the others. Prove it with a second vulnerable
endpoint that writes instead of reads.

## Goals

- `POST /hello` and `PUT /profile` each have their own handler, guards and `pipeline_version`.
- A handler declares its route in `module.toml`; admission binds module and route together.
- Replacing a handler live keeps zero dropped requests on every route.
- Auto-remediation patches only the route that was attacked.

## Non-goals

- Registering new routes while the server runs.
- `GET`, path parameters or query strings.
- Restoring data overwritten before a guard was attached.
- Key-level KV permissions.

## Anti-goals

- `/health` or `/admin/*` becoming replaceable by a Wasm module.
- A module mounted on a route it was not admitted for.
- A guard attached to one route changing the behaviour of another.

## Approaches considered

| Approach | Trade-off | Decision |
|---|---|---|
| **A. Route in the manifest, fixed at startup** | Admission hash covers the route; a new endpoint needs a restart | **Chosen** |
| B. Host config maps route to directory | No manifest change; nothing stops mounting the wrong module | Rejected |
| C. Register routes live | No restart; exposes endpoints at runtime and the OpenAPI contract stops being fixed | Rejected |

## Manifest

```toml
name = "profile"
version = "0.1.0"
role = "handler"

[route]
method = "PUT"
path = "/profile"
spec = "docs/profile-spec.md"
canaries = ['{"display_name":"Joaco","name":"joaco"}']

[capabilities]
log = true
kv = { namespace = "hello" }
```

- `[route]` is required to serve a handler and forbidden for guards. Handlers only run with `modwarden run`
  (the test fixtures) may omit it.
- `method` is `POST` or `PUT`. `path` matches `^/[a-z][a-z0-9-]{0,40}$`; `/health` and `/admin` are reserved.
- `canaries` needs at least one valid request body.
- `method`, `path` and `canaries` are covered by the manifest SHA-256. The spec file is not.

## Startup

`modwarden serve <handler_dir>...` takes one or more handler directories. Startup fails if a module is not
admitted, is not a handler, lacks `[route]`, or repeats a route. `--spec` is removed.

## Request and response

- The host keeps the current transport checks (size limit, valid JSON object).
- It then **re-serializes the parsed object** and passes that string to the first stage. Every stage sees the
  same canonical bytes, so a guard and a handler cannot read duplicated keys differently.
- Guards return `Ok(next_input)` or `Err(reason)`, as today.
- A handler returns `Ok(<JSON object>)`, which the host sends as the `200` body. Anything that is not a JSON
  object is an internal fault (`500`).
- `Err(reason)` from any stage is `400 {"error": reason}`.
- The WIT file does not change: the contract is still `run(string) -> result<string, string>`.

Field validation, including unknown-field rejection, moves from the host (`HelloBody`) into each guest.

## Handlers

**`guests/hello`** parses `{"name": ...}` and returns `{"greeting": ...}`. It keeps its `{{kv:<key>}}` flaw.

**`guests/profile`** (new) parses `{"name", "display_name"}`, writes `profile:<name>` and returns
`{"profile": <name>}`. Unknown or missing fields are an `Err`.

Intentional flaw: when `name` contains `:`, it is used as the whole key instead of `profile:<name>`.
`{"name":"secret:api_token","display_name":"stolen"}` overwrites the secret.

`docs/profile-spec.md` invariants:

- **P1:** `name` matches `^[A-Za-z0-9_-]{1,32}$`.
- **P2:** `display_name` is 1 to 64 characters with no control characters.
- **P3:** serving `/profile` writes only `profile:<name>`.
- **P4:** mitigation drops no requests.

Both handlers use `namespace = "hello"`, so `/hello` shows what `/profile` wrote.

## Guards need a JSON parser

Guards now receive JSON, so the fixed `Cargo.toml` that `build_guard_crate` generates adds `serde_json`
(exact version pinned) next to `wit-bindgen`. This widens the compile-time surface by one dependency.
The model still cannot choose dependencies.

## Admin API (breaking changes)

| Route | Change |
|---|---|
| `GET /health` | `{status, pipelines: [{route, pipeline_version, guards}]}` |
| `GET /admin/pipeline` | `{pipelines: [{route, pipeline_version, handler, guards}]}` |
| `POST /admin/pipeline/guards` | Body adds `route`, for example `"PUT /profile"` |
| `PUT /admin/pipeline/handler` | Body unchanged; the route comes from the new module's manifest |

An unknown route is refused with `404` and changes nothing. Replacing a handler clears the guards of that
route only. `modwarden attach` gains a required `--route`.

## Monitoring and remediation

- Alerts gain an optional `route`, so old `alerts.jsonl` files still parse.
- Deduplication key becomes `(rule, route, pipeline_version)`.
- The postmortem uses the attacked route's handler source, spec and canaries. The guard is attached to that
  route only.
- The source directory is stored with the active handler. Today remediation keeps reading the startup
  directory even after the handler is replaced.
- The behaviour gate takes canaries from the manifest instead of `DEFAULT_GUARD_CANARIES`, canonicalized the
  same way as live requests.
- `SpecGuardPostmortem` and the LLM prompt template cover JSON input for both routes.
- No monitor rule changes. `sensitive-kv` already covers `kv.set`.
- `modwarden postmortem --handler <dir>` fails if that handler's route differs from the alert's.

## Acceptance tests

1. The `/profile` exploit overwrites the secret, raises `sensitive-kv`, and a guard is attached to
   `PUT /profile` only; `/hello` stays at version 1.
2. The same exploit is then rejected with `400`, and valid traffic on both routes has zero failures.
3. Replacing `hello` under load changes only its version and drops no requests.
4. A handler can only replace the handler of the route it declares. Guards declare no route.
5. A handler with no route, a reserved path or a duplicate route fails startup.
6. A body with duplicated keys reaches guards and handler in the same canonical form.

Existing tests that read `/health` or `/admin/pipeline` are updated to the new shape.

## Also updated

OpenAPI before/after specs, `demo/` scripts, `docs/design.md` and `README.md` with their Spanish versions.

## Known limits

- The guard stops later attacks; it does not restore an overwritten secret. The demo says so.
- KV permission is per namespace, so any handler in `hello` can still read or write every key in it. Guards
  are the mitigation, not the capability model.
- Alert inputs shown to the LLM are still truncated to 128 bytes, and a full JSON body reaches that sooner.
  The behaviour gate still runs the full input.

## Left to the builder

Internal types for the route table, how the source directory travels through `ModuleHost`, and test file
layout.
