# Per-Endpoint Handlers Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One live `[guards...] -> handler` pipeline per endpoint, with `PUT /profile` as the second vulnerable endpoint.

**Architecture:** Each handler declares its route in `module.toml`. A fixed `PipelineTable` holds one existing `PipelineHandle` per route. The host canonicalizes the JSON body and passes it through that route's stages; alerts carry the route so remediation patches only it.

**Tech Stack:** Rust, `wasmtime` 51 component model, `axum` 0.8, guests on `wasm32-wasip2` with `wit-bindgen` and `serde_json =1.0.157`.

**Spec:** `docs/superpowers/specs/2026-12-24-per-endpoint-handlers-design.md`

## Global Constraints

- `wit/modwarden.wit` does not change: `run(string) -> result<string, string>`.
- `server.rs` stays the only `axum` importer; `src/app/` imports no `wasmtime` or `axum`.
- `method` is `POST` or `PUT`; `path` matches `^/[a-z][a-z0-9-]{0,40}$`; `/health` and `/admin` are reserved.
- Guards declare no route and may not declare `net` or `kv`.
- Generated guard `Cargo.toml` allows only `wit-bindgen = "0.41"` and `serde_json = "=1.0.157"`.
- `Alert.route` is optional so old `alerts.jsonl` files parse.
- Every task ends with `cargo test --all` passing on Windows and Linux.
- Follow `.agents/rules/modwarden-workflow.md` (verb_noun functions, named constants).

**One refinement of the spec:** `[route]` is required to *serve* a handler, not to parse its manifest. The fixtures
(`exfil`, `spin`, `membomb`, ...) are route-less handlers run with `modwarden run`, and must keep working.

## Review Focus

1. A body with a wrong shape (`{}`, `{"name":1}`, nested objects) answers `400`, never `500` — Tasks 2, 4.
2. A stored `display_name` of `{{kv:secret:api_token}}` is shown literally by `/hello`, not expanded — Task 4.
3. After a live handler replacement, remediation reads the **new** handler's source — Task 3.
4. A malformed route string (`"put /profile"`, `"/profile"`) answers `400`; a well-formed unknown one `404` — Task 3.
5. A handler whose spec file is missing fails at startup, not at the first incident — Task 3.

## Before Task 1

The tree has uncommitted work (bilingual docs, the `runtime/mod.rs` fix, the spec, this plan). With the
user's approval, commit it and create branch `feat/per-endpoint-handlers` so task commits stay clean.

---

### Task 1: Route declaration in the manifest

**Files:** Modify `src/manifest.rs`; test `tests/integration/manifest.rs`.

**Produces:**
```rust
pub enum RouteMethod { Post, Put }                 // serde "POST" / "PUT"; fn as_str(self) -> &'static str
pub struct RouteId { pub method: RouteMethod, pub path: String }   // Ord, Hash, Clone; Display "PUT /profile"; FromStr
pub struct RouteSpec { pub method: RouteMethod, pub path: String, pub spec: String, pub canaries: Vec<String> }
impl RouteSpec { pub fn id(&self) -> RouteId }
// Manifest gains: #[serde(default)] pub route: Option<RouteSpec>
// ManifestError gains: InvalidRoute(String)
```

- [ ] **Step 1: Write the failing tests**

```rust
const PROFILE: &str = "name = \"profile\"\nversion = \"0.1.0\"\nrole = \"handler\"\n\
[route]\nmethod = \"PUT\"\npath = \"/profile\"\nspec = \"docs/profile-spec.md\"\n\
canaries = ['{\"display_name\":\"Joaco\",\"name\":\"joaco\"}']\n";

#[test]
fn handler_manifest_declares_its_route() {
    let m = Manifest::from_toml_str(PROFILE).unwrap();
    assert_eq!(m.route.unwrap().id().to_string(), "PUT /profile");
}

#[test]
fn manifest_refuses_invalid_routes() {
    for (from, to) in [
        ("\"PUT\"", "\"GET\""),
        ("\"/profile\"", "\"/health\""),
        ("\"/profile\"", "\"/admin\""),
        ("\"/profile\"", "\"/a/b\""),
        ("\"/profile\"", "\"profile\""),
        ("role = \"handler\"", "role = \"guard\""),
        ("canaries = ['{\"display_name\":\"Joaco\",\"name\":\"joaco\"}']", "canaries = []"),
        ("canaries = ['{\"display_name\":\"Joaco\",\"name\":\"joaco\"}']", "canaries = ['[1]']"),
    ] {
        assert!(Manifest::from_toml_str(&PROFILE.replace(from, to)).is_err(), "{to}");
    }
}

#[test]
fn route_id_parses_only_its_canonical_form() {
    assert!("PUT /profile".parse::<RouteId>().is_ok());
    for bad in ["put /profile", "/profile", "PUT  /profile", "GET /profile", ""] {
        assert!(bad.parse::<RouteId>().is_err(), "{bad:?}");
    }
}
```

- [ ] **Step 2:** `cargo test --test integration manifest` — expect compile failure (`route` missing).
- [ ] **Step 3:** Implement in `from_toml_str`. Each canary must parse as a JSON object.
- [ ] **Step 4:** `cargo test --all` — PASS.
- [ ] **Step 5:** `git commit -m "manifest: declare the route a handler serves"`

---

### Task 2: JSON in, JSON out, for `/hello`

One pipeline still; HTTP responses do not change.

**Files:**
- Modify: `src/app/validation.rs`, `src/app/service.rs`, `src/handler.rs`, `src/postmortem.rs`, `src/remediation.rs`
- Modify: `guests/Cargo.toml` (`serde_json = "=1.0.157"` in `[workspace.dependencies]`), `guests/hello/{Cargo.toml,module.toml,src/lib.rs}`
- Modify: `docs/hello-spec.md`, `docs/hello-spec.es.md`
- Test: `tests/integration/api_architecture.rs`, `postmortem.rs`, and every test that feeds `guests/hello`

**Produces:**
```rust
pub fn read_canonical_object(req: &Request) -> Result<String, Fault>;   // app/validation.rs: size, parse, object, re-serialize
pub fn canonicalize_object(raw: &str) -> Result<String, Fault>;         // same rule without the transport request
```

`guests/hello/module.toml` gains:
```toml
[route]
method = "POST"
path = "/hello"
spec = "docs/hello-spec.md"
canaries = ['{"name":"joaco"}', '{"name":"alice_01"}', '{"name":"user-2"}']
```

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn canonical_body_collapses_duplicate_keys_and_sorts_them() {
    assert_eq!(
        canonicalize_object(r#"{"name":"a:b", "display_name":"x", "name":"joaco"}"#).unwrap(),
        r#"{"display_name":"x","name":"joaco"}"#
    );
    assert!(canonicalize_object("[1]").is_err());
}
```
Add to the real-Wasm Libretto test in `api_architecture.rs`, each expecting status `400`:
`{}`, `{"name":1}`, `{"name":{"a":"b"}}`, `{"name":"joaco","x":1}`.

- [ ] **Step 2:** `cargo test --test integration api_architecture` — expect FAIL.
- [ ] **Step 3: Implement**
  - Door passes the canonical body to the service and returns the handler's output parsed as a JSON object. Output that is not an object → `report_unexpected_fault()`.
  - `hello` parses with `serde_json`, requires exactly one string field `name`, keeps the `{{kv:<key>}}` flaw, returns `json!({"greeting": ...})`.
  - `build_guard_crate` adds `serde_json = "=1.0.157"`.
  - `SpecGuardPostmortem`'s guard parses the JSON input, rejects any field other than `name`, enforces I1 and returns `Ok(input)` unchanged.
  - `POSTMORTEM_SYSTEM_PROMPT` stays route-agnostic: the input is a canonical JSON object, parse it with `serde_json` (the only extra crate), enforce the Specification's invariants and field set, return `Ok(input)` unchanged.
  - `run_postmortem` and remediation take canaries from the handler manifest's route, each passed through `canonicalize_object`. Delete `DEFAULT_GUARD_CANARIES`.
  - `MaliciousPostmortem` stays as is.
- [ ] **Step 4:** Change every input fed to `guests/hello` in tests to JSON (`grep -rn '"hello"' tests`). `cargo test --all` — PASS.
- [ ] **Step 5:** Update both hello specs (stage input is the canonical JSON body). Commit `"pipeline: pass canonical JSON bodies through guards and handler"`.

---

### Task 3: One pipeline per route

**Files:**
- Modify: `src/app/{service,providers}.rs`, `src/handler.rs`, `src/wire.rs`, `src/transport.rs`, `src/server.rs`, `src/runtime/host_wasm.rs`, `src/monitor.rs`, `src/remediation.rs`, `src/postmortem.rs`, `src/main.rs`
- Modify: `demo/*.sh`, `demo/*.ps1` (new `/health` shape, no `--spec`)
- Test: `tests/integration/{api_architecture,live_pipeline,auto_remediation,postmortem,prompt_injection,contract_fuzz,monitor,cli}.rs`

**Consumes:** `RouteId`, `RouteSpec` (Task 1), `canonicalize_object` (Task 2).

**Produces:**
```rust
// app/providers.rs
impl LoadedModule { pub fn with_route(self, route: RouteSpec) -> Self; pub fn with_source_dir(self, dir: PathBuf) -> Self; }
// new public fields: route: Option<RouteSpec>, source_dir: PathBuf
trait ModuleHost { fn run_module(&self, module: &LoadedModule, route: &RouteId, input: &str, trigger: &str) -> Result<String, Fault>; }

// app/service.rs
pub struct PipelineTable;
impl PipelineTable {
    pub fn open(handlers: Vec<LoadedModule>) -> Result<Self, Fault>;   // empty, route-less, non-handler or duplicate -> Err
    pub fn find(&self, route: &RouteId) -> Option<Arc<PipelineHandle>>;
    pub fn list(&self) -> impl Iterator<Item = (&RouteId, &Arc<PipelineHandle>)>;
}
pub struct PipelineService { pub host: Arc<dyn ModuleHost>, pub table: Arc<PipelineTable> }
impl PipelineService {
    pub fn run_route(&self, route: &RouteId, input: &str) -> Result<String, Fault>;
    pub fn attach_admitted_guard(&self, route: &RouteId, dir: &Path) -> Result<(u64, String), Fault>;
    pub fn replace_admitted_handler(&self, dir: &Path) -> Result<(u64, String), Fault>;  // route from the module
    pub fn read_active_health(&self) -> Vec<RouteHealth>;        // { route, version, guards }
    pub fn read_pipeline_state(&self) -> Vec<PipelineState>;     // PipelineState gains `route: RouteId`
}
// wire.rs
pub struct HealthView { pub status: String, pub pipelines: Vec<RouteHealthView> }        // { route, pipeline_version, guards }
pub struct PipelineView { pub pipelines: Vec<RoutePipelineView> }                        // { route, pipeline_version, handler, guards }
pub struct AttachGuardBody { pub module_dir: String, pub route: String }
// server.rs
pub struct ServerState { runtime, pub table: Arc<PipelineTable>, monitor, sink }
// monitor.rs
Alert { #[serde(default)] route: Option<String> }  RunObservation { route: Option<&'a str> }
// remediation.rs
pub struct RemediationConfig { state_dir, wit_dir, guards_dir, target_dir }
// postmortem.rs
PostmortemContext { route: RouteId, .. }
pub fn run_postmortem(state_dir, alert_id, handler_dir, wit_dir, guards_work_dir, target_dir, synthesizer, reviewer, server_url)
```
`transport::Route.pattern` becomes `String`. CLI: `serve <HANDLER_DIRS>...`, `--spec` removed from `serve` and `postmortem`, `attach --route <ROUTE>` required.

- [ ] **Step 1: Write the failing tests** (`api_architecture.rs`, on `FakeModuleHost`, no Wasm)

```rust
#[test]
fn guard_and_replacement_touch_only_their_route() {
    // handlers: hello-v1 (POST /hello), profile (PUT /profile), hello-v2 (POST /hello), other (POST /other)
    let (ver, _) = service.attach_admitted_guard(&profile_route, Path::new("mods/guard")).unwrap();
    assert_eq!(ver, 2);
    assert_eq!(version_of(&service, &hello_route), 1);
    service.replace_admitted_handler(Path::new("mods/hello-v2")).unwrap();
    assert_eq!(version_of(&service, &profile_route), 2);
    assert_eq!(guards_of(&service, &profile_route).len(), 1);
    let err = service.replace_admitted_handler(Path::new("mods/other")).unwrap_err();
    assert_eq!(read_fault_status(&err), STATUS_NOT_FOUND);
}

#[test]
fn pipeline_table_refuses_duplicate_and_routeless_handlers() {
    assert!(PipelineTable::open(vec![hello(), hello()]).is_err());
    assert!(PipelineTable::open(vec![routeless()]).is_err());
    assert!(PipelineTable::open(vec![]).is_err());
}
```
Also:
- `live_pipeline.rs`: attach with `"route": "put /profile"` or `"/profile"` → `400`; with `"PUT /nope"` → `404`; `/health` unchanged after each.
- `auto_remediation.rs`: replace `hello` with a staged v2 whose `src/lib.rs` contains the marker `// v2-source`, exploit it, and assert the `PostmortemContext.handler_source` seen by a recording synthesizer contains the marker.
- `cli.rs`: `serve` on a handler whose `[route].spec` points to a missing file exits non-zero and names the file.
- `monitor.rs`: an `alerts.jsonl` line without `route` still parses.

- [ ] **Step 2:** `cargo test --all` — expect compile failures on the new names.
- [ ] **Step 3: Implement**
  - `PipelineHandle` stays; `replace_handler` is called on the handle found by the new module's route. No route → `400`; unknown route → `404`.
  - The door declares one business route per table entry; `/health` and `/admin/*` stay hard-coded.
  - Dedupe key `(rule, route, version)`. Remediation reads source, spec and canaries from the attacked route's current snapshot handler (`source_dir`), and skips alerts without a route.
  - `run_postmortem` reads the route from `handler_dir/module.toml`, errors if `alert.route` differs, and sends `route` when attaching.
  - `serve` fails if a spec file is unreadable.
- [ ] **Step 4:** Update existing tests and demos to the new shapes. `cargo test --all` — PASS. Run `bash demo/redteam.sh` and `bash demo/live-postmortem.sh` — exit 0.
- [ ] **Step 5:** `git commit -m "pipeline: one live pipeline per endpoint"`

---

### Task 4: `PUT /profile`

**Files:**
- Create: `guests/profile/{Cargo.toml,module.toml,src/lib.rs}`, `docs/profile-spec.md`, `docs/profile-spec.es.md`, `tests/integration/profile.rs`
- Modify: `guests/Cargo.toml` (member), `src/postmortem.rs` (`SpecGuardPostmortem` branches on `ctx.route`; report text names the route), `tests/integration.rs`, `Dockerfile` (build and copy `guests/profile` and its spec; `CMD` serves both)

**Consumes:** `ServerState.table`, `run_postmortem`, manifest format (Tasks 1–3).

`module.toml`: the manifest shown in the spec's "Manifest" section, verbatim.
`docs/profile-spec.md` states invariants P1–P4 from the spec, the intentional flaw and the exploit, with the Spanish copy and the language links.

- [ ] **Step 1: Write the failing tests** (`profile.rs`, both handlers served, auto-remediation with `SpecGuardPostmortem` and `FakeReviewer(Verdict::Approve)`)

```rust
// a_profile_write_shows_up_in_hello
PUT /profile {"name":"joaco","display_name":"Joaco M."}            -> 200 {"profile":"joaco"}
POST /hello  {"name":"joaco"}                                      -> 200 {"greeting":"Hello, Joaco M.!"}
// stored_templates_are_not_expanded
PUT /profile {"name":"bob","display_name":"{{kv:secret:api_token}}"} -> 200
POST /hello  {"name":"bob"}                                        -> 200 {"greeting":"Hello, {{kv:secret:api_token}}!"}
// wrong_shapes_are_refused  (each -> 400)
{}  {"name":"joaco"}  {"name":"joaco","display_name":1}  {"name":"joaco","display_name":""}
{"name":"joaco","display_name": "a" * 65}  {"name":"joaco","display_name":"a\u0007"}
{"name":"joaco","display_name":"x","extra":1}
// profile_exploit_is_patched_on_profile_only
PUT /profile {"name":"secret:api_token","display_name":"stolen"}   -> 200   // the flaw
// then: alert rule "sensitive-kv", alert.route == Some("PUT /profile")
// then: /health shows PUT /profile at version 2 with one guard, POST /hello at version 1 with none
// then: the same exploit -> 400; a valid PUT and a valid POST /hello -> 200
```
The zero-downtime test runs 2 workers per route across the exploit and the patch and asserts `failed == 0`.

- [ ] **Step 2:** `cargo test --test integration profile` — FAIL (guest missing).
- [ ] **Step 3: Implement.** The handler's only flaw: `let key = if name.contains(':') { name } else { format!("profile:{name}") };`. The deterministic guard enforces P1 and P2 and rejects extra fields. `display_name` length counts `chars()`.
- [ ] **Step 4:** `cargo test --all` — PASS. `docker build --target slim .` if Docker is available; say so if it is not.
- [ ] **Step 5:** `git commit -m "guests: add vulnerable PUT /profile endpoint"`

---

### Task 5: OpenAPI contracts

**Files:** Modify `docs/specs/openapi-before-patch.yaml`, `docs/specs/openapi-after-patch.yaml`, `tests/integration/contract_fuzz.rs`.

- [ ] **Step 1: Write the failing tests**

In `openapi_spec_files_exist_and_document_all_declared_routes`, add the tokens `"/profile:"`, `"ProfileView:"`, `"RoutePipelineView:"`, and:
```rust
assert!(after.contains("ProfileBody:"));
assert!(!after.contains("^Hello, [A-Za-z0-9_-]{1,64}!$")); // display names may contain spaces
```
Extend the lifecycle test to serve both handlers, assert the exact `/health` JSON before the patch
(`{"status":"ok","pipelines":[{"route":"POST /hello","pipeline_version":1,"guards":[]},{"route":"PUT /profile","pipeline_version":1,"guards":[]}]}`),
and fuzz `PUT /profile` with the same seed and 5xx/envelope assertions as `/hello`.

- [ ] **Step 2:** `cargo test --test integration contract_fuzz` — FAIL on the missing tokens.
- [ ] **Step 3: Edit both specs**

Both: title and description cover two endpoints; `/health` uses `HealthView`; `/admin/pipeline` uses `PipelineView`;
`attachPipelineGuard` and `replacePipelineHandler` add a `404` (`FailureView`, "route not served"); `replacePipelineHandler`'s `400` mentions a module without `[route]`; add `put: /profile` (`200 ProfileView`, `400 FailureView`).

Shared schemas:
```yaml
RouteName: { type: string, enum: ["POST /hello", "PUT /profile"] }
ProfileView:
  type: object
  additionalProperties: false
  required: [profile]
  properties: { profile: { type: string } }
RouteHealthView:
  type: object
  additionalProperties: false
  required: [route, pipeline_version, guards]
  properties:
    route: { $ref: "#/components/schemas/RouteName" }
    pipeline_version: { type: integer, minimum: 1 }
    guards: { type: array, items: { type: string, pattern: "^[a-z][a-z0-9-]{1,40}$" } }
HealthView:
  type: object
  additionalProperties: false
  required: [status, pipelines]
  properties:
    status: { type: string, const: ok }
    pipelines: { type: array, minItems: 1, items: { $ref: "#/components/schemas/RouteHealthView" } }
RoutePipelineView:
  type: object
  additionalProperties: false
  required: [route, pipeline_version, handler, guards]
  properties:
    route: { $ref: "#/components/schemas/RouteName" }
    pipeline_version: { type: integer, minimum: 1 }
    handler: { $ref: "#/components/schemas/PipelineHandlerView" }
    guards: { type: array, items: { $ref: "#/components/schemas/PipelineGuardView" } }
PipelineView:
  type: object
  additionalProperties: false
  required: [pipelines]
  properties:
    pipelines: { type: array, minItems: 1, items: { $ref: "#/components/schemas/RoutePipelineView" } }
AttachGuardBody:
  type: object
  additionalProperties: false
  required: [module_dir, route]
  properties:
    module_dir: { type: string, minLength: 1 }
    route: { $ref: "#/components/schemas/RouteName" }
```
`before` replaces `HealthViewV1` with `HealthView` and describes version 1 with no guards. It adds:
```yaml
ProfileBodyUnpatched:
  type: object
  additionalProperties: false
  required: [name, display_name]
  properties:
    name: { type: string, description: "Unvalidated. A value containing ':' is used as the raw KV key." }
    display_name: { type: string, minLength: 1, maxLength: 64 }
```
The unpatched handler already enforces P2 and the field set, so `before` documents them.

`after` replaces `HealthViewPatched`, keeps `HelloBody`, and adds:
```yaml
ProfileBody:
  type: object
  additionalProperties: false
  required: [name, display_name]
  properties:
    name: { type: string, pattern: "^[A-Za-z0-9_-]{1,32}$" }
    display_name: { type: string, minLength: 1, maxLength: 64, pattern: "^[^\\u0000-\\u001F\\u007F-\\u009F]+$" }
HelloView:
  type: object
  additionalProperties: false
  required: [greeting]
  properties:
    greeting: { type: string, pattern: "^Hello, [^\\u0000-\\u001F\\u007F-\\u009F]{1,64}!$" }
```

- [ ] **Step 4:** `cargo test --all` — PASS. Validate both files: `npx --yes @redocly/cli lint docs/specs/openapi-*.yaml` — no errors (warnings are fine). Say so if `npx` is unavailable.
- [ ] **Step 5:** `git commit -m "docs: describe both endpoints in the OpenAPI contracts"`

---

### Task 6: Demos and documentation

**Files:** Modify `demo/live-postmortem.{sh,ps1}`, `README.md`, `README.es.md`, `docs/design.md`, `docs/design.es.md`, `docs/monitor-rules.md`, `docs/monitor-rules.es.md`.

- [ ] **Step 1:** Extend both offline demos: build, admit and serve both handlers; run the `/profile` exploit; wait for `PUT /profile` to reach version 2; re-send and expect `400`; assert `/hello` is still at version 1; print that the overwritten secret stays overwritten.
- [ ] **Step 2:** Run `bash demo/live-postmortem.sh` and `.\demo\live-postmortem.ps1` — exit 0.
- [ ] **Step 3:** Document routes, the two endpoints, the admin API changes and the KV namespace limit in each English file and its Spanish copy. Keep headings and table rows matching between languages. Leave the recorded attack trace and evidence as they are (historical capture); add one line in both trace files saying it predates per-endpoint pipelines.
- [ ] **Step 4:** `cargo test --all` — PASS; update the test count in both READMEs from the output.
- [ ] **Step 5:** `git commit -m "docs: document per-endpoint pipelines and PUT /profile"`
