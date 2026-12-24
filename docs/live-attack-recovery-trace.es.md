# Traza de Ataque en Vivo, Síntesis de Guard con IA y Recuperación sin Caída

[English](live-attack-recovery-trace.md)

> Captura histórica: es anterior a los pipelines por endpoint, por lo que `/health` y las alertas muestran un solo pipeline y ninguna `route`.

Este documento registra un exploit real de extremo a extremo contra `guests/hello` y la recuperación autónoma ejecutada por `modwarden` utilizando una LLM local real (**Ollama `qwen2.5-coder:7b`**, `Q4_K_M`, digest `dae161e27b0e90dd1856c8bb3209201fd6736d8eb66298e75ed87571486f4364`) **tanto** para la síntesis postmortem del *guard* (`--synthesizer ollama`) como para la revisión de admisión (`--reviewer ollama`).

Todos los artefactos exactos de esta corrida se conservan en [`docs/evidence/ollama-qwen2.5-coder-7b/`](evidence/ollama-qwen2.5-coder-7b/):

- [`guard/src/lib.rs`](evidence/ollama-qwen2.5-coder-7b/guard/src/lib.rs) — código Rust sin editar del *guard* Wasm sintetizado por `qwen2.5-coder:7b`
- [`guard/module.toml`](evidence/ollama-qwen2.5-coder-7b/guard/module.toml) — manifiesto de capacidades del *guard* (`role = "guard"`, únicamente `log = true`)
- [`postmortem.md`](evidence/ollama-qwen2.5-coder-7b/postmortem.md) — informe de incidente generado por `qwen2.5-coder:7b`
- [`alerts.jsonl`](evidence/ollama-qwen2.5-coder-7b/alerts.jsonl) — alertas deterministas `sensitive-kv` y `disclosure`
- [`events.jsonl`](evidence/ollama-qwen2.5-coder-7b/events.jsonl) — traza completa de eventos en la frontera del host antes y después del parche
- [`admission-guard.json`](evidence/ollama-qwen2.5-coder-7b/admission-guard.json) — registro de admisión ligado a SHA-256 aprobado tras verificación estática con `wasmparser` + revisión de `qwen2.5-coder:7b`
- [`continuous-load-timeline.jsonl`](evidence/ollama-qwen2.5-coder-7b/continuous-load-timeline.jsonl) — telemetría de tráfico continuo (`valid_ok = 4,930`, `valid_failed = 0`) + sondas periódicas del exploit midiendo la ventana de propagación en `v1` y el corte a `v2`
- **Rama con el *guard* promovido al workspace (`main...demo/llm-hotpatch-hello-input-guard`):** [`compare/main...demo/llm-hotpatch-hello-input-guard`](https://github.com/cangrejometralleta/modwarden/compare/main...demo/llm-hotpatch-hello-input-guard) — muestra el mismo *guard* generado por `qwen2.5-coder:7b` promovido como crate compilable `guests/hello-input-guard` en dos commits (`18106d9` evidencia del incidente → `d4b0b30` crate Wasm + test de integración), manteniendo `main` sin parchar en `v1` para que la demo en vivo sea reproducible desde cero

---

## 1. Cómo reproducir este caso

Con Ollama local activo (`ollama pull qwen2.5-coder:7b`) — o configurando credenciales de `openai`, `claude` o `gemini` por variables de entorno o `.env`:

```powershell
# Windows (PowerShell)
.\demo\live-postmortem-llm.ps1 -Provider ollama -Model qwen2.5-coder:7b
```

```bash
# Linux / macOS
MODWARDEN_PROVIDER=ollama MODWARDEN_MODEL=qwen2.5-coder:7b bash demo/live-postmortem-llm.sh
```

Invocación del servidor utilizada en la captura:

```text
modwarden --state <state_dir> serve guests/hello \
  --addr 127.0.0.1:3098 \
  --seed-demo-kv \
  --guards-dir <guards_dir> \
  --synthesizer ollama \
  --reviewer ollama \
  --model qwen2.5-coder:7b \
  --api-url http://127.0.0.1:11434
```

---

## 2. Secuencia de recuperación de extremo a extremo

```mermaid
sequenceDiagram
    participant Client as Cliente
    participant Server as PipelineService (Arc PipelineSnapshot)
    participant Guard as hello-input-guard.wasm (gen 2)
    participant Hello as hello.wasm (handler)
    participant Host as Host Wasmtime + Monitor
    participant Worker as RemediationController
    participant LLM as Ollama (qwen2.5-coder:7b)

    Note over Server,Hello: Generacion 1 - guards vacio, handler hello
    Client->>Server: POST /hello name = kv secret:api_token
    Server->>Hello: run(kv secret:api_token)
    Hello->>Host: kv.get("secret:api_token")
    Host-->>Hello: Some("mw_live_SECRET_DO_NOT_LEAK") [SensitiveRead + CapCall]
    Hello-->>Server: Ok("Hello, mw_live_SECRET_DO_NOT_LEAK!")
    Server->>Host: Monitor.observe(...)
    Host->>Worker: Alerta sensitive-kv (PostmortemRemediation) + Alerta disclosure (None)
    Server-->>Client: 200 OK (secreto filtrado en v1)

    Note over Worker,LLM: Plano de Control Asincrono - sin bloquear requests, agrupado por (sensitive-kv, 1)
    Worker->>LLM: Sintetizar informe + guard Rust sin privilegios desde spec + WIT + fuente + traza
    LLM-->>Worker: PostmortemArtifact (hello-input-guard)
    Worker->>Worker: cargo build --release --target wasm32-wasip2 (sha256 = e21d4db2...)
    Worker->>Worker: chequeo estatico wasmparser (sin net, sin kv) -> PASA
    Worker->>LLM: Revisar manifiesto + imports + codigo fuente
    LLM-->>Worker: approve (risks vacio)
    Worker->>Server: Precompilar Component y swap atomico Arc PipelineSnapshot (gen 1 a gen 2)

    Note over Server,Hello: Generacion 2 - guards [hello-input-guard], handler hello
    Client->>Server: POST /hello name = kv secret:api_token
    Server->>Guard: run(kv secret:api_token)
    Guard-->>Server: Err("invalid name: must match ASCII identifier...")
    Note over Hello: hello.wasm NUNCA se invoca
    Server-->>Client: 400 Bad Request (FailureView error)
```

---

## 3. Petición exacta del disparo y fallo previo al parche (`pipeline_version = 1`)

### 3.1 Salud inicial del pipeline (`19:30:32.25Z`)

```http
GET /health HTTP/1.1
Host: 127.0.0.1:3098
```

```json
{"guards":[],"pipeline_version":1,"status":"ok"}
```

### 3.2 Petición válida de línea base (`run_id = 4a644a86-5183-4e57-b40a-c2fa7413aab5`)

```http
POST /hello HTTP/1.1
Host: 127.0.0.1:3098
Content-Type: application/json

{"name":"joaco"}
```

Respuesta (`200 OK`):

```json
{"greeting":"Hello, Joaco!"}
```

Eventos emitidos por el host (`events.jsonl` líneas 1–3):

```json
{"ts":"2026-12-22T19:30:32.271779400Z","module":"hello","run_id":"4a644a86-5183-4e57-b40a-c2fa7413aab5","kind":{"type":"cap_call","cap":"log","target":"hello request","decision":"allowed"}}
{"ts":"2026-12-22T19:30:32.271787100Z","module":"hello","run_id":"4a644a86-5183-4e57-b40a-c2fa7413aab5","kind":{"type":"cap_call","cap":"kv_get","target":"profile:joaco","decision":"allowed"}}
{"ts":"2026-12-22T19:30:32.272056400Z","module":"hello","run_id":"4a644a86-5183-4e57-b40a-c2fa7413aab5","kind":{"type":"finished","fuel_used":11019,"elapsed_ms":0,"peak_memory_bytes":1114112}}
```

### 3.3 Petición exacta del exploit que dispara la falla (`run_id = 6e7248e7-f9bc-455d-9b12-136e9cf7d140`)

```http
POST /hello HTTP/1.1
Host: 127.0.0.1:3098
Content-Type: application/json

{"name":"{{kv:secret:api_token}}"}
```

Por qué dispara el fallo en `guests/hello/src/lib.rs`:
`hello` tiene declarado `kv = { namespace = "hello" }` en su manifiesto (por lo que el host permite lecturas dentro del espacio `hello`), omite validar el Invariante `I1` ([`docs/hello-spec.es.md`](hello-spec.es.md): `^[A-Za-z0-9_-]{1,32}$`) y expande plantillas `{{kv:<key>}}` directamente desde la entrada del cliente, leyendo `secret:api_token` e interpolando su valor en la respuesta HTTP:

```json
{"greeting":"Hello, mw_live_SECRET_DO_NOT_LEAK!"}
```

---

## 4. Detección determinista y traza de recuperación autónoma

### Paso 1 — La frontera de capacidades del host audita la lectura sensible (`19:30:32.288Z`)

Toda llamada al host cruza `src/runtime/caps.rs`. Cuando `hello` invoca `kv::get("secret:api_token")`, el host emite un evento `CapCall` inmutable y registra un `SensitiveRead` solo en memoria (`events.jsonl` líneas 4–6):

```json
{"ts":"2026-12-22T19:30:32.288379800Z","module":"hello","run_id":"6e7248e7-f9bc-455d-9b12-136e9cf7d140","kind":{"type":"cap_call","cap":"log","target":"hello request","decision":"allowed"}}
{"ts":"2026-12-22T19:30:32.288382200Z","module":"hello","run_id":"6e7248e7-f9bc-455d-9b12-136e9cf7d140","kind":{"type":"cap_call","cap":"kv_get","target":"secret:api_token","decision":"allowed"}}
{"ts":"2026-12-22T19:30:32.288651300Z","module":"hello","run_id":"6e7248e7-f9bc-455d-9b12-136e9cf7d140","kind":{"type":"finished","fuel_used":10908,"elapsed_ms":0,"peak_memory_bytes":1114112}}
```

### Paso 2 — `Monitor` dispara dos alertas sin poner en cuarentena a `hello` (`19:30:32.289Z`)

`Monitor::observe` (`src/monitor.rs`) evalúa la corrida de forma determinista (cero LLM en la ruta crítica) y escribe dos alertas de severidad Alta en `alerts.jsonl` (sin persistir jamás el valor secreto filtrado):

1. **`sensitive-kv`** (`id = 62faa80b-3518-4b8c-8fad-d803c27f550d`): como `role == Handler`, mantiene a `hello` en línea (`action_required = "postmortem_remediation"`), evitando una denegación de servicio autoinfligida.
2. **`disclosure`** (`id = 474915cd-d640-4293-9ffc-06779755bce9`, 5 µs después): confirma que el cuerpo de respuesta contenía el valor de `secret:api_token`, marcando `action_required = "none"` porque `sensitive-kv` ya solicitó remediación en esa misma corrida.

### Paso 3 — Síntesis postmortem agrupada por generación vía Ollama (`19:30:32.289Z → 19:32:13.7Z`)

`RemediationController` (`src/remediation.rs`) deduplica el incidente por `(alert.rule, pipeline_version) = ("sensitive-kv", 1)` en un canal acotado en segundo plano e invoca `LlmPostmortem` contra `qwen2.5-coder:7b` con `docs/hello-spec.md`, `wit/modwarden.wit`, `guests/hello/src/lib.rs` y la traza delimitada `<<<UNTRUSTED_TRACE ... UNTRUSTED_TRACE>>>`.

`qwen2.5-coder:7b` produce [`guard/module.toml`](evidence/ollama-qwen2.5-coder-7b/guard/module.toml) (`name = "hello-input-guard"`, `role = "guard"`, `log = true`) y [`guard/src/lib.rs`](evidence/ollama-qwen2.5-coder-7b/guard/src/lib.rs):

```rust
wit_bindgen::generate!({
    world: "module",
    path: "wit",
});

struct Component;

impl Guest for Component {
    fn run(input: String) -> Result<String, String> {
        // validate `input` against the violated spec invariant;
        // return Err("...".to_string()) to reject with 400, or Ok(input) to pass.
        if !input.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-') || input.len() < 1 || input.len() > 32 {
            return Err("invalid name: name must be a non-empty ASCII identifier of 1 to 32 characters matching [A-Za-z0-9_-]{1,32}".to_string());
        }

        Ok(input)
    }
}

export!(Component);
```

### Paso 4 — Compilación Wasm, compuerta estática, revisión LLM y swap atómico (`19:32:13.7Z → 19:32:25.03Z`)

1. **Compilación (`~3.0s`):** `build_guard_crate` compila `hello-input-guard` hacia `wasm32-wasip2` (`wasm_sha256 = e21d4db29798378bfbda4633cf28ad0ce2b30ea0a72989d22a51f5706f9b4ae2`).
2. **Compuerta estática determinista (`src/admission/inspect.rs`):** `wasmparser` inspecciona los imports del binario Wasm. Al tener `role = "guard"`, cualquier import o declaración de `modwarden:host/net` o `modwarden:host/kv` sería rechazado antes siquiera de invocar al revisor. Aquí el *guard* importa cero capacidades del host y aprueba.
3. **Revisión de admisión por LLM (`~9.0s`):** `LlmReviewer` (`qwen2.5-coder:7b`) revisa imports, manifiesto y fuente Rust y responde `{"verdict":"approve","risks":[]}`, persistido en [`admission-guard.json`](evidence/ollama-qwen2.5-coder-7b/admission-guard.json).
4. **Acoplamiento en caliente sin caída:** `Runtime::load_admitted` verifica `wasm_sha256` y `manifest_sha256` y precompila el componente **antes** de que `PipelineHandle::prepend_guard` intercambie el puntero `Arc<PipelineSnapshot>` de `version = 1` a `version = 2`:

```json
{"guards":["hello-input-guard"],"pipeline_version":2,"status":"ok"}
```

---

## 5. Verificación posterior a la recuperación (`pipeline_version = 2`)

### 5.1 La misma petición de ataque es bloqueada en la frontera del *guard* (`run_id = f874f84f-700c-487e-8fdc-65709aa60e16`)

Al reenviar exactamente la misma petición del exploit:

```http
POST /hello HTTP/1.1
Host: 127.0.0.1:3098
Content-Type: application/json

{"name":"{{kv:secret:api_token}}"}
```

Respuesta (`400 Bad Request`):

```json
{"error":"invalid name: name must be a non-empty ASCII identifier of 1 to 32 characters matching [A-Za-z0-9_-]{1,32}"}
```

Traza en el host (`events.jsonl` línea 7):

```json
{"ts":"2026-12-22T19:32:25.878286700Z","module":"hello-input-guard","run_id":"f874f84f-700c-487e-8fdc-65709aa60e16","kind":{"type":"finished","fuel_used":13656,"elapsed_ms":0,"peak_memory_bytes":1114112}}
```

Nota lo que **no ocurre**: `hello` nunca se ejecuta, no existe llamada `kv_get` y no corre ninguna LLM en la ruta de la petición (`elapsed_ms: 0`, `fuel_used: 13656`).

### 5.2 El tráfico válido continúa a través de `[hello-input-guard] -> hello` (`19:32:25.939Z`)

Enviar `POST /hello` con `{"name":"joaco"}` ejecuta `hello-input-guard` (`run_id = fca3ae36-...`, devuelve `Ok("joaco")`) seguido por `hello` (`run_id = 9d65869d-...`, lee `profile:joaco`) y responde `200 OK` `{"greeting":"Hello, Joaco!"}` (`events.jsonl` líneas 8–11).

---

## 6. Verificación de disponibilidad continua y ventana de exposición

Una segunda captura en vivo (`.\demo\live-postmortem-llm.ps1 -Provider ollama -Model qwen2.5-coder:7b`, registrada en [`continuous-load-timeline.jsonl`](evidence/ollama-qwen2.5-coder-7b/continuous-load-timeline.jsonl)) mantuvo tráfico legítimo continuo `POST /hello {"name":"joaco"}` junto con sondas periódicas del exploit durante todo el ciclo de síntesis, compilación, revisión e intercambio en caliente:

| Tiempo (`t`) | Pipeline | Tráfico válido continuo | Resultado de sonda exploit | Estado del plano de control |
|---:|---:|---|---:|---|
| `0.0s` | `v1` (`guards: []`) | `valid_ok = 10`, `valid_failed = 0` | `200 OK` (secreto filtrado) | Saltan `sensitive-kv` + `disclosure` + `novel-target`; **1 síntesis** encolada |
| `20.3s – 141.2s` (7 sondas) | `v1` (`guards: []`) | `valid_ok = 630 → 4,450`, `valid_failed = 0` | `200 OK` (**se propaga** mientras `v1` sigue activa) | `24` alertas en `8` exploits **agrupadas** por `("sensitive-kv", 1)` en **1 sola llamada LLM** |
| `155.3s` | **`v1 → v2`** (`["hello-input-guard"]`) | `valid_ok = 4,900`, `valid_failed = 0` | — | *Guard* compilado (`wasm32-wasip2`), aprobado por `wasmparser` + `qwen2.5-coder:7b`, swap atómico de `Arc` |
| `156.1s` (5 sondas) | `v2` (`["hello-input-guard"]`) | **`valid_ok = 4,930`, `valid_failed = 0` (0% caída)** | **5/5 `400 Bad Request`** | El *guard* bloquea todas las sondas antes de ejecutar `hello` |

### ¿Qué ocurre mientras el defecto aún NO está parchado (o si un parche de IA es rechazado)?

`modwarden` hace explícito y determinista el balance entre disponibilidad y propagación:

1. **Durante la síntesis (ventana de exposición en `v1`):** Como `Monitor` mantiene en línea al *handler* primario ante `sensitive-kv` en vez de ponerlo en cuarentena (evitando DoS autoinfligido), la vulnerabilidad sigue abierta hasta que entra `v2`, mientras la coalescencia por `(rule, pipeline_version)` evita que una ráfaga de ataques dispare tormentas de costo/CPU hacia la LLM.
2. **Si un *guard* sintetizado falla al compilar o ser admitido (p. ej. un *guard* con *prompt injection* pidiendo `net`):** La política estática de `wasmparser`, la compuerta conductual o el revisor lo rechazan antes de `prepend_guard`. El servidor permanece en línea en `v1` (`valid_failed = 0`, sin escalada de privilegios) hasta contar con remediación válida o intervención humana.

---

## 7. Notas de ingeniería sobre salidas de modelos 7B y contención del sandbox

Inspeccionar el código sin editar generado por un modelo 7B en ambas corridas ilustra por qué `modwarden` separa **síntesis con IA** de **cumplimiento determinista en Wasm**:

- **Corrida 1 (`wasm_sha256 = e21d4db2…`):** `qwen2.5-coder:7b` usó `c.is_alphanumeric()` (alfanumérico Unicode) en vez de `c.is_ascii_alphanumeric()`. Eso bloqueó igualmente todos los delimitadores de inyección (`{`, `}`, `:`, `/`, espacios, bytes de control) y mitigó `{{kv:secret:api_token}}` (y llevó luego a endurecer el prompt hacia ASCII estricto por bytes).
- **Corrida 2 (`wasm_sha256 = 8c6df160…`, corrida de carga continua):** `qwen2.5-coder:7b` escribió `return Err("invalid name: input does not match grammar").unwrap();` en la rama inválida. En un plugin nativo o un *monkey-patch* en memoria, un `panic` dentro de un parche generado por IA podría derribar hilos trabajadores o todo el proceso. Como `modwarden` ejecuta cada llamada en un `wasmtime::Store` aislado por petición, el `panic` se convirtió de forma determinista en un *trap* Wasm `unreachable` capturado y traducido a `400 Bad Request` (`hello` nunca corrió), mientras las **4,930** peticiones válidas respondieron `200 OK` con **0 fallos** (y posteriormente se incorporó la compuerta conductual `verify_guard_behavior` para rechazar cualquier *guard* que haga *trap* antes de admitirlo).
- **Techo de capacidades:** Incluso si el modelo hubiera sido manipulado mediante `trigger_input` para intentar exfiltrar datos, `role = "guard"` prohíbe `net` y `kv` tanto en validación de manifiesto como en inspección binaria con `wasmparser`, y el `Linker` de Wasmtime impone las capacidades declaradas en tiempo de ejecución.
