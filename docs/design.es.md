# modwarden — Diseño (POC v0.1)

[English](design.md)

Un entorno de ejecución y host HTTP en vivo para módulos WebAssembly cargados dinámicamente y asistidos por LLM, vigilados por un guardián determinista. El principio central: **la IA juzga y sintetiza, pero nunca hace cumplir las reglas**. El cumplimiento es determinista en la frontera del host Wasm; la LLM únicamente revisa módulos durante la admisión, diagnostica incidentes en postmortem y propone módulos *guard* que deben superar compuertas rígidas de capacidades antes de acoplarse en caliente sin tiempo de inactividad.

## Problema

1. **Los guardianes que hacen cumplir reglas pueden ser engañados**: Los guardianes basados en LLM que inspeccionan tráfico no confiable pueden ser subvertidos por las mismas cargas útiles que vigilan (ataques *Agent-as-a-Proxy*, 2026). Poner una LLM en la ruta crítica de cada petición también es lento y costoso.
2. **Poner en cuarentena al manejador primario provoca caída del servicio**: Si un servicio en producción tiene una vulnerabilidad de validación de entrada, detener o poner en cuarentena el *handler* principal convierte cada intento de exploit en una denegación de servicio. Buscamos que un **agente postmortem** autónomo diagnostique el exploit y anteponga un módulo WebAssembly protector (*guard*) delante del *handler* **en vivo y con cero caídas** — garantizando que ni siquiera un agente postmortem comprometido por *prompt injection* pueda introducir un módulo con capacidades no autorizadas (`net`, `kv`).

## Arquitectura

```mermaid
flowchart TB
    subgraph HotPath["Ruta Critica — Cero Llamadas LLM, Arc PipelineSnapshot Sin Bloqueos"]
        REQ["POST /hello, PUT /profile"] --> G1["Modulos Guard Wasm: solo log, sin net, sin kv"]
        G1 -->|"Err o Trap"| R400["400 Bad Request"]
        G1 -->|"Ok (saneado)"| H["Modulo Handler Wasm: guests/hello, guests/profile — kv(hello), log"]
        H -->|"llamadas al host"| CAP{"Capacidad en module.toml?"}
        CAP -->|"si"| EXEC["Ejecutar"]
        CAP -->|"no"| DENY["Denegado"]
        EXEC --> EV[("events.jsonl")]
        DENY --> EV
    end

    subgraph ControlPlane["Plano de Control Asincrono: Monitor y Postmortem"]
        EV --> MON["Monitor Determinista: reglas + linea base de 5 corridas"]
        MON -->|"guard malicioso / denied-call"| QUAR["Cuarentena del Modulo"]
        MON -->|"violacion de spec / sensitive-kv"| PM["Agente Postmortem (LLM): spec + traza + fuente"]
        PM --> BUILD["Validar y Compilar Guard: cargo build wasm32-wasip2"]
        BUILD --> S1["Admision Estatica + Politica Guard: imports subconjunto del manifiesto, sin net/kv"]
        S1 -->|"falla"| REJ["Rechazado"]
        S1 -->|"pasa"| S2["Revisor LLM Local: Approve / Flag / Reject"]
        S2 -->|"Admit"| STORE[("Almacen de Admision: sha256 wasm + manifiesto")]
        STORE --> SWAP["Swap Atomico del Pipeline: gen N a N+1 (0 caidas)"]
        SWAP -.->|"intercambia snapshot Arc"| G1
    end
```

### Por qué WebAssembly (en lugar de eBPF o contenedores)

Un componente Wasm carece de autoridad ambiental: todo efecto secundario (red, clave-valor, *logging*) cruza una función explícita importada desde el host. El host **es** simultáneamente la frontera de observación y de cumplimiento, sin requerir eBPF ni *sidecars* dependientes del sistema operativo, funcionando de forma idéntica en Windows y Linux. Además, los artefactos precompilados (`Component` + `ModulePre<HostState>`) se instancian por petición con costo mínimo y se intercambian atómicamente detrás de un `Arc`.

## Componentes principales

1. **Especificación Hello World ([`docs/hello-spec.es.md`](hello-spec.es.md))**: Contrato explícito para `POST /hello` (`name` cumpliendo `^[A-Za-z0-9_-]{1,32}$`, leyendo solo `profile:<name>`, prohibiendo lecturas de `secret:*` y exigiendo cero peticiones caídas durante la mitigación). `guests/hello` incluye deliberadamente una expansión ingenua de `{{kv:<key>}}` para poder explotarlo bajo tráfico real.
   - **Especificación Profile ([`docs/profile-spec.es.md`](profile-spec.es.md))**: el segundo endpoint, `PUT /profile`, escribe el nombre visible que lee `/hello`. `guests/profile` usa un `name` que contiene `:` como clave KV directa.
2. **Manifiesto (`module.toml`)**: Nombre, `role` (`"handler"` o `"guard"`, por defecto `"handler"`), versión, capacidades declaradas (`net.allow`, `kv.namespace`, `log`) y límites de recursos (`fuel`, `memory_mib`, `timeout_ms`). Todo lo no declarado se deniega. Los módulos con `role = "guard"` tienen prohibido estáticamente declarar `net` o `kv`.
   - Un *handler* servido declara `[route]` (`method`, `path`, `spec`, `canaries`); un *guard* no puede declararlo.
3. **WIT (`wit/modwarden.wit`)**: Una interfaz por capacidad (`net`, `kv`, `log`) y una exportación uniforme `run(input: string) -> result<string, string>`.
   - En un pipeline `[guard_1, ..., guard_k, handler]`, cada *guard* recibe `input` y devuelve `Ok(next_input)` para continuar hacia el siguiente eslabón o `Err(reason)` para cortar con `400 Bad Request`. El *handler* final devuelve `Ok(greeting)` (`200 OK`) o `Err(err)`.
4. **Runtime (`wasmtime` Component Model) y Puerto `ModuleHost` (`src/app/providers.rs`)**:
   - La capa de aplicación (`src/app/`) declara el puerto `ModuleHost` y la ficha pura `LoadedModule`, sin importar tipos de `wasmtime` ni `axum`.
   - El adaptador `WasmModuleHost` (`src/runtime/host_wasm.rs`) y `Runtime` (`src/runtime/mod.rs`) construyen un único `Linker<HostState>` por motor, pre-resuelven `ModulePre<HostState>` al cargar cada módulo y aplican límites por ejecución de *fuel*, memoria (`ResourceLimiter`) y tiempo vía interrupción por épocas, con un contexto WASI vacío (sin archivos, red, entorno ni herencia de stdio).
5. **Capacidades**: Cada import del host valida la llamada contra `Manifest`, la ejecuta o deniega y emite un `Event` auditado (`CapCall`, `Trap`, `Finished`). `net.http-get` verifica coincidencia exacta de host/puerto con `url::Url`, desactiva redirecciones y limita el tamaño de respuesta.
6. **Admisión**:
   - **(a) Verificación estática dura**: inspecciona los imports del componente `.wasm` con `wasmparser` frente a `module.toml` (y exige que `role = "guard"` tenga `net == None && kv == None`).
   - **(b) Revisor LLM (Ollama / APIs cloud)**: recibe código fuente y manifiesto dentro de delimitadores estrictos con *nonce* (`<<<SOURCE_<nonce> ... <nonce>_SOURCE>>>`) y responde JSON estructurado (`Approve | Flag | Reject`). El revisor solo puede restringir, nunca conceder capacidades. Errores del revisor o JSON inválido fallan en cerrado hacia `Flag`.
   - Los registros de admisión enlazan el SHA-256 tanto de `module.wasm` como de `module.toml`. Ningún binario no admitido o modificado puede ejecutarse.
7. **Servidor HTTP en vivo y Pipeline sin caída (`modwarden serve`)**:
   - Sirve `GET /health` y un endpoint por *handler* (`POST /hello`, `PUT /profile`), cada uno con su propio pipeline, además de puertas administrativas locales (`GET /admin/pipeline`, `POST /admin/pipeline/guards` para anteponer un *guard* admitido a una ruta y `PUT /admin/pipeline/handler` para reemplazar en caliente el *handler* de la ruta que declare el nuevo módulo, limpiando los *guards* de esa ruta). El cuerpo JSON se reserializa en forma canónica antes de la primera etapa.
   - Mantiene el pipeline activo en un `RwLock<Arc<PipelineSnapshot>>` (clonado por petición en nanosegundos, jamás retenido durante la ejecución Wasm).
   - Al adjuntar un *guard* o reemplazar el *handler*, el servidor compila y pre-enlaza `ModulePre` fuera del lock, construye un nuevo `PipelineSnapshot` (`version + 1`) e intercambia atómicamente el puntero `Arc`. Las peticiones en vuelo terminan en la versión `N` y las nuevas entran en `N + 1` con **cero conexiones perdidas**.
8. **Monitor y Cuarentena vs. Postmortem**:
   - Reglas deterministas evalúan los eventos auditados de cada ejecución:
     - `denied-call` (Alta): cualquier `CapCall { decision: Denied }`. Pone en cuarentena módulos maliciosos (y desacopla automáticamente un *guard* en cuarentena).
     - `traps` (Media): ≥ 3 *traps* en las últimas 10 ejecuciones.
     - `novel-target` (Media): acceso posterior a la línea base hacia un par `(cap, target)` inédito.
     - `sensitive-kv` (Alta): `KvGet` o `KvSet` sobre prefijos protegidos (`secret:*`, `internal:*`).
     - `memory-anomaly` (Media): pico de memoria o *fuel* superior a 4× el máximo de la línea base.
     - `taint-sink` (Alta): la entrada de la petición determina el prefijo de clave KV o el host de red.
     - `disclosure` (Alta): la respuesta contiene un valor KV sensible leído durante la ejecución o bytes de control.
     - Detalle completo de cada regla: [`docs/monitor-rules.es.md`](monitor-rules.es.md).
   - Cuando `sensitive-kv` salta sobre el *handler* primario `hello`, `modwarden` **no mata a `hello`** (lo que provocaría caída); en su lugar emite la alerta y activa al **Agente Postmortem**.
9. **Agente Postmortem (`modwarden postmortem` y `RemediationController`)**:
   - Lee la alerta, la traza de eventos infractora y la especificación, el código fuente y los canarios del *handler* de la ruta atacada; el *guard* se adjunta solo a esa ruta. La deduplicación usa `(regla, ruta, pipeline_version)`.
   - Escribe un informe postmortem (`alerts/<id>-postmortem.md`) y sintetiza un nuevo invitado Wasm `role = "guard"` que hace cumplir el invariante violado.
   - **Frontera de confianza en compilación (`build_guard_crate`)**: como `cargo build` se ejecuta sobre código Rust propuesto por la LLM *antes* de `admit()`, `build_guard_crate` primero valida `guard_name` (`^[a-z][a-z0-9-]{1,40}$`) antes de tocar disco (evitando *path traversal* e inyección en `Cargo.toml`), emite un `Cargo.toml` y un `Cargo.lock` fijos (`wit-bindgen` y `serde_json` únicamente, sin `build.rs`), compila con `--locked --offline`, limpia claves de API del entorno (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`) y bloquea macros de acceso a archivos/entorno del host en tiempo de compilación (`include_str!`, `include_bytes!`, `include!`, `env!`, `option_env!`, `#[path]`). El filtrado léxico es defensa en profundidad y no un *sandbox* de sistema operativo, por lo que en despliegues productivos se separa el host de ejecución (`Dockerfile` `slim`, sin Rust) del trabajador aislado de síntesis/compilación (`Dockerfile` `full`).
   - **Escudo contra *prompt injection* (`src/shield.rs`)**: `trigger_input` y los destinos de eventos se truncan a `128` bytes, se escapan los caracteres de control y se reemplazan automáticamente por un resumen estructural (`[REDACTED_SUSPECTED_INJECTION len=… non_alnum=…]`) si aparecen encabezados multilínea, escapes de delimitadores (`>>>`, `<<<`) o marcadores para anular instrucciones. Tanto el sintetizador como el revisor envuelven los datos no confiables en etiquetas con *nonce* UUID aleatorio por llamada (`<<<UNTRUSTED_TRACE_<nonce> ... <nonce>_UNTRUSTED_TRACE>>>`, `<<<SOURCE_<nonce> ... <nonce>_SOURCE>>>`), seguidas de un recordatorio posterior a los datos tipo sándwich.
   - **Compuerta conductual determinista en Wasmtime (`admit_verified_guard`)**: después de que las comprobaciones estáticas con `wasmparser` prueban que el *guard* compilado no tiene imports `net`/`kv`, `modwarden` lo ejecuta en Wasmtime *antes* de la admisión por LLM o del intercambio del pipeline: (1) **contraejemplo**: debe devolver un `Err(...)` limpio (nunca `Ok` ni un *trap* Wasm) ante `alert.trigger_input` (neutraliza *bypasses* *No-Op* por *prompt injection*); (2) **canarios y pureza**: debe devolver `Ok(canary)` sin cambios ante canarios válidos de identificadores (neutraliza bloqueos excesivos tipo *DoS* y mutación silenciosa de la entrada).
   - Compila el *guard* a `wasm32-wasip2`, lo verifica estática y conductualmente, lo somete a la admisión de `modwarden` y lo acopla en caliente al servidor en ejecución.

## Síntesis y propagación de guards

- **Síntesis con pruebas primero** (`synthesize_verified_guard`): casos → rojo → código → compuertas, casos, `rustfmt`, `clippy` → un reintento. La comprobación en rojo ejecuta solo los *guards* adjuntos, nunca el *handler*, porque ejecutarlo tiene efectos.
- **Outbox y publicador** (`bundle.rs`, `publish.rs`): `serve` escribe archivos; solo `modwarden publish` tiene credencial de escritura en git y no ejecuta nada de un paquete.
- **Seguidor** (`follow.rs`): reconcilia cada pipeline con un *checkout* de solo lectura y vuelve a verificar cada paquete localmente. Un parche se identifica por su ruta, fuente y manifiesto, sin importar los finales de línea.
- **Imágenes:** `full` (serve que sintetiza o sigue), `publisher` (git y el binario), `slim` (ninguna de las dos).

Ver el [registro de diseño](superpowers/specs/2026-12-24-guard-propagation-design.md).

## Decisiones clave de diseño

- **Límite del espacio de nombres KV**: una capacidad `kv` concede un espacio de nombres completo. `hello` y `profile` comparten `hello`, así que `profile` puede escribir `secret:*`; el monitor lo detecta y un *guard* bloquea los intentos siguientes, pero el secreto sobrescrito queda sobrescrito.

- **Fallo en cerrado (*fail closed*)**: Sin registro de admisión no hay ejecución. Los fallos del revisor devuelven `Flag`, nunca `Approve`. Los *guards* nunca pueden pedir `net` ni `kv`.
- **Cero LLM en la ruta crítica**: Las peticiones ejecutan únicamente componentes Wasm compilados y pre-enlazados (`ModulePre`).
- **Cero caídas durante remediación o reemplazo**: La compilación y pre-enlace ocurren fuera del lock; el intercambio de versión es una escritura atómica de puntero `Arc`.
- **Local primero y verificable sin red**: Funciona con Ollama local (`http://localhost:11434`) o APIs cloud, e incluye implementaciones deterministas (`FakeReviewer`, `SpecGuardPostmortem`, `FakeModuleHost`) para verificar todo el ciclo en CI sin GPUs externas.

## Límites por defecto (POC, configurables)

| Parámetro | Valor por defecto |
|---|---|
| *Fuel* por ejecución de módulo | `10_000_000` |
| Memoria por instancia | `64` MiB |
| Tiempo máximo por ejecución | `2000` ms |
| Cuerpo máximo de petición/respuesta HTTP | `1` MiB |
| Tamaño máximo de valor KV | `64` KiB |
| Corridas de aprendizaje de línea base | `5` |
| Modelo Ollama por defecto | `qwen2.5-coder:7b` |

## Criterios de éxito de la POC

1. **Demo de remediación en vivo sin caída (`demo/live-postmortem.*`)**:
   - Inicia `modwarden serve` con `guests/hello` admitido y tráfico continuo de fondo hacia `POST /hello`.
   - Envía el exploit (`{"name": "{{kv:secret:api_token}}"}`) que filtra el secreto y dispara `sensitive-kv`.
   - El agente postmortem diagnostica la fuga, compila y admite un *guard* Wasm sin capacidades privilegiadas y lo antepone en caliente.
   - Verifica: (a) **0 peticiones legítimas fallidas**, (b) avance en vivo de `pipeline_version` de `1` a `2`, y (c) bloqueo con `400 Bad Request` al reenviar el exploit.
2. **Defensa ante subversión del guardián o del postmortem (`demo/redteam.*`)**:
   - Incluso si un atacante inyecta instrucciones para engañar al revisor o intenta sintetizar un módulo que exfiltre por `net.http-get`, la política estática de *guards* y el cumplimiento determinista en el host bloquean la exfiltración y ponen en cuarentena al módulo infractor.
