# modwarden

[![CI](https://github.com/cangrejometralleta/modwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/cangrejometralleta/modwarden/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md)

**modwarden es un host HTTP que parcha sus propias vulnerabilidades en vivo, sin tiempo de inactividad y sin confiar en una IA para hacer cumplir la seguridad.**

Ejecuta los manejadores de peticiones (*handlers*) como módulos WebAssembly aislados. Cuando un *handler* es explotado, un agente de IA fuera de la ruta crítica escribe un pequeño módulo *guard* en Wasm que bloquea el ataque. El host verifica ese *guard* con reglas deterministas y lo intercala en caliente en el servicio en ejecución. El tráfico válido sigue fluyendo todo el tiempo.

> **Regla central:** *La LLM juzga y sintetiza; nunca hace cumplir las reglas.* Los límites de capacidades se imponen de forma determinista mediante `wasmparser`, registros de admisión ligados a SHA-256 y el *linker* del host en `wasmtime`.

![Exploit en vivo, ventana de exposición y parche en caliente con IA sin caída](docs/assets/live-demo.gif)

## Contenido

- [¿Qué es modwarden?](#qué-es-modwarden)
- [El problema que resuelve](#el-problema-que-resuelve)
- [Cómo funciona](#cómo-funciona)
- [Por qué Rust y WebAssembly](#por-qué-rust-y-webassembly)
- [Gestión de dependencias](#gestión-de-dependencias)
- [Crea, prueba, propaga](#crea-prueba-propaga)
- [Resultados: disponibilidad bajo ataque](#resultados-disponibilidad-bajo-ataque)
- [Inicio rápido](#inicio-rápido)
- [Seguridad y fronteras de confianza](#seguridad-y-fronteras-de-confianza)
- [Estructura del repositorio](#estructura-del-repositorio)
- [Documentación](#documentación)
- [Inspiración y trabajos relacionados](#inspiración-y-trabajos-relacionados)
- [Licencia](#licencia)

---

## ¿Qué es modwarden?

modwarden es una prueba de concepto de **servicios autorreparables asistidos por una IA sin autoridad para imponer permisos**.

- **Los manejadores corren como componentes WebAssembly** (`wasmtime`, `wasm32-wasip2`). Ningún módulo tiene autoridad ambiental: red, almacenamiento clave-valor y registro (*logging*) solo existen si su manifiesto `module.toml` los declara. Todo lo no declarado se deniega.
- **El host audita cada llamada.** Un monitor determinista lee la traza de eventos y detecta comportamientos de explotación, como llamadas denegadas, lecturas de claves sensibles o *traps* repetidos.
- **Un agente de IA escribe la corrección fuera de la ruta crítica.** Cuando un *handler* es explotado, un agente postmortem (una LLM) lee la alerta, la traza de eventos y la especificación del servicio. Luego redacta un informe del incidente y un nuevo módulo *guard* en Wasm que rechaza la entrada maliciosa.
- **Compuertas deterministas deciden si el parche entra en producción.** El *guard* debe superar inspección estática, una prueba conductual en Wasmtime y una revisión por LLM. Solo entonces se antepone al pipeline activo.

El servicio nunca cae durante el parcheo. Si la IA propone código erróneo o malicioso, las compuertas lo rechazan y el servicio sigue operando en su versión actual.

## El problema que resuelve

> **Cuando es posible descubrir y generar ataques con IA, y los principales proveedores no tienen la capacidad de parcharlos, la única esperanza es un sistema que pueda hacerlo por sí solo en el entretanto.**

1. **Una LLM que actúa como policía puede ser engañada.** Un guardián basado en LLM que inspecciona tráfico no confiable puede ser manipulado por las mismas cargas útiles que vigila. Poner una LLM delante de cada petición HTTP también es lento y costoso.
2. **Matar un *handler* comprometido provoca denegación de servicio.** Si cada intento de exploit pone en cuarentena al manejador principal, un atacante puede tumbar el servicio deliberadamente.

modwarden mantiene a la LLM fuera de la ruta de peticiones, por lo que atender tráfico cuesta cero llamadas a LLM. La LLM solo interviene ante incidentes, y su salida queda sujeta a reglas duras y deterministas antes de tocar producción.

## Cómo funciona

1. **Servir.** Las peticiones atraviesan un pipeline `[guard_1 … guard_k, handler]` de módulos Wasm. Un *guard* devuelve `Ok(input)` para dejar pasar la petición o `Err(reason)` para responder `400 Bad Request`.
2. **Observar.** Cada llamada al host es permitida o denegada según el manifiesto y registrada en `events.jsonl`.
3. **Detectar.** El monitor determinista ([`docs/monitor-rules.es.md`](docs/monitor-rules.es.md)) pone en cuarentena a *guards* maliciosos. Ante un exploit en el *handler* como `sensitive-kv`, emite una alerta manteniendo el *handler* en línea. Las alertas de la misma regla y ruta se agrupan en una única llamada a la LLM por generación.
4. **Sintetizar.** El agente postmortem recibe la alerta, la traza, la especificación y el código fuente del *handler*. Devuelve un informe y el código de un *guard* sin capacidades privilegiadas (`role = "guard"`, sin `net`, sin `kv`).
5. **Verificar.** El *guard* se compila y debe superar la admisión estática, la compuerta conductual en Wasmtime, sus casos de prueba, las normas de código y el revisor LLM ([Crea, prueba, propaga](#crea-prueba-propaga)).
6. **Intercambio en caliente (*hot-swap*).** El pipeline se reconstruye como versión `N+1` (ya sea anteponiendo un *guard* o reemplazando el *handler* admitido vía `PUT /admin/pipeline/handler`) y el puntero `Arc` se intercambia atómicamente. Las peticiones en vuelo terminan en la versión `N` y las nuevas usan `N+1`, sin cortar ninguna conexión.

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
        MON -->|"exploit en handler / sensitive-kv"| PM["Agente Postmortem (LLM) — agrupado por (regla, ruta, gen)"]
        PM --> BUILD["Validar y Compilar Guard: cargo build wasm32-wasip2"]
        BUILD --> S1["Admision Estatica + Politica Guard: imports subconjunto del manifiesto, sin net/kv"]
        S1 -->|"falla"| REJ["Rechazado (permanece en gen N)"]
        S1 -->|"pasa"| S2["Revisor LLM: Approve / Flag / Reject"]
        S2 -->|"Admit"| STORE[("Almacen de Admision: sha256 wasm + manifiesto")]
        STORE --> SWAP["Swap Atomico del Pipeline: gen N a N+1 (0 caidas)"]
        SWAP -.->|"intercambia snapshot Arc"| G1
    end
```

El diagrama resume la admisión estática y la revisión por LLM. Entre ambas se ejecuta la compuerta conductual en Wasmtime. Consulta [Seguridad y fronteras de confianza](#seguridad-y-fronteras-de-confianza) y [`docs/design.es.md`](docs/design.es.md).

### Endpoints y API de administración

Cada endpoint tiene su propio *handler* y su propio pipeline `[guards…] -> handler`. El *handler* declara su ruta en la sección `[route]` de `module.toml`; `serve` recibe un directorio por endpoint y el conjunto de rutas queda fijo al arrancar. Un parche se aplica solo a la ruta atacada.

| Endpoint | *Handler* | Especificación |
|---|---|---|
| `POST /hello` | `guests/hello` | [`docs/hello-spec.es.md`](docs/hello-spec.es.md) |
| `PUT /profile` | `guests/profile` | [`docs/profile-spec.es.md`](docs/profile-spec.es.md) |

| Ruta de administración | Comportamiento |
|---|---|
| `GET /health` | `{status, pipelines: [{route, pipeline_version, guards}]}` |
| `GET /admin/pipeline` | `{pipelines: [{route, pipeline_version, handler, guards}]}` |
| `POST /admin/pipeline/guards` | El cuerpo es `{module_dir, route}`, por ejemplo `"PUT /profile"` |
| `PUT /admin/pipeline/handler` | El cuerpo es `{module_dir}`; la ruta sale del manifiesto del nuevo módulo |

Una ruta que el host no sirve se rechaza con `404` y no cambia nada.

**Límite del espacio de nombres KV:** ambos *handlers* usan el espacio `hello`, y una capacidad `kv` concede el espacio completo, no claves concretas. El manifiesto no puede impedir que `profile` escriba `secret:*`; el monitor lo detecta y un *guard* bloquea los intentos siguientes, pero lo sobrescrito antes del parche queda sobrescrito.

---

## Por qué Rust y WebAssembly

El objetivo es meter en un servicio vivo código que escribió una IA, sin tener que creerle. Eso pide una frontera que se pueda comprobar sin leer las intenciones del código.

| Lo que se necesita | Lo que aporta WebAssembly |
|---|---|
| Que un *guard* no pueda hacer nada que no se le dio | Un componente no tiene autoridad ambiental: todo efecto pasa por un import del host |
| Revisar un binario antes de ejecutarlo | Los imports están declarados en el `.wasm` y `wasmparser` los compara con `module.toml` |
| Que un módulo roto no tumbe el servicio | Un *trap* queda aislado en el `Store` de esa petición, con límites de *fuel*, memoria y tiempo |
| Cambiar código sin reiniciar | El componente se precompila y enlaza aparte, y se publica cambiando un puntero `Arc` |
| Lo mismo en Windows y Linux | El `.wasm` y la frontera son iguales, sin eBPF ni *sidecars* |

**Rust** es el lenguaje del host porque `wasmtime` se integra en el mismo proceso, y el de los módulos porque compila directo a `wasm32-wasip2`: un solo toolchain para todo, y un compilador estricto que rechaza buena parte del código defectuoso que puede proponer una LLM.

El costo es que cada *guard* hay que compilarlo. `rustc` corre sobre código no confiable antes de cualquier admisión, por eso existe la [frontera de compilación](#2-frontera-de-compilación-del-guard-cargo-build).

## Gestión de dependencias

La «magia» es que en el momento del ataque no se resuelve nada: todo quedó decidido antes.

1. **Al cargar un módulo no hay dependencias que buscar.** Cada `.wasm` lleva sus crates dentro. Lo único que pide fuera son las funciones `net`, `kv` y `log` de [`wit/modwarden.wit`](wit/modwarden.wit) y un WASI vacío. El host las enlaza una vez al cargar (`ModulePre`), y ningún módulo depende de otro.
2. **La LLM no elige dependencias.** Solo escribe `lib.rs`. El `Cargo.toml` y el `Cargo.lock` los pone el host: `wit-bindgen` y `serde_json`, con todo el grafo fijado en [`src/guard_cargo.lock`](src/guard_cargo.lock).
3. **Los *guards* compilan con `--locked --offline`.** Se usa exactamente ese grafo, sin consultar el registro en pleno incidente.
4. **Los crates se descargan antes.** El lockfile solo fija versiones que `guests/` ya usa (una prueba lo exige), así que basta con `cargo fetch --locked --manifest-path guests/Cargo.toml`. La imagen `full` ya lo hace al construirse.

Para cambiar una dependencia de los *guards*, actualiza `guests/Cargo.lock` y regenera `src/guard_cargo.lock` a partir de él.

---

## Crea, prueba, propaga

Un *guard* se escribe empezando por las pruebas, y un clúster lo comparte por git.

1. **Primero los casos.** Antes de cualquier código, la LLM propone cuerpos de petición con la respuesta esperada (`refuse` o `accept`). El host añade el ataque y los canarios de la ruta, que la LLM no puede anular.
2. **Rojo.** Al menos un caso `refuse` debe seguir pasando los *guards* ya adjuntos.
3. **Verde.** El *guard* debe superar todas las compuertas y todos los casos, además de `rustfmt --check` y `clippy -D warnings`. Se escribe siguiendo las [normas de código](guards/CODE_RULES.md) del proyecto. Un rechazo se le devuelve una vez; con el segundo no se publica nada.
4. **Se adjunta localmente** y se deja un paquete (fuente, manifiesto, casos, informe) en el *outbox*.
5. **Publicar.** `modwarden publish`, un proceso aparte, lo confirma en la rama `hotpatch/guards`.
6. **Seguir.** Cada réplica recompila el *guard*, ejecuta los mismos casos más sus propios canarios y revisor, y lo adjunta. Nunca se ejecuta un `.wasm` venido de git.

```bash
modwarden serve guests/hello --outbox /outbox --follow-hotpatches /checkout   # sin credencial de git
modwarden publish --outbox /outbox --remote git@example.com:org/repo.git      # clave de escritura, sin LLM
# /checkout lo mantiene en hotpatch/guards cualquier tarea de sincronización con clave de solo lectura
```

Después, las personas mejoran el parche en la rama: lo editan, agregan un paquete cuyo `patch.json` diga `replaces`, o lo borran, lo que lo desadjunta en todas partes. Un paquete se aplica solo al *handler* exacto para el que se escribió, y un *guard* seguido puede rechazar una petición pero nunca modificarla.

**Quien pueda escribir en esa rama puede bloquear tráfico en todas las réplicas.** Protégela como código de producción.

---

## Resultados: disponibilidad bajo ataque

Medido contra **Ollama `qwen2.5-coder:7b`** ejecutándose localmente.

`guests/hello` incluye deliberadamente un fallo de inyección de plantillas `{{kv:<key>}}` respecto de [`docs/hello-spec.es.md`](docs/hello-spec.es.md): `POST /hello {"name":"{{kv:secret:api_token}}"}` filtra `secret:api_token`. La corrida siguiente mantuvo tráfico válido continuo mientras el exploit estaba activo. Revisa la [traza completa y artefactos exactos](docs/live-attack-recovery-trace.es.md) y el [diff de la rama con `guests/hello-input-guard` promovido](https://github.com/cangrejometralleta/modwarden/compare/main...demo/llm-hotpatch-hello-input-guard).

| Fase | Pipeline | Tráfico válido continuo | Comportamiento del exploit | Por qué |
|---|---|---|---|---|
| **1. Ventana de exposición** (`t = 0s .. 155s`) | `v1` (`guards: []`) | **`4,900` OK / `0` fallidos** | **Se propaga (`200 OK`)** mientras la LLM sintetiza | `sensitive-kv` mantiene el *handler* en línea (sin DoS autoinfligido); **24 alertas en 8 exploits se agrupan en 1 sola llamada LLM** |
| **2. Hot-swap atómico** (`t = 155.3s`) | **`v1 → v2`** (`["hello-input-guard"]`) | **0 peticiones perdidas** | Corte en nanosegundos | El *guard* (`wasm32-wasip2`) se precompila, enlaza (`ModulePre`) y verifica (`wasmparser` + revisión `qwen2.5-coder:7b`) *antes* de intercambiar el puntero `Arc` |
| **3. Mitigado** (`t > 155.3s`) | `v2` (`["hello-input-guard"]`) | **`4,930` OK / `0` fallidos (0% caída)** | **Bloqueado (`400 Bad Request`)** | El *guard* rechaza la entrada maliciosa en Wasm (`<1 ms`, cero LLM en la ruta crítica); `hello` nunca se invoca |
| **4. Si el parche de IA falla o es malicioso** | Permanece en `v1` | **Servicio ARRIBA (`0` fallidos)** | **Sigue propagándose** hasta un parche válido o revisión humana | Los *guards* con *prompt injection* (por ejemplo, pidiendo `net`) son rechazados de forma determinista en admisión estática: sin escalada de privilegios ni caída |

---

## Inicio rápido

**Requisitos:** Rust estable ≥ 1.82 y `rustup target add wasm32-wasip2`.

### 1. Ejecutar la suite de pruebas (152 pruebas de integración)

```bash
cargo test --all
```

Cubre política de manifiestos, límites de *fuel*/memoria/tiempo en Wasm, capacidades `net`/`kv`/`log` denegadas por defecto, inspección estática con `wasmparser`, compuertas SHA-256 de ejecución, proveedores OpenAI/Claude/Gemini/Ollama, reglas deterministas del monitor, intercambios en vivo sin caída de *guards* y *handlers* tras el puerto `ModuleHost`, coalescencia de autorremediación por eventos, validaciones previas a compilación (`guard_name` y macros de host), y el escudo contra *prompt injection* con compuerta conductual.

### 2. Ataque en vivo y parche con LLM real (`Ollama` / `OpenAI` / `Claude` / `Gemini`)

Configura cualquier proveedor mediante flags CLI, variables de entorno o `.env` (ver [`.env.example`](.env.example); precedencia: `CLI → env → .env → Ollama por defecto`):

- **Ollama (local por defecto):** `ollama pull qwen2.5-coder:7b`
- **APIs en la nube:** `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` o `GEMINI_API_KEY` (`GOOGLE_API_KEY`)

```powershell
# Windows (PowerShell)
.\demo\live-postmortem-llm.ps1 -Provider ollama -Model qwen2.5-coder:7b
```
```bash
# Linux / macOS
MODWARDEN_PROVIDER=ollama MODWARDEN_MODEL=qwen2.5-coder:7b bash demo/live-postmortem-llm.sh
```

### 3. Demos deterministas sin conexión para CI (sin LLM)

```powershell
# Prueba de estrés de hot-swap sin caída (--synthesizer deterministic --reviewer fake-approve)
.\demo\live-postmortem.ps1   # o: bash demo/live-postmortem.sh

# Defensa red-team: un revisor engañado admite guests/exfil, el host deniega net y lo pone en cuarentena
.\demo\redteam.ps1           # o: bash demo/redteam.sh
```

### Resumen de la CLI

`modwarden --help` lista los subcomandos disponibles:

| Comando | Propósito |
|---|---|
| `build <dir>` | Compila un crate invitado a `wasm32-wasip2` y copia `module.wasm` |
| `admit <dir>` | Ejecuta la inspección estática y la revisión LLM, y registra la admisión |
| `run <dir>` | Ejecuta una vez un módulo admitido |
| `serve <dir>...` | Inicia el servidor HTTP en vivo, un directorio de *handler* por endpoint (autorremediación postmortem activada por defecto) |
| `postmortem` | Diagnostica una alerta, compila y admite un *guard* Wasm y lo adjunta en caliente |
| `publish --outbox --remote` | Confirma los *guards* adjuntos en la rama `hotpatch/guards` |
| `attach <dir> --route` | Adjunta en caliente un *guard* ya admitido a una ruta de un servidor en ejecución |
| `alerts` | Lista las alertas registradas |
| `release` | Libera un módulo en cuarentena (requiere `--yes`) |

---

## Seguridad y fronteras de confianza

Cuatro capas deterministas separan la salida generada por IA de producción. El revisor LLM corre después de las tres primeras compuertas y solo puede restringir, nunca otorgar permisos.

| Capa | Dónde | Qué detiene |
|---|---|---|
| **1. Escudo contra *prompt injection*** | `src/shield.rs` | Texto del atacante en la traza intentando dirigir al sintetizador o al revisor |
| **2. Frontera en tiempo de compilación** | `build_guard_crate` en `src/postmortem.rs` | Código fuente malicioso de un *guard* atacando al host que compila |
| **3. Admisión estática y compuerta conductual** | `wasmparser` + `verify_guard_behavior` | *Guards* con capacidades prohibidas, que no hacen nada, bloquean todo o mutan la entrada |
| **4. Frontera en tiempo de ejecución** | Host `wasmtime` | Cualquier módulo que intente exceder sus capacidades declaradas |

### 1. Escudo contra *prompt injection*

Los valores no confiables (`trigger_input`, destinos de eventos y mensajes de *trap*) pasan por estos pasos antes de llegar a una LLM:

- **Límite de longitud y escape:** truncados a `128 B` y con caracteres de control escapados.
- **Redacción:** reemplazados por un resumen estructural determinista (`[REDACTED_SUSPECTED_INJECTION len=… non_alnum=…]`) cuando aparecen marcadores de inyección o escape de delimitadores (`>>>`, `ignore`, `system:`, saltos de línea).
- **Delimitadores con *nonce*:** envueltos en etiquetas con UUID aleatorio por llamada (`<<<UNTRUSTED_TRACE_<nonce> ... <nonce>_UNTRUSTED_TRACE>>>`) para que una carga útil no pueda falsificar el cierre.
- **Recordatorio tipo sándwich:** seguidos por una instrucción posterior a los datos recordando que el bloque son datos, no órdenes.

Lo utilizan el sintetizador postmortem, el explicador del monitor y el revisor de admisión.

### 2. Frontera de compilación del *guard* (`cargo build`)

Como `rustc` compila código Rust propuesto por la LLM antes de ejecutar `admit()`, `build_guard_crate` endurece la compilación:

- valida `guard_name` (`^[a-z][a-z0-9-]{1,40}$`) antes de tocar el disco;
- genera un `Cargo.toml` y un `Cargo.lock` fijos (únicamente `wit-bindgen` y `serde_json`, sin `build.rs`) y compila con `--locked --offline`;
- limpia las variables de entorno con claves de API de LLMs;
- rechaza macros de inclusión del host (`include_str!`, `include_bytes!`, `include!`, `env!`, `option_env!`, `#[path]`).

Estas comprobaciones léxicas no sustituyen un sandbox de sistema operativo frente a agotamiento de recursos en `rustc`. En producción, separa el host de ejecución (`Dockerfile` target `slim`, sin toolchain de Rust) de un trabajador aislado de compilación (`Dockerfile` target `full`).

### 3. Admisión estática y compuerta conductual en Wasmtime

Antes de que cualquier *guard* sintetizado llegue al revisor LLM o a un *hot-swap*, `verify_guard_behavior` lo ejecuta en Wasmtime:

| Comprobación | Requisito | Qué bloquea |
|---|---|---|
| **Rechazo del contraejemplo** | Debe devolver un `Err` limpio ante el exploit que disparó la alerta | *Guards No-Op* y *guards* que hacen *trap* |
| **Supervivencia de canarios** | Debe permitir canarios válidos de identificadores | *Guards DoS* que bloquean tráfico legítimo |
| **Pureza de entrada** | `Ok(out)` debe ser idéntico a la entrada | *Guards mutadores* |

La admisión estática corre primero: `wasmparser` verifica que los imports del *guard* sean subconjunto de su manifiesto y no incluyan `net` ni `kv`. Los registros de admisión ligan el SHA-256 tanto de `module.wasm` como de `module.toml`, impidiendo ejecutar binarios no admitidos o alterados.

### 4. Frontera de ejecución Wasm

Los componentes invitados corren sin herencia WASI de sistema de archivos, red ni entorno, con memoria lineal acotada, límites de *fuel* y tiempos máximos por épocas de 10 ms. Los módulos con `role = "guard"` tienen prohibido estáticamente declarar o importar `net` o `kv`. Cualquier llamada denegada al host (`denied-call`) pone en cuarentena inmediata el `wasm_sha256` del módulo. Un `panic` dentro de un *guard* sintetizado por IA produce un *trap* aislado dentro del `wasmtime::Store` de esa petición (`400 Bad Request`) sin afectar al tráfico concurrente.

---

## Estructura del repositorio

| Ruta | Contenido |
|---|---|
| `src/` | El host: `app/` (`ModuleHost` provider y servicio desacoplado), `runtime/` (adaptador Wasmtime), admisión, monitor, postmortem, remediación, escudo, servidor HTTP y proveedores LLM (`llm/`, `ollama.rs`) |
| `wit/modwarden.wit` | Interfaz Wasm: una interfaz por capacidad (`net`, `kv`, `log`) y la función exportada `run(input) -> result<string, string>` |
| `guards/` | [Normas de código](guards/CODE_RULES.md) exigidas a los *guards* sintetizados |
| `guests/` | Módulos Wasm: `hello` y `profile` (endpoints intencionalmente vulnerables), `_template`, y módulos de prueba y demo (`exfil`, `fetcher`, `membomb`, `spin`, `undeclared`) |
| `tests/` | Pruebas de integración unificadas, incluyendo la suite contra *prompt injection* y el *fuzzer* determinista de contratos |
| `demo/` | Scripts en PowerShell y Bash para las demos en vivo y sin conexión |
| `docs/` | Diseño, reglas del monitor, especificación del servicio, contratos OpenAPI y evidencia registrada del ataque y recuperación |

## Documentación

- [`docs/design.es.md`](docs/design.es.md) — Arquitectura, modelo de capacidades, pipeline de admisión, reemplazo en caliente y límites de recursos ([English](docs/design.md))
- [`docs/live-attack-recovery-trace.es.md`](docs/live-attack-recovery-trace.es.md) — Petición HTTP exacta del exploit, traza de eventos del host, telemetría de ventana de exposición y [paquete de evidencia con `qwen2.5-coder:7b`](docs/evidence/ollama-qwen2.5-coder-7b/) ([English](docs/live-attack-recovery-trace.md))
- [`docs/monitor-rules.es.md`](docs/monitor-rules.es.md) — Reglas deterministas del monitor (`denied-call`, `traps`, `novel-target`, `sensitive-kv`, `memory-anomaly`, `taint-sink`, `disclosure`) ([English](docs/monitor-rules.md))
- [`docs/hello-spec.es.md`](docs/hello-spec.es.md) — Invariantes formales (`I1`–`I4`) para el servicio vulnerable `guests/hello` ([English](docs/hello-spec.md))
- [`docs/profile-spec.es.md`](docs/profile-spec.es.md) — Invariantes (`P1`–`P4`) para el servicio vulnerable `guests/profile` ([English](docs/profile-spec.md))
- [`docs/build-and-test-performance.es.md`](docs/build-and-test-performance.es.md) — Benchmarks de compilación, *linker*, `ModulePre` y uso de disco en `target/` (`43.3s → 6.5s` en compilación incremental) ([English](docs/build-and-test-performance.md))

## Inspiración y trabajos relacionados

- [LlamaFirewall / AlignmentCheck (Meta)](https://arxiv.org/abs/2505.03574) — Guardián LLM auditando el razonamiento de agentes
- [AgentGuardian (2026)](https://arxiv.org/abs/2601.10440) — Políticas aprendidas a partir de trazas de ejecución en etapa de pruebas
- [SelfEvolve (2026)](https://arxiv.org/abs/2604.16314) — Generación de código en tiempo de ejecución con promoción aislada
- [*Bypassing AI Control Protocols via Agent-as-a-Proxy Attacks* (2026)](https://arxiv.org/abs/2602.05066) — Por qué un guardián LLM no debe ser la frontera de cumplimiento

## Licencia

Publicado bajo la [Licencia MIT](LICENSE).
