# Investigación de Tiempos de Compilación, Tests y Uso de Disco en `target/`

[English](build-and-test-performance.md)

Medido en `main` (`x86_64-pc-windows-msvc`, `rustc 1.100.1`, `cargo 1.100.1`, 6 núcleos lógicos, `[profile.dev] debug = "line-tables-only"`).

## 1. Resumen ejecutivo

- **Estado de la suite de pruebas:** Pasan las **108 pruebas de integración** (`0` fallos; **95** al momento del benchmark inicial de abajo, más **13** pruebas de seguridad, *fuzzing* de contratos, puerto `ModuleHost` y reemplazo en caliente añadidas desde `2f1bb46`; `src/lib.rs`, `src/main.rs` y doc-tests contienen `0` tests).
- **Optimizaciones aplicadas e impacto medido antes/después (línea base de 95 tests):**

| Métrica | Antes | Después | Mejora |
|---|---:|---:|---|
| **Compilación en frío de tests** (`cargo test --all --no-run`) | **241.1s** (508 unidades, 19 binarios) | **~150s** (3 binarios) | **~1.6× más rápido** |
| **Recompilación incremental en caliente** (tocar 1 archivo `src/*.rs`) | **43.3s** (18 binarios vía `link.exe`) | **6.53s** (2 binarios vía `rust-lld.exe`; re-enlace solo de test **3.83s**) | **6.6× más rápido** (**20×** vs. 133s previo a `12e2e8e`) |
| **Ejecución en caliente de 95 tests** (`cargo test --all`) | **25.64s** (`12×` chequeos `cargo` de guests) | **6.5s** (`5.85s` en `libtest`, `1×` chequeo `cargo` de guests; `17.7s` en primer escaneo de Defender post-enlace) | **3.9× más rápido** |
| **Uso total de disco en `target/`** | **30.86 GB** (`2.30 GB` artefactos activos de `modwarden`) | **2.24 GB** (`0.27 GB` artefactos activos de `modwarden`) | **13.8× menor** (**-28.6 GB**) |

- **Errores adicionales de fiabilidad en CI detectados y corregidos durante la consolidación:**
  1. Se añadieron guardas RAII `StopOnDrop` a los hilos de carga HTTP en segundo plano en `auto_remediation`, `postmortem` y `live_pipeline` para que un fallo de aserción nunca bloquee el cierre del runtime de `#[tokio::test]`.
  2. `build_guard_crate` (`src/postmortem.rs`) ahora reenvía `.cargo/config.toml` del workspace mediante `--config` cuando comparte `CARGO_TARGET_DIR = guests/target` desde `%TEMP%`, evitando invalidaciones cruzadas de huellas (*fingerprints*) en proc-macros del host (`wit-bindgen`).

---

## 2. Desglose de compilación y enlazado

### 2.1 Compilación en frío (`241.1s`, 508 unidades)

Obtenido con `cargo test --all --no-run --timings`:

| Rango | Unidad | Total | Frontend | Codegen | Por qué es costosa |
|---:|---|---:|---:|---:|---|
| 1 | `cranelift-codegen v0.138.2` (+ build script) | **89.1s** (59.7s + 29.4s) | 25.6s | 34.1s | Generación completa de código x64 + ISA Pulley y `regalloc` |
| 2 | `wasmtime v51.0.2` | **39.1s** | 22.7s | 16.4s | *Default features* activadas (33 features: `async`, `gc`, `pulley`, `wat`, `coredump`, `profiling`, `addr2line`, `pooling-allocator`, …) |
| 3 | `wasmparser v0.263.0` (×2 conjuntos de features) | **47.7s** (35.1s + 12.6s) | 15.0s | 32.6s | Compilado dos veces con combinaciones distintas de features |
| 4 | `object v0.40.0` | **31.6s** | 9.2s | 22.4s | Formatos completos de lectura/escritura (COFF/ELF/Mach-O/PE/XCOFF) |
| 5 | `wasmtime-wasi v51.0.2` | **30.7s** | 28.2s | 2.6s | Por defecto compila `p1`, `p2` y `p3` (el host solo usa `p2` síncrono) |
| 6 | `cranelift-assembler-x64 v0.138.2` | **29.2s** | 12.3s | 16.9s | Ensamblador backend x64 |
| 7 | `futures-util v0.3.34` | **29.0s** | 9.4s | 19.6s | Combinadores asíncronos |
| 8 | `wasmprinter` + `wast` + `pulley-interpreter` | **46.0s** | 36.8s | 9.2s | Formatos textuales e intérprete Pulley no utilizados arrastrados por `wasmtime` |
| 9 | `httpmock v0.7` (`async-std`, `hyper 0.14`, `http 0.2`) | **~25s+** | — | — | Arrastra un segundo runtime asíncrono completo y `hyper 0.14` junto a `tokio` + `axum` (`hyper 1.x`) |
| — | **`modwarden v0.1.0` (`lib`)** | **8.4s** | 3.7s | 4.7s | Todo el código propio de la librería |

### 2.2 Recompilación incremental en caliente (`43.3s` tras tocar `src/monitor.rs`)

Modificar un solo archivo fuente recompilaba `modwarden` (`lib`) en **1.9s** (`1.1s` frontend + `0.8s` codegen) y desbloqueaba **18 trabajos de enlace de binarios** ejecutando `link.exe` de MSVC en paralelo sobre 6 núcleos:

| Tipo de destino | Cantidad | Duración individual | Notas |
|---|---:|---|---|
| Tests de integración pesados con Wasmtime | 7 | `live_pipeline` (29.4s), `auto_remediation` (29.4s), `postmortem` (28.4s), `run_gate` (25.8s), `caps` (8.5s), `runtime_limits` (5.8s), `api_architecture` (4.5s) | Cada uno generaba un `.exe` de `~46–51 MB` + `.pdb` de `~187–205 MB` |
| Tests de integración medianos/ligeros | 8 | `llm_providers` (26.5s), `monitor` (25.5s), `review` (6.7s), `manifest` (5.8s), `admission_static` (5.2s), `detectors` (3.4s), `guests_build` (1.6s), `cli` (1.2s) | Competían por E/S de disco y CPU con los procesos pesados de `link.exe` |
| `modwarden` (`bin`) | 1 | `9.2s` | `.exe` de `49 MB` + `.pdb` de `200 MB` |
| Arneses vacíos de tests unitarios (`lib` + `bin`) | 2 | `4.1s` (`bin` test) + `3.2s` (`lib` test) | Ambos contenían **0 tests** (`running 0 tests`) |

**Causa arquitectónica raíz:** Como `monitor`, `detectors`, `manifest`, `events`, `faults` y `wire` comparten crate de librería con `runtime` (`wasmtime`) y `server` (`axum`), cualquier edición en lógica pura invalidaba `libmodwarden.rlib` y obligaba a `link.exe` a re-enlazar todos los binarios de Wasmtime/Axum.

---

## 3. Desglose de ejecución de tests (`25.6s` inicial en caliente)

Tiempo por suite dentro de `cargo test --all` antes de unificar el arnés:

| Binario de test | Tests | Tiempo `libtest` | Cuello de botella principal |
|---|---:|---:|---|
| `tests/postmortem.rs` | 4 | **3.92s** | Invoca `cargo build --release --target wasm32-wasip2` dos veces (`build_guard_crate`) + JIT Cranelift sin optimizar |
| `tests/auto_remediation.rs` | 2 | **3.87s** | Invoca `cargo build --release --target wasm32-wasip2` dos veces compitiendo por el lock de `guests/target` + JIT Cranelift |
| `tests/caps.rs` | 8 | **3.25s** | 9 llamadas a `rt.execute(&wasm, …)` compilando componentes Wasm desde cero con **`cranelift-codegen` en `opt-level = 0`** |
| `tests/runtime_limits.rs` | 6 | **2.88s** | 6 compilaciones JIT sin optimizar + test de *trap* por *timeout* de `200ms` |
| `tests/live_pipeline.rs` | 4 | **2.85s** | JIT Cranelift sin optimizar + ventanas `sleep` de carga concurrente |
| `tests/review.rs` | 7 | **2.36s** | `ollama_unreachable_flags` marca a `http://127.0.0.1:9`, esperando el *timeout* TCP SYN de Windows (`~2s`) |
| `tests/cli.rs` | 4 | **1.44s** | Lanza `modwarden.exe` (`49 MB`) 9 veces y compila por JIT en cada `run` |
| `tests/api_architecture.rs` | 2 | **0.86s** | 1 compilación JIT Cranelift sin optimizar |
| `tests/run_gate.rs` | 5 | **0.75s** | 2 compilaciones JIT Cranelift sin optimizar |
| `tests/llm_providers.rs` | 6 | **0.38s** | Mock HTTP + admisión estática |
| `tests/admission_static.rs` | 5 | **0.30s** | `0.24s` en subproceso `ensure_guests_built` |
| `tests/guests_build.rs` | 1 | **0.30s** | `0.24s` en subproceso `ensure_guests_built` |
| `tests/monitor.rs` | 21 | **0.09s** | Lógica pura en Rust |
| `tests/detectors.rs` | 13 | **0.00s** | Lógica pura en Rust |
| `tests/manifest.rs` | 7 | **0.00s** | Lógica pura en Rust |
| Arranque de procesos + `12×` `ensure_guests_built` | — | **~7.3s** | `BUILD_ONCE` (`std::sync::Once`) es por proceso, ejecutando `cargo build` **12 veces**; los `.exe` recién enlazados de `~50 MB` pagan además escaneo inicial de Windows Defender |

---

## 4. Por qué `target/` alcanzó `30.86 GB` (y qué acumula archivos)

### 4.1 Desglose de `target/` (`30.86 GB`)

| Ruta | Tamaño | Activo vs. Obsoleto |
|---|---:|---|
| `target/debug/build/modwarden/` (82 carpetas hash) | **13.91 GB** | **~2.30 GB activos** (19 destinos previos), **~11.61 GB obsoletos** (63 hashes antiguos, previos a `line-tables-only`, con PDBs de `450–496 MB` y `.rlib`s de `254–261 MB`) |
| `target/debug/build/<deps>/` | **~12.7 GB** | **~1.8 GB activos**, **~10.9 GB obsoletos** (`wasmtime` ×17 copias = 1.78 GB, `cranelift-codegen` ×22 = 1.67 GB, `wasmtime-wasi` ×9 = 1.50 GB, `wasmtime-environ` ×14 = 0.73 GB, `wasmparser` ×17 = 0.66 GB, `wit-parser` ×14 = 0.57 GB, …) |
| `target/debug/incremental/` (80 sesiones) | **~2.5 GB** | **~0.18 GB activos** (sesión de `modwarden` de `96 MB` con `line-tables-only`), **~2.3 GB obsoletos** (7 sesiones antiguas `modwarden-*` de `250–304 MB` cada una) |
| `target/release/` | **1.67 GB** | Compilaciones `release` de los scripts de demo (`demo/*.ps1`) |
| `target/wasm32-wasip2/` | **0.02 GB** | Binarios Wasm invitados |

**Por qué creció sin un bug de limpieza en los tests sobre `target/`:**
Cargo **nunca elimina automáticamente artefactos previos con `-C metadata=<hash>`** en `target/` cuando cambian dependencias, perfiles (`[profile.*]`, p. ej. el commit `12e2e8e` que cambió a `debug = "line-tables-only"`), features o variables de entorno:
- Según la referencia oficial `[cache]` de Cargo (`doc/book/src/reference/config.md`), la recolección automática de basura de Cargo **solo limpia la caché global en `~/.cargo`** (índices de registros y fuentes descargadas tras 1–3 meses); el seguimiento y limpieza automática de artefactos locales de compilación aún no está implementado ([`rust-lang/cargo#13136`](https://github.com/rust-lang/cargo/issues/13136), existiendo solo `-Z gc` inestable y manual).
- Según la referencia *Build cache* (`doc/book/src/reference/build-cache.md`), **Cargo 1.100.0** cambió la distribución interna de `build-dir` ([`rust-lang/cargo#15010`](https://github.com/rust-lang/cargo/issues/15010)), ubicando los artefactos intermedios por hash en `<build-dir>/debug/build/<crate>/<hash>/` en lugar del `target/debug/deps/` anterior a 1.100.
- En un crate típico de un solo binario, los hashes obsoletos cuestan decenas de megabytes; aquí, con **18 binarios enlazando `wasmtime`**, cada cambio de hash multiplicaba entre **2.3 GB y 4.5 GB** de nuevos `.exe`/`.pdb`/`.rlib` conservando todas las generaciones anteriores en disco.

### 4.2 Acumulación real detectada en `guests/target/` (`build_guard_crate`)

Los directorios temporales de tests (`tempfile::TempDir`) y demos (`$env:TEMP\modwarden-live-*`) **sí** se limpian correctamente.

Sin embargo, existe una acumulación progresiva en `guests/target/`:

1. Los tests y comandos `serve` / `postmortem` pasan `target_dir = Some("guests/target")` a `build_guard_crate` (`src/postmortem.rs`) para reutilizar `wit-bindgen` precompilado.
2. El `Cargo.toml` generado asigna `package.name` a `artifact.guard_name.replace('-', "_")`, que incluye un sufijo UUID distinto en cada corrida (`guard_<8-hex>`, `evil_guard_<8-hex>`).
3. Al cambiar el nombre de paquete Cargo en cada síntesis, Cargo añade nuevos `.wasm`, `.d` y huellas en `guests/target/wasm32-wasip2/release/` sin sobrescribir los anteriores (`~8.1 MB` en 432 archivos medidos).

**Solución propuesta para `guests/target`:** Usar un nombre constante de paquete Cargo en el `Cargo.toml` efímero (ya que `build_guard_crate` copia de inmediato el `.wasm` resultante a `<guard_dir>/module.wasm` y la identidad real proviene de `module.toml` + `wasm_sha256`), serializando o aislando escritores concurrentes.

---

## 5. Plan de remediación recomendado (ordenado por retorno)

1. **Recuperar ~25+ GB de inmediato (`cargo clean` o `cargo sweep`):** aplicado (`30.86 GB → 2.24 GB`).
2. **Configuración de bajo riesgo en Cargo y *linker*:** aplicado (`rust-lld.exe` en `.cargo/config.toml`, `test = false` en `[[bin]]`, `doctest = false` en `[lib]`, `[profile.dev.package.cranelift-codegen] opt-level = 2` y recorte de features en `wasmtime` / `wasmtime-wasi` / `axum`). Pendiente opcional: sustituir `httpmock` en `[dev-dependencies]` por un listener ligero sobre `tokio`.
3. **Consolidar `tests/*.rs` en un único binario `tests/integration.rs`:** aplicado (`19 → 3` destinos, `ensure_guests_built` corre `1` sola vez).
4. **Separación futura en workspace (`modwarden-core` vs. `modwarden-host`):** hoy `src/app/` ya está completamente desacoplado detrás del puerto `ModuleHost` (`0` imports de `wasmtime`/`axum`), dejando lista la frontera si en el futuro se extrae a un crate independiente.
5. **Acotar `guests/target` con nombre de paquete constante en `build_guard_crate`.**

---

## 6. Verificación cruzada con Context7 (Documentación oficial de Cargo 1.100 y Wasmtime 51)

Al contrastar este informe y la configuración actual contra la documentación oficial vía Context7 (`/rust-lang/cargo`, `/websites/doc_rust-lang_cargo`, `/bytecodealliance/wasmtime`, `/websites/rs_wasmtime`):

1. **Recomendaciones oficiales confirmadas:**
   - **Perfil `dev` de depuración (`Cargo.toml`):** Coincide literalmente con la *Build Performance Guide* de Cargo (`[profile.dev] debug = "line-tables-only"` + `[profile.dev.package."*"] debug = false`). Cargo sugiere opcionalmente `[profile.debugging]` (`inherits = "dev"`, `debug = true`) para depurar con símbolos completos mediante `--profile debugging` sin alterar el hash de `[profile.dev]`.
   - **Arnés único de integración (`tests/integration.rs`):** Coincide con la referencia `cargo-targets`; `CARGO_BIN_EXE_<name>` explica por qué Cargo enlaza siempre `modwarden` (`bin`) junto a `integration` (los 2 binarios observados en incremental).
   - **Linker LLD acotado a Windows MSVC (`.cargo/config.toml`):** Acotar `linker = "rust-lld.exe"` a `[target.x86_64-pc-windows-msvc]` se alinea con la guía de Cargo sin interferir con Linux (`x86_64-unknown-linux-gnu` ya usa un camino rápido por defecto).
   - **Ausencia de GC automático en `target/` (`cargo#13136`) y nuevo layout `build-dir` de Cargo 1.100 (`cargo#15010`):** Confirmados en el libro oficial de Cargo (§4.1).
2. **Optimización adicional en runtime y tests detectada en la guía de Wasmtime 51 (`Linker` + `InstancePre` / `ModulePre`, aplicada en `src/runtime/mod.rs`):**
   - La guía *Fast Instantiation* de Wasmtime (`docs/examples-fast-instantiation.md`) y la documentación de `wasmtime::component::bindgen!` recomiendan poblar `Linker<T>` **una sola vez** por `Engine` y pre-resolver imports y exports mediante `Linker::instantiate_pre(&component)` envuelto en `ModulePre::new(instance_pre)`.
   - Antes, `PreparedModule` solo guardaba `Component`, mientras `Runtime::execute_prepared_with_id` reconstruía `Linker::new(&self.engine)`, registraba todo WASI Preview 2 síncrono (`wasmtime_wasi::p2::add_to_linker_sync`), registraba `Module::add_to_linker` y repetía la verificación de tipos WIT **en cada petición HTTP y en cada salto de guard o handler**.
   - **Cambio aplicado y delta medido:** `Runtime::new` ahora construye `Linker<HostState>` una única vez (`build_host_linker`) y `Runtime::compile` almacena `ModulePre<HostState>` (`prepare_module_pre`) en `PreparedModule`, de modo que cada petición solo ejecuta `module.module_pre.instantiate(&mut store)`. En la suite completa de 105 tests de ese momento (dominada por subprocesos `cargo build --target wasm32-wasip2` en los tests de postmortem y *prompt injection*), el tiempo en caliente de `libtest` bajó de **`15.93s` a `14.33s` (`-1.60s`, ~10% más rápido)** eliminando además toda asignación de *linker* y verificación de tipos WIT por petición en la ruta HTTP.
3. **Compromisos de features en Wasmtime (`docs/examples-minimal.md` y `docs/examples-fast-instantiation.md`):**
   - `parallel-compilation` es la única dependencia que arrastra `rayon` (`rayon` + `rayon-core` + `crossbeam-*`) a `Cargo.lock`; dado que los invitados Wasm de `modwarden` son pequeños (`~12–80 KB`), cambia mayor tiempo de compilación en frío del host por JIT paralelo multi-función.
   - Desactivar `pooling-allocator` reduce el tiempo de compilación en frío para desarrollo/CLI; en despliegues de muy alta concurrencia puede combinarse `InstancePre` con `PoolingAllocationConfig` y `memory_init_cow(true)`.
