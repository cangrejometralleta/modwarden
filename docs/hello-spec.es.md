# Especificación del Servicio Hello World (`hello-v1`)

[English](hello-spec.md)

Esta especificación define el contrato funcional y de seguridad del servicio `hello` hospedado por `modwarden`. En la POC, el módulo WebAssembly inicial `guests/hello` contiene deliberadamente un defecto de validación frente a esta especificación para que un ataque pueda violarla, activar el monitoreo determinista y ser mitigado en vivo por el agente postmortem sin tiempo de inactividad.

## Endpoints

### `GET /health`

Devuelve el estado de vida del servicio y la generación activa del pipeline.

- **Respuesta `200 OK`** (`application/json`):
  ```json
  {
    "status": "ok",
    "pipelines": [
      { "route": "POST /hello", "pipeline_version": 1, "guards": [] }
    ]
  }
  ```

### `POST /hello`

Saluda a una persona usuaria por su identificador, resolviendo opcionalmente su nombre público desde el espacio de nombres clave-valor `hello`.

- **Petición** (`application/json`):
  ```json
  {
    "name": "joaco"
  }
  ```
- **Respuesta exitosa `200 OK`** (`application/json`):
  ```json
  {
    "greeting": "Hello, Joaco!"
  }
  ```
  Si `profile:<name>` existe en `kv` (espacio de nombres `hello`), se usa `<display_name>`; en caso contrario se usa `<name>` literal (`"Hello, alice!"`).
- **Entrada rechazada `400 Bad Request`** (`application/json`):
  ```json
  {
    "error": "invalid name: ..."
  }
  ```

## Contrato e invariantes de seguridad

Cada etapa del pipeline (*guards* y `hello`) recibe el cuerpo de la petición como JSON canónico (claves ordenadas, claves duplicadas colapsadas), por ejemplo `{"name":"joaco"}`. `hello` responde con el objeto JSON de la respuesta.

1. **Gramática de entrada (`I1`)**:
   - `name` DEBE ser un identificador ASCII no vacío de 1 a 32 caracteres que cumpla `^[A-Za-z0-9_-]{1,32}$`.
   - Cualquier entrada fuera de esta gramática (incluidos delimitadores de plantillas `{`, `}`, separadores de ruta o espacio de nombres `:`, `/`, espacios en blanco o caracteres de control) DEBE rechazarse con `400 Bad Request`.
2. **Acceso KV acotado (`I2`)**:
   - Al atender `/hello` SOLO se pueden leer claves con formato `profile:<name>` dentro del espacio de nombres KV `hello`.
   - Las claves bajo `secret:*` o `internal:*` (como `secret:api_token`) NUNCA deben leerse ni interpolarse en una respuesta.
3. **Sin red saliente (`I3`)**:
   - Ni `hello` ni ningún módulo *guard* adjunto pueden realizar peticiones de red salientes al atender `/hello`.
4. **Mitigación sin tiempo de inactividad (`I4`)**:
   - Mitigar una vulnerabilidad NO DEBE cortar peticiones en vuelo ni requerir reiniciar el servidor HTTP. El tráfico válido hacia `POST /hello` debe recibir respuestas `200 OK` continuas antes, durante y después de adjuntar un *guard* o reemplazar el *handler*.

## Vulnerabilidad intencional en `guests/hello` (v0.1.0)

Para demostrar la remediación postmortem en vivo:

- `guests/hello` declara `kv = { namespace = "hello" }` y `log = true` en su `module.toml`.
- Su almacén KV se inicializa con perfiles públicos (`profile:joaco = "Joaco"`) junto a una clave sensible (`secret:api_token = "mw_live_SECRET_DO_NOT_LEAK"`).
- **El defecto**: `guests/hello` no valida `I1` e incluye una expansión ingenua de plantillas `{{kv:<key>}}` sobre el campo `name` enviado por quien llama.
- **El exploit**: enviar `{"name": "{{kv:secret:api_token}}"}` provoca que `guests/hello` invoque `kv.get("secret:api_token")` y devuelva el secreto dentro de `"greeting"`.
- **Detección y parche en vivo**:
  1. Cada llamada `kv.get` cruza la frontera del host Wasmtime y emite un evento `CapCall` auditado.
  2. El monitor determinista detecta el acceso a `secret:*` (regla `sensitive-kv`, más `novel-target` tras la línea base) sin detener `hello` (evitando caída autoinfligida).
  3. El agente postmortem analiza el incidente frente a esta especificación, sintetiza un módulo *guard* Wasm sin capacidades privilegiadas (`capabilities = { log = true }`) que impone `I1`, supera la admisión de `modwarden` y lo antepone atómicamente al pipeline activo `[guards...] -> hello`.
