# Especificación del Servicio Profile (`profile-v1`)

[English](profile-spec.md)

Esta especificación define el contrato funcional y de seguridad del servicio `profile` hospedado por `modwarden`. El módulo WebAssembly inicial `guests/profile` contiene deliberadamente un defecto frente a esta especificación, para que un ataque pueda violarla, activar el monitoreo determinista y ser mitigado en vivo por el agente postmortem sin tiempo de inactividad. `POST /hello` saluda con el nombre escrito aquí; ver [hello-spec.es.md](hello-spec.es.md).

## Endpoints

### `PUT /profile`

Define el nombre visible de un usuario.

- **Solicitud** (`application/json`):
  ```json
  { "name": "joaco", "display_name": "Joaco M." }
  ```
- **Respuesta `200 OK`**:
  ```json
  { "profile": "joaco" }
  ```
- **Respuesta `400 Bad Request`**:
  ```json
  { "error": "<motivo>" }
  ```

## Invariantes

| ID | Invariante |
|----|------------|
| **P1** | `name` cumple `^[A-Za-z0-9_-]{1,32}$`. |
| **P2** | `display_name` tiene de 1 a 64 caracteres, sin caracteres de control. |
| **P3** | Atender `/profile` escribe solo la clave `profile:<name>`. |
| **P4** | La mitigación no descarta solicitudes. |

Se rechaza un cuerpo al que le falte o le sobre un campo.

## Defecto Intencional

`guests/profile` no hace cumplir `P1`. Un `name` que contiene `:` se usa como clave KV directa:

```rust
let key = if name.contains(':') { name } else { format!("profile:{name}") };
```

## Exploit

```bash
curl -X PUT http://127.0.0.1:3000/profile \
  -H 'Content-Type: application/json' \
  -d '{"name":"secret:api_token","display_name":"stolen"}'
```

La solicitud sobrescribe un secreto y rompe `P3`. La regla de monitoreo `sensitive-kv` genera una alerta que nombra la ruta, y el agente postmortem adjunta un guard solo a `PUT /profile`. La misma solicitud responde entonces `400`, mientras el tráfico válido de ambas rutas se sigue atendiendo.
