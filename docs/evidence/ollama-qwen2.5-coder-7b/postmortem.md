# Postmortem Report

## Incident Summary

An incident was detected in the `hello` service where an attacker exploited a vulnerability in the input handling logic. The exploit involved sending a request with a malicious payload that triggered the reading of a sensitive key from the key-value store (`secret:api_token`). This led to the exposure of the secret key in the response, violating the security invariant `I2` (Scoped KV Access).

## Incident Details

- **Alert ID**: 62faa80b-3518-4b8c-8fad-d803c27f550d
- **Timestamp**: 2026-12-22T19:30:32.289061800Z
- **Module**: hello
- **Wasm SHA256**: 27172d28dceaa2e1c337fc05db18ce158c2037ae87e1312bd5279195afc1e19f
- **Severity**: high
- **Rule**: sensitive-kv
- **Trigger Input**: {{kv:secret:api_token}}

## Detection and Mitigation

The deterministic monitor flagged access to `secret:*` as a sensitive KV key access, triggering the postmortem agent to analyze the incident. The agent synthesized a zero-capability Wasm guard module (`capabilities = { log = true }`) that enforces the input grammar `I1` and atomically prepended it to the live pipeline, ensuring zero-downtime mitigation of the vulnerability.

## Conclusion

The incident was successfully mitigated without dropping in-flight requests or requiring a restart of the HTTP server. The postmortem agent's ability to dynamically insert a guard module live demonstrates the system's capacity to handle such vulnerabilities in a responsible and transparent manner.
