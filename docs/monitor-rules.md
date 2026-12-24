# Monitor rules and triggers

[Español](monitor-rules.es.md)

`Monitor` (`src/monitor.rs`) watches every module run and applies a fixed set of **rules**. Rules are
deterministic: they look only at what the host observed (capability calls, traps, resource use, the
request input and the response). No LLM decides whether a rule fires. The LLM only comes in afterwards,
when a rule asks for a postmortem and a guard has to be synthesized.

## Reading a rule name

A rule name is just a label for what it watches. It is **not** a rank: `sensitive-kv` is not "worse" than
`traps`. Severity and action are separate fields on every alert.

| Field | Values | Meaning |
|---|---|---|
| `severity` | `high`, `medium` | How bad the evidence looks |
| `action_required` | `none`, `quarantine`, `postmortem_remediation` | What modwarden does about it |

- **quarantine**: the module's `wasm_sha256` is recorded as quarantined; a quarantined guard is detached from the pipeline.
- **postmortem_remediation**: the handler stays online (no downtime). `RemediationController` asks the LLM to synthesize a guard, runs it through full admission, and prepends it atomically. Concurrent alerts are coalesced by `(rule, route, pipeline_version)`, so an exploit burst triggers at most one synthesis per pipeline generation.

## Rule summary

| Rule | Status | Severity | Action | Fires when |
|---|---|---|---|---|
| `denied-call` | live | High | quarantine | any capability call was denied |
| `traps` | live | Medium | none | 3+ traps in the module's last 10 runs |
| `novel-target` | live | Medium | none | after the baseline, a never-seen `(cap, target)` pair |
| `sensitive-kv` | live | High | handler: postmortem; guard: quarantine | KV key starts with `secret:` or `internal:` |
| `memory-anomaly` | live | Medium | none | peak memory or fuel exceeds 4x its baseline |
| `taint-sink` | live | High | handler: postmortem; guard: quarantine | request input shapes a KV prefix or net host |
| `disclosure` | live | High | handler: postmortem*; guard: quarantine | response contains a sensitive KV value or control bytes |

\* Only if no `sensitive-kv` or `taint-sink` alert in the same run already requested a postmortem; otherwise recorded with action `none`, as confirming evidence. This keeps one exploit from costing three LLM syntheses.

The design behind the three newer rules is in `docs/superpowers/specs/2026-12-21-r5-r6-monitor-design.md`.

## The baseline

Several rules compare a run against what the module normally does. For each module binary (`wasm_sha256`)
the monitor keeps `<state>/baseline/<sha>.json`. The **first 5 runs** (`DEFAULT_BASELINE_RUNS`) are the
learning window: they are recorded, not judged by baseline-dependent rules. The baseline is frozen
afterwards. A new build of the module has a new hash, so it starts from an empty baseline.

## Live rules

### `denied-call`
- **Trigger:** any `CapCall` event with decision `Denied`: the module called a capability its manifest does not grant, or `net` to a host outside its allowlist.
- **Why it matters:** an admitted module should never try this. It is the clearest sign of a rogue or compromised module.
- **Action:** quarantine immediately, whatever the role.
- **Example:** `exfil` calls `net.http-get("https://evil.test/")` and the host denies it.

### `traps`
- **Trigger:** 3 or more of the last 10 runs ended in a trap (out of fuel, timeout, memory, other).
- **Why it matters:** repeated crashes suggest someone is probing the module or feeding it hostile input (ReDoS, allocation bombs, infinite loops).
- **Action:** none (alert only).

### `novel-target`
- **Trigger:** after the 5-run baseline, a `net`, `kv.get` or `kv.set` call to a `(capability, target)` pair not seen during the baseline. Net targets are normalized to `host[:port]`, so different paths on the same host are one target.
- **Why it matters:** behaviour drift. A handler that suddenly talks to a new host or key may be steered by an attacker.
- **Action:** none (alert only). Tends to be noisy for modules whose targets legitimately depend on input, which is why it never remediates.

### `sensitive-kv`
- **Trigger:** a `kv.get` or `kv.set` whose key starts with `secret:` or `internal:`, allowed or not.
- **Why it matters:** these prefixes are protected by convention; a handler reading them on behalf of a request is almost always a leak.
- **Action:** on a **handler**, a postmortem (the service stays up while a guard is synthesized); on a **guard**, quarantine, because guards must never touch KV at all.
- **Example:** `POST /hello {"name":"{{kv:secret:api_token}}"}` makes `hello` read `secret:api_token` and echo its value.
- **Writes:** `PUT /profile {"name":"secret:api_token","display_name":"stolen"}` overwrites a secret and fires the same rule. The alert names the route, and only `PUT /profile` gets the guard. A `kv` capability grants the whole namespace, so the rule detects the write but does not undo it.

## Resource, taint and disclosure rules

### `memory-anomaly`
- **Signal:** WebAssembly linear memory only grows (`memory.grow`) and never shrinks within a run. The host limiter already sees every grow, so it can record the **peak** and report it on the `Finished` event, next to `fuel_used`.
- **Trigger:** after the 5-run baseline (maximum observed), a run whose peak memory or fuel exceeds `max(4 x baseline, floor)`. Floors: 1 MiB memory, 1,000,000 fuel.
- **Why it matters:** catches allocation bombs and expensive-input attacks that stay below the hard limit, so they would never trap. Memory does not leak between requests: each request gets a fresh store and linear memory, which is dropped on return.
- **Action:** none. A threshold can misfire on a legitimately large input, and a misfire must not cost an LLM call. Runs that trapped have no `Finished` event and are skipped (`traps` covers them).

### `taint-sink`
- **Idea:** like PHP's taint extensions, check whether untrusted input reaches a sensitive sink. The host knows both the request input and every capability target.
- **Trigger:** a capability target where part of the **request input** decides its structure:
  - KV: the key prefix before the first `:` (at least 4 characters) appears in the input followed by `:`, and is not a prefix the baseline has seen.
  - Net: the URL host (at least 4 characters) appears in the input and is not a baseline host, or the URL carries user-info taken from the input.
- **Skipped:** keys already covered by `sensitive-kv`. Tainted targets are not learned into the baseline, so an attacker cannot teach the monitor in the first 5 runs.
- **Why it matters:** works from the very first run (no baseline needed to see input-controlled structure) and covers key spaces and hosts that no hardcoded prefix list names.
- **Example:** input `admin:root` makes the handler read `admin:root`, while normal traffic only reads `profile:<name>`.

### `disclosure`
- **Trigger:** the response contains
  - a value the module read from a sensitive KV key (values under 8 characters are ignored to avoid false matches), or
  - control characters other than newline, carriage return and tab, unless the request itself contained control characters (a module that merely echoes hostile input is not leaking memory, and the alert must not let an attacker quarantine a guard).
- **Why it matters:** confirms that a read actually leaked to the client, not just that it was attempted.
- **Privacy:** the alert names the key, never the value. Values are held in memory for the comparison only and never reach events, alerts, or logs.
- **Limit:** it alerts and can trigger remediation, but it does **not** block the in-flight response.

## What fires together

For the demo exploit `{"name":"{{kv:secret:api_token}}"}` against `hello`:

| Rule | Fires? | Action |
|---|---|---|
| `sensitive-kv` | yes | postmortem (guard synthesized once) |
| `taint-sink` | no, key is owned by `sensitive-kv` | |
| `disclosure` | yes, secret value in response | none (already requested by `sensitive-kv`) |
| `novel-target` | yes, after the baseline | none |

Result: one synthesis, four pieces of evidence in `alerts.jsonl`.

## Where to look

- `<state>/alerts.jsonl`: one JSON `Alert` per line: `id`, `ts`, `run_id`, `module`, `route`, `wasm_sha256`, `severity`, `rule`, `detail`, `trigger_input`, `action_required`.
- `<state>/events.jsonl`: the raw capability, trap and `Finished` events the rules were computed from.
- `<state>/baseline/<sha>.json`: what the module did during its learning window.
- `modwarden run <dir> <input>` records alerts and, unless `--no-triage`, writes an LLM-written explanation to `<state>/alerts/<id>.md`. That explanation never affects enforcement.
