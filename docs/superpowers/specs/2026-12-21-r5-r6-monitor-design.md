# memory-anomaly, taint-sink and disclosure monitor rules; descriptive rule names — short design

Date: 2026-12-21. Status: approved by user in conversation ("sounds right, go with it").

## Intent
Catch exploits the hardcoded `sensitive-kv` `secret:`/`internal:` prefixes miss, using deterministic signals
observed at the host boundary (PHP RASP / ext-taint style, but outside the guest's memory).
Principle unchanged: the LLM synthesizes guards; detection and enforcement are deterministic.

## Goals
- **memory-anomaly** (Medium, alert-only, `ActionRequired::None`): learn peak linear-memory bytes and
  `fuel_used` as the max over the first `baseline_runs` (5) runs per `wasm_sha256`; afterwards alert when
  either exceeds 4x baseline and a floor (memory 1 MiB, fuel floor named constant).
- **taint-sink** (High, handlers -> `PostmortemRemediation`, guards -> quarantine, like `sensitive-kv`): a CapCall
  target contains a >=4-char token from `trigger_input` that alters the target's structure (KV key prefix
  before `:`, or URL host/authority in `net`), unless that target pair is already in the module's baseline.
- **disclosure** (High, same action mapping): the response contains a value the module read via
  `kv.get` from a sensitive key, or a non-UTF8/control-byte run.

## Non-goals / anti-goals
- No quarantine of handlers on the three new rules; no new LLM calls for `memory-anomaly` (false positives must stay cheap).
- No guest code or WIT changes. No change to existing rules' behaviour (only their names change). Cross-request leaks are already zero by construction.

## Constraints
- Rules in `.agents/rules/modwarden-workflow.md`: three-beat `verb_noun` functions, named constants,
  `server.rs` only axum importer, tests via `cargo test --all` plus demos.
- `EventKind::Finished` gains `peak_memory_bytes` with `#[serde(default)]` so old JSONL still parses.
- Events record KV keys not values: host must record values read (in-memory only, never persisted or logged).

## Approaches considered
1. **Chosen:** extend events + monitor (limiter tracks peak; `Finished` carries it; `observe_run` takes the
   response output and a sensitive-values side channel). Smallest change, keeps one detection entry point.
2. Separate "output inspector" stage in the service before the monitor: cleaner split, but duplicates
   alert plumbing and baseline state. Rejected.
3. Make `memory-anomaly` remediate too: rejected, thresholds can misfire on legitimate large inputs and each misfire costs an LLM call.

## Left to the builder
Exact fuel floor, token extraction details, how read values flow from `HostState` to the monitor,
whether `observe_run` gets an `Observation` struct vs extra args (prefer a struct; 3 call sites + tests).

## Rule naming (decided 2026-12-21: "A: all the way")
The `R<n>` prefix looked like a ranking and carried no meaning, so rule names become descriptive only,
defined once as `pub const RULE_*` strings in `src/monitor.rs`:
`R1-denied`->`denied-call`, `R2-traps`->`traps`, `R3-novel`->`novel-target`, `R4-sensitive-kv`->`sensitive-kv`,
plus new `memory-anomaly`, `taint-sink`, `disclosure`. The rename lands as its own commit, after the other
session's pending work is committed. Old `alerts.jsonl` lines keep their old strings (history is not rewritten).
