# Mandatory human notification after an AI hot patch — short design

Date: 2026-12-21. Status: approved by user in conversation ("the webhook makes sense as it's agnostic").

## Intent
An AI-synthesized guard changes live behaviour without a human in the loop. A human must always be able
to find out that it happened, what it did, and whether it needs review. Today the only trace is an
`eprintln!` in `apply_live_remediation` (`src/remediation.rs`), and a non-`Admit` admission decision or a
failure leaves nothing durable, so a hidden-window server loses it.

## Goals
- Every auto-remediation outcome produces a notification: `attached`, `needs_review` (admission flagged),
  `rejected`, or `failed` (synthesis/build/admission error).
- **Durable first:** the record is appended to `<state>/notifications.jsonl` *before* the pipeline swap.
  If the record cannot be written, the guard is not attached and the failure is reported on stderr.
- Record fields: `id`, `ts`, `outcome`, `alert_id`, `rule`, `module`, `guard_name`, `guard_wasm_sha256`,
  `pipeline_version_before`/`after`, `report_path`, `reviewer_verdict`, `error`, `acknowledged_at`.
- **Visibility:** `/health` gains `unacknowledged_notifications`; `modwarden notifications` lists;
  `modwarden ack <id>` records an acknowledgement.
- **Webhook (agnostic push):** `--notify-webhook <url>` sends the same JSON as a best-effort `POST`,
  after the durable write. A delivery failure is recorded on the notification (`delivery_error`) and never
  blocks or rolls back a patch.

## Non-goals / anti-goals
- No blocking approval gate: patches still apply without waiting for a human (zero-downtime goal).
- No retry loop or queue for the webhook in this iteration; no vendor-specific payloads (Slack etc.).
- Secrets: the webhook URL may embed credentials, so it is never logged or written into a record.

## Constraints
- `.agents/rules/modwarden-workflow.md`: three-beat `verb_noun` functions, named constants, wire DTOs only in
  `src/wire.rs`, `src/server.rs` the only axum importer, Fault-based errors in the service layer.
- Notification outcomes use only deterministic facts; no LLM text is trusted as a field except `report_path`.

## Approaches considered
1. **Chosen:** durable JSONL record + optional webhook + `/health` count + list/ack commands.
2. Webhook only: rejected, a down receiver would mean a silent patch.
3. Block the patch until acknowledged: rejected, contradicts zero-downtime remediation and leaves the exploit open.

## Left to the builder
A `Notifier` abstraction vs free functions; webhook HTTP client (`ureq` is already a dependency); the exact
`/health` wire field placement in `src/wire.rs`; how `ack` locates a record by id prefix.
