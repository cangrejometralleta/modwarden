#!/usr/bin/env bash
set -euo pipefail

STATE_DIR="$(mktemp -d)"
GUARDS_DIR="$(mktemp -d)"
cleanup() {
  if [[ -n "${SERVER_PID:-}" ]]; then kill "$SERVER_PID" 2>/dev/null || true; fi
  rm -rf "$STATE_DIR" "$GUARDS_DIR"
}
trap cleanup EXIT

echo "==> 1. Building modwarden & guests/hello"
cargo build --release >/dev/null
BIN="./target/release/modwarden"
"$BIN" build guests/hello
"$BIN" --state "$STATE_DIR" admit guests/hello --reviewer fake-approve

echo "==> 2. Starting live server on 127.0.0.1:3099 (event-driven auto-postmortem ON)"
"$BIN" --state "$STATE_DIR" serve guests/hello \
  --addr 127.0.0.1:3099 \
  --seed-demo-kv \
  --guards-dir "$GUARDS_DIR" \
  --synthesizer deterministic \
  --reviewer fake-approve &
SERVER_PID=$!

for _ in $(seq 1 30); do
  if curl -sf http://127.0.0.1:3099/health >/dev/null; then break; fi
  sleep 0.2
done

echo "==> 3. Starting background valid traffic"
OK_FILE="$STATE_DIR/ok"
FAIL_FILE="$STATE_DIR/fail"
STOP_FILE="$STATE_DIR/stop"
echo 0 > "$OK_FILE"; echo 0 > "$FAIL_FILE"
(
  while [[ ! -f "$STOP_FILE" ]]; do
    if curl -sf -X POST http://127.0.0.1:3099/hello -H "Content-Type: application/json" -d '{"name":"joaco"}' | grep -q "Hello, Joaco!"; then
      echo $(( $(cat "$OK_FILE") + 1 )) > "$OK_FILE"
    else
      echo $(( $(cat "$FAIL_FILE") + 1 )) > "$FAIL_FILE"
    fi
  done
) &
LOAD_PID=$!

sleep 0.3
echo "==> 4. Sending exploit payload: {{kv:secret:api_token}} (triggers automatic background postmortem)"
curl -s -X POST http://127.0.0.1:3099/hello -H "Content-Type: application/json" -d '{"name":"{{kv:secret:api_token}}"}'
echo

echo "==> 5. Waiting for event-driven background worker to attach guard (pipeline_version == 2)"
PATCHED=0
for _ in $(seq 1 60); do
  if curl -sf http://127.0.0.1:3099/health | grep -q '"pipeline_version":2'; then
    PATCHED=1
    break
  fi
  sleep 0.25
done
[[ "$PATCHED" == "1" ]]

echo "==> 6. Deterministic alerts"
"$BIN" --state "$STATE_DIR" alerts

echo "==> 7. Re-sending exploit payload (expect HTTP 400)"
STATUS=$(curl -s -o /dev/null -w "%{http_code}" -X POST http://127.0.0.1:3099/hello -H "Content-Type: application/json" -d '{"name":"{{kv:secret:api_token}}"}')
echo "    HTTP status: $STATUS"
[[ "$STATUS" == "400" ]]

touch "$STOP_FILE"
wait "$LOAD_PID"
echo "==> 8. Zero-downtime summary: valid_ok=$(cat "$OK_FILE"), valid_failed=$(cat "$FAIL_FILE")"
[[ "$(cat "$FAIL_FILE")" == "0" ]]
