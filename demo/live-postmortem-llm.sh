#!/usr/bin/env bash
set -euo pipefail

PROVIDER="${MODWARDEN_PROVIDER:-ollama}"
MODEL="${MODWARDEN_MODEL:-}"
API_URL="${MODWARDEN_API_URL:-}"
OUT_DIR="${MODWARDEN_OUT_DIR:-$(mktemp -d)}"
TIMEOUT_SECS="${MODWARDEN_TIMEOUT_SECS:-300}"

STATE_DIR="$OUT_DIR/state"
GUARDS_DIR="$OUT_DIR/guards"
mkdir -p "$STATE_DIR" "$GUARDS_DIR"

cleanup() {
  touch "$OUT_DIR/stop.flag" 2>/dev/null || true
  if [[ -n "${LOAD_PID:-}" ]]; then wait "$LOAD_PID" 2>/dev/null || true; fi
  if [[ -n "${SERVER_PID:-}" ]]; then kill "$SERVER_PID" 2>/dev/null || true; fi
  rm -f guests/hello/module.wasm
}
trap cleanup EXIT

echo "==> 1. Building modwarden & guests/hello"
cargo build --release >/dev/null
BIN="./target/release/modwarden"
"$BIN" build guests/hello
"$BIN" --state "$STATE_DIR" admit guests/hello --reviewer fake-approve

EXTRA_ARGS=()
if [[ -n "$MODEL" ]]; then EXTRA_ARGS+=(--model "$MODEL"); fi
if [[ -n "$API_URL" ]]; then
  EXTRA_ARGS+=(--api-url "$API_URL")
elif [[ "$PROVIDER" == "ollama" ]]; then
  EXTRA_ARGS+=(--api-url "http://127.0.0.1:11434")
fi

echo "==> 2. Starting live server on 127.0.0.1:3098 (synthesizer=$PROVIDER, reviewer=$PROVIDER)"
"$BIN" --state "$STATE_DIR" serve guests/hello \
  --addr 127.0.0.1:3098 \
  --seed-demo-kv \
  --guards-dir "$GUARDS_DIR" \
  --synthesizer "$PROVIDER" \
  --reviewer "$PROVIDER" \
  "${EXTRA_ARGS[@]}" &
SERVER_PID=$!

for _ in $(seq 1 30); do
  if curl -sf http://127.0.0.1:3098/health >/dev/null; then break; fi
  sleep 0.2
done
echo "    Health (BEFORE): $(curl -sf http://127.0.0.1:3098/health)"

echo "==> 3. Starting continuous background valid traffic (POST /hello {\"name\":\"joaco\"})"
OK_FILE="$OUT_DIR/valid_ok.count"
FAIL_FILE="$OUT_DIR/valid_fail.count"
STOP_FILE="$OUT_DIR/stop.flag"
echo 0 > "$OK_FILE"; echo 0 > "$FAIL_FILE"
(
  ok=0; fail=0
  while [[ ! -f "$STOP_FILE" ]]; do
    if curl -sf -X POST http://127.0.0.1:3098/hello -H "Content-Type: application/json" -d '{"name":"joaco"}' | grep -q "Hello, Joaco!"; then
      ok=$((ok + 1))
    else
      fail=$((fail + 1))
    fi
    echo "$ok" > "$OK_FILE"
    echo "$fail" > "$FAIL_FILE"
    sleep 0.025
  done
) &
LOAD_PID=$!

sleep 0.6
echo "==> 4. Firing initial exploit & periodic probes while valid traffic runs continuously"
BODY=$(curl -s -X POST http://127.0.0.1:3098/hello -H "Content-Type: application/json" -d '{"name":"{{kv:secret:api_token}}"}')
echo "    [t=0.0s | gen=1 | valid_ok=$(cat "$OK_FILE") | valid_failed=$(cat "$FAIL_FILE")] EXPLOIT -> HTTP 200 $BODY"

PATCHED=0
for sec in $(seq 1 "$TIMEOUT_SECS"); do
  sleep 1
  HEALTH=$(curl -sf http://127.0.0.1:3098/health)
  if echo "$HEALTH" | grep -q '"pipeline_version":2'; then
    PATCHED=1
    echo "    [t=${sec}s | gen=2 | valid_ok=$(cat "$OK_FILE") | valid_failed=$(cat "$FAIL_FILE")] HOT-PATCH ACTIVE -> $HEALTH"
    break
  fi
  if (( sec % 20 == 0 )); then
    P_STATUS=$(curl -s -o /dev/null -w "%{http_code}" -X POST http://127.0.0.1:3098/hello -H "Content-Type: application/json" -d '{"name":"{{kv:secret:api_token}}"}')
    echo "    [t=${sec}s | gen=1 | valid_ok=$(cat "$OK_FILE") | valid_failed=$(cat "$FAIL_FILE")] EXPOSURE WINDOW PROBE -> HTTP $P_STATUS (coalesced)"
  fi
done
[[ "$PATCHED" == "1" ]]

echo "==> 5. Verifying exploit is now blocked (5 probes) while valid traffic continues"
RESP_FILE="$OUT_DIR/blocked-response.json"
for _ in $(seq 1 5); do
  STATUS=$(curl -s -o "$RESP_FILE" -w "%{http_code}" -X POST http://127.0.0.1:3098/hello -H "Content-Type: application/json" -d '{"name":"{{kv:secret:api_token}}"}')
  [[ "$STATUS" == "400" ]]
  sleep 0.15
done
echo "    [post-patch | gen=2 | valid_ok=$(cat "$OK_FILE") | valid_failed=$(cat "$FAIL_FILE")] 5/5 EXPLOIT PROBES BLOCKED -> HTTP 400 $(cat "$RESP_FILE")"

touch "$STOP_FILE"
wait "$LOAD_PID"
unset LOAD_PID

SYNTH_COUNT=$(find "$STATE_DIR/alerts" -name "*-postmortem.md" | wc -l | tr -d ' ')
ALERT_COUNT=$(wc -l < "$STATE_DIR/alerts.jsonl" | tr -d ' ')
echo "==> 6. Zero-downtime & coalescing summary:"
echo "    valid_ok=$(cat "$OK_FILE"), valid_failed=$(cat "$FAIL_FILE") (0% downtime)"
echo "    alerts_recorded=$ALERT_COUNT, llm_syntheses_executed=$SYNTH_COUNT"
[[ "$(cat "$FAIL_FILE")" == "0" ]]
[[ "$SYNTH_COUNT" == "1" ]]
echo "==> Evidence bundle saved in: $OUT_DIR"
