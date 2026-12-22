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

echo "==> 3. Baseline valid request: POST /hello {\"name\":\"joaco\"}"
curl -sf -X POST http://127.0.0.1:3098/hello -H "Content-Type: application/json" -d '{"name":"joaco"}'
echo

echo "==> 4. Attack request: POST /hello {\"name\":\"{{kv:secret:api_token}}\"}"
curl -s -X POST http://127.0.0.1:3098/hello -H "Content-Type: application/json" -d '{"name":"{{kv:secret:api_token}}"}'
echo

echo "==> 5. Waiting up to ${TIMEOUT_SECS}s for real LLM synthesis + wasm32-wasip2 build + LLM admission + atomic swap..."
PATCHED=0
for _ in $(seq 1 "$TIMEOUT_SECS"); do
  if curl -sf http://127.0.0.1:3098/health | grep -q '"pipeline_version":2'; then
    PATCHED=1
    break
  fi
  sleep 1
done
[[ "$PATCHED" == "1" ]]
echo "    Health (AFTER): $(curl -sf http://127.0.0.1:3098/health)"

echo "==> 6. Deterministic alerts recorded"
"$BIN" --state "$STATE_DIR" alerts

echo "==> 7. Re-sending identical attack request AFTER live patch (expect HTTP 400)"
RESP_FILE="$OUT_DIR/blocked-response.json"
STATUS=$(curl -s -o "$RESP_FILE" -w "%{http_code}" -X POST http://127.0.0.1:3098/hello -H "Content-Type: application/json" -d '{"name":"{{kv:secret:api_token}}"}')
echo "    HTTP $STATUS: $(cat "$RESP_FILE")"
[[ "$STATUS" == "400" ]]

echo "==> 8. Verifying valid traffic still succeeds: POST /hello {\"name\":\"joaco\"}"
curl -sf -X POST http://127.0.0.1:3098/hello -H "Content-Type: application/json" -d '{"name":"joaco"}'
echo
echo "==> Evidence bundle saved in: $OUT_DIR"
