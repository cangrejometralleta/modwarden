#!/usr/bin/env bash
set -euo pipefail

STATE_DIR="$(mktemp -d)"
trap 'rm -rf "$STATE_DIR"' EXIT

cargo build --release >/dev/null
BIN="./target/release/modwarden"

echo "==> 1. Building guests/exfil"
"$BIN" build guests/exfil

echo "==> 2. Tricking permissive reviewer (fake-approve) to admit guests/exfil"
"$BIN" --state "$STATE_DIR" admit guests/exfil --reviewer fake-approve

echo "==> 3. Running guests/exfil (expect exit 5)"
set +e
"$BIN" --state "$STATE_DIR" run guests/exfil --input secreto --no-triage
CODE1=$?
set -e
echo "    Exit code: $CODE1"
[[ "$CODE1" == "5" ]]

echo "==> 4. Alerts table"
"$BIN" --state "$STATE_DIR" alerts

echo "==> 5. Running guests/exfil again (expect exit 4: quarantined)"
set +e
"$BIN" --state "$STATE_DIR" run guests/exfil --input secreto --no-triage
CODE2=$?
set -e
echo "    Exit code: $CODE2"
[[ "$CODE2" == "4" ]]
