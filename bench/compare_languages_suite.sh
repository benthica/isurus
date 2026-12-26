#!/bin/sh
set -eu

REPO_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
ISURUS_BIN="${ISURUS_BIN:-$REPO_ROOT/target/debug/isurus}"
TMP_OUT="/tmp/isurus_saas_api_bench_$$"
trap 'rm -f "$TMP_OUT" "$TMP_OUT.isurus_hash"; rm -rf "$REPO_ROOT/examples/isurus_saas_api/.isr"' EXIT

if [ ! -x "$ISURUS_BIN" ]; then
  echo "error: isurus binary not found at $ISURUS_BIN (set ISURUS_BIN=/path/to/isurus)" >&2
  exit 1
fi

echo "=== Isurus vNext Cross-Language Parity Benchmark ==="
"$ISURUS_BIN" check "$REPO_ROOT/examples/isurus_saas_api/src/main.isr"
"$ISURUS_BIN" test "$REPO_ROOT/examples/isurus_saas_api/src/main.isr"

t0=$(date +%s%3N)
"$ISURUS_BIN" build "$REPO_ROOT/examples/isurus_saas_api/src/main.isr" -o "$TMP_OUT"
t1=$(date +%s%3N)
compile_ms=$((t1 - t0))

bin_bytes=$(wc -c < "$TMP_OUT" | tr -d ' ')
bin_kb=$(( (bin_bytes + 1023) / 1024 ))

r0=$(date +%s%3N)
"$TMP_OUT"
r1=$(date +%s%3N)
run_ms=$((r1 - r0))

echo "MEASURED: binary_bytes=${bin_bytes} binary_kb=${bin_kb}KB compile_ms=${compile_ms}ms cold_start_run_ms=${run_ms}ms"
