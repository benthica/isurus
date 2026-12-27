#!/usr/bin/env bash
# Build and soak-test the Isurus Real-World Production Service Template.
#
# Usage:
#   # Quick smoke soak (15s, in-memory mode, --os-sandbox-strict):
#   examples/production_service/run_soak.sh --duration 15
#
#   # Full 24h soak against PostgreSQL 16 (after `docker compose up -d`):
#   PGHOST=127.0.0.1 PGPORT=5432 PGUSER=isurus PGDATABASE=prod_service PGPASSWORD=isurus_dev_password \
#     examples/production_service/run_soak.sh --duration 86400 --sample-interval 60 \
#     --report-csv soak_24h.csv --report-json soak_24h.json
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SRC="$HERE/server.isr"

ISURUS="${ISURUS:-}"
if [ -z "$ISURUS" ]; then
  if [ -x "$ROOT/target/release/isurus" ]; then
    ISURUS="$ROOT/target/release/isurus"
  elif command -v isurus >/dev/null 2>&1; then
    ISURUS="$(command -v isurus)"
  else
    (cd "$ROOT" && cargo build --release --bin isurus)
    ISURUS="$ROOT/target/release/isurus"
  fi
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/isurus_prod_soak.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

echo "== [1/4] Static check (capabilities, taint, types, macros)"
"$ISURUS" check "$SRC"

echo "== [2/4] Unit tests (derive Default/Ord/Eq/Hash/Json + contracts)"
"$ISURUS" test "$SRC"

echo "== [3/4] Contract fuzzing"
"$ISURUS" fuzz "$SRC"

BIN="$WORK/prod_service"
SANDBOX_FLAG="${SANDBOX_FLAG:---os-sandbox-strict}"

echo "== [4/4] Build release binary ($SANDBOX_FLAG) and run soak harness"
"$ISURUS" build --release "$SANDBOX_FLAG" "$SRC" -o "$BIN"

python3 "$HERE/soak.py" --binary "$BIN" "$@"
