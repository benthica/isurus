#!/usr/bin/env bash
set -euo pipefail

# Local runner for Isurus live DB E2E tests (Phase A Item 3).
# Checks availability of isurus, libsqlite3, libpq, sqlite3, psql (and optional redis-cli),
# prints clear RUN/PASS/SKIP/FAIL statuses, and compiles & runs:
#   - test_sqlite_e2e.isr
#   - test_postgres_e2e.isr
#
# Usage:
#   ./run_db_e2e.sh [--strict]
#
# Pass --strict to treat skipped checks (missing tools/libs/services) as failures.

STRICT=0
for arg in "$@"; do
  case "$arg" in
    --strict) STRICT=1 ;;
    -h|--help)
      echo "Usage: $0 [--strict]"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

# Configurable paths (defaults match Phase A workspace layout)
ISURUS_REPO="${ISURUS_REPO:-/tmp/isurus_320}"
if [[ -z "${ISURUS_BIN:-}" ]]; then
  if [[ -x "${ISURUS_REPO}/target/release/isurus" ]]; then
    ISURUS_BIN="${ISURUS_REPO}/target/release/isurus"
  elif command -v isurus >/dev/null 2>&1; then
    ISURUS_BIN="$(command -v isurus)"
  else
    ISURUS_BIN="${ISURUS_REPO}/target/release/isurus"
  fi
fi

SQLITE_E2E_TEST="${SQLITE_E2E_TEST:-/tmp/phase_a_agents/a07/test_sqlite_e2e.isr}"
POSTGRES_E2E_TEST="${POSTGRES_E2E_TEST:-/tmp/phase_a_agents/a08/test_postgres_e2e.isr}"
SQLITE_DB_PATH="${SQLITE_DB_PATH:-/tmp/isurus_ci.db}"

# Postgres defaults match .github/workflows/ci.yml db-integration job
PGHOST="${PGHOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:-isurus}"
export PGPASSWORD="${PGPASSWORD:-isurus_ci_password}"
PGDATABASE="${PGDATABASE:-isurus_ci}"
export DATABASE_URL="${DATABASE_URL:-postgresql://${PGUSER}:${PGPASSWORD}@${PGHOST}:${PGPORT}/${PGDATABASE}?sslmode=disable}"

REDIS_HOST="${REDIS_HOST:-127.0.0.1}"
REDIS_PORT="${REDIS_PORT:-6379}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/isurus_db_e2e.XXXXXX")"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

PASSED=0
SKIPPED=0
FAILED=0

record_pass() {
  PASSED=$((PASSED + 1))
  echo "PASS: $1"
}

record_skip() {
  SKIPPED=$((SKIPPED + 1))
  echo "SKIP: $1"
}

record_fail() {
  FAILED=$((FAILED + 1))
  echo "FAIL: $1" >&2
}

has_libsqlite3() {
  if [[ -f /usr/include/sqlite3.h ]]; then
    return 0
  fi
  if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists sqlite3 2>/dev/null; then
    return 0
  fi
  if command -v ldconfig >/dev/null 2>&1 && ldconfig -p 2>/dev/null | grep -q 'libsqlite3\.so'; then
    return 0
  fi
  return 1
}

has_libpq() {
  if [[ -f /usr/include/postgresql/libpq-fe.h || -f /usr/include/libpq-fe.h ]]; then
    return 0
  fi
  if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists libpq 2>/dev/null; then
    return 0
  fi
  if command -v ldconfig >/dev/null 2>&1 && ldconfig -p 2>/dev/null | grep -q 'libpq\.so'; then
    return 0
  fi
  return 1
}

echo "==> Environment & dependency check"
HAS_ISURUS=0
if [[ -x "$ISURUS_BIN" ]]; then
  HAS_ISURUS=1
  echo "INFO: isurus binary: $ISURUS_BIN"
else
  echo "SKIP: isurus binary not found or not executable: $ISURUS_BIN"
fi

HAS_LIBSQLITE3=0
if has_libsqlite3; then
  HAS_LIBSQLITE3=1
  echo "INFO: libsqlite3 detected"
else
  echo "SKIP: libsqlite3 (libsqlite3-dev) not found"
fi

HAS_LIBPQ=0
if has_libpq; then
  HAS_LIBPQ=1
  echo "INFO: libpq detected"
else
  echo "SKIP: libpq (libpq-dev) not found"
fi

HAS_SQLITE3_CLI=0
if command -v sqlite3 >/dev/null 2>&1; then
  HAS_SQLITE3_CLI=1
  echo "INFO: sqlite3 CLI: $(command -v sqlite3)"
else
  echo "SKIP: sqlite3 CLI not found"
fi

HAS_PSQL_CLI=0
if command -v psql >/dev/null 2>&1; then
  HAS_PSQL_CLI=1
  echo "INFO: psql CLI: $(command -v psql)"
else
  echo "SKIP: psql CLI not found"
fi

HAS_REDIS_CLI=0
if command -v redis-cli >/dev/null 2>&1; then
  HAS_REDIS_CLI=1
  echo "INFO: redis-cli: $(command -v redis-cli)"
else
  echo "SKIP: redis-cli not found (optional)"
fi

echo ""
echo "==> 1. SQLite CLI smoke check"
if [[ "$HAS_SQLITE3_CLI" -eq 1 ]]; then
  SMOKE_DB="$TMP_DIR/isurus_smoke.db"
  if sqlite3 "$SMOKE_DB" "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO items (name) VALUES ('ok'); SELECT name FROM items;" | grep -qx "ok"; then
    record_pass "sqlite3 CLI smoke check"
  else
    record_fail "sqlite3 CLI smoke check"
  fi
else
  record_skip "sqlite3 CLI smoke check (sqlite3 not installed)"
fi

echo ""
echo "==> 2. SQLite E2E (test_sqlite_e2e.isr)"
if [[ "$HAS_ISURUS" -eq 0 ]]; then
  record_skip "test_sqlite_e2e.isr (isurus binary unavailable)"
elif [[ "$HAS_LIBSQLITE3" -eq 0 ]]; then
  record_skip "test_sqlite_e2e.isr (libsqlite3 unavailable)"
elif [[ ! -f "$SQLITE_E2E_TEST" ]]; then
  record_skip "test_sqlite_e2e.isr (test file not found: $SQLITE_E2E_TEST)"
else
  SQLITE_OUT="$TMP_DIR/test_sqlite_e2e"
  echo "RUN: $ISURUS_BIN build $SQLITE_E2E_TEST -o $SQLITE_OUT"
  if "$ISURUS_BIN" build "$SQLITE_E2E_TEST" -o "$SQLITE_OUT" && "$SQLITE_OUT"; then
    record_pass "test_sqlite_e2e.isr"
  else
    record_fail "test_sqlite_e2e.isr (compile or run failed; ensure native isurus_sqlite3_* shim is linked)"
  fi
fi

echo ""
echo "==> 3. PostgreSQL CLI connectivity check"
PG_READY=0
if [[ "$HAS_PSQL_CLI" -eq 1 ]]; then
  if psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$PGDATABASE" -v ON_ERROR_STOP=1 \
      -c "CREATE TABLE IF NOT EXISTS items (id SERIAL PRIMARY KEY, name TEXT); INSERT INTO items (name) VALUES ('ok'); SELECT name FROM items LIMIT 1;" \
      | grep -q "ok"; then
    PG_READY=1
    record_pass "psql connectivity smoke check (${PGHOST}:${PGPORT}/${PGDATABASE})"
  else
    record_skip "psql connectivity check (postgres not reachable at ${PGHOST}:${PGPORT}/${PGDATABASE})"
  fi
else
  record_skip "psql connectivity check (psql not installed)"
fi

echo ""
echo "==> 4. PostgreSQL E2E (test_postgres_e2e.isr)"
if [[ "$HAS_ISURUS" -eq 0 ]]; then
  record_skip "test_postgres_e2e.isr (isurus binary unavailable)"
elif [[ "$HAS_LIBPQ" -eq 0 ]]; then
  record_skip "test_postgres_e2e.isr (libpq unavailable)"
elif [[ "$HAS_PSQL_CLI" -eq 1 && "$PG_READY" -eq 0 ]]; then
  record_skip "test_postgres_e2e.isr (postgres not reachable at ${PGHOST}:${PGPORT}/${PGDATABASE})"
elif [[ ! -f "$POSTGRES_E2E_TEST" ]]; then
  record_skip "test_postgres_e2e.isr (test file not found: $POSTGRES_E2E_TEST)"
else
  PG_OUT="$TMP_DIR/test_postgres_e2e"
  echo "RUN: $ISURUS_BIN build $POSTGRES_E2E_TEST -o $PG_OUT"
  if "$ISURUS_BIN" build "$POSTGRES_E2E_TEST" -o "$PG_OUT" && "$PG_OUT"; then
    record_pass "test_postgres_e2e.isr"
  else
    record_fail "test_postgres_e2e.isr (compile or run failed; ensure native isurus_pq_* shim is linked)"
  fi
fi

echo ""
echo "==> 5. Redis connectivity check (optional)"
if [[ "$HAS_REDIS_CLI" -eq 1 ]]; then
  if redis-cli -h "$REDIS_HOST" -p "$REDIS_PORT" ping 2>/dev/null | grep -qx "PONG"; then
    record_pass "redis-cli ping (${REDIS_HOST}:${REDIS_PORT})"
  else
    record_skip "redis-cli ping (redis not reachable at ${REDIS_HOST}:${REDIS_PORT})"
  fi
else
  record_skip "redis-cli ping (redis-cli not installed)"
fi

echo ""
echo "==> 6. Redis live TCP E2E (test_redis_live_e2e.isr)"
REDIS_E2E_TEST="${REDIS_E2E_TEST:-$ISURUS_REPO/packages/redis_client/test_redis_live_e2e.isr}"
REDIS_READY=0
if [[ "$REDIS_HOST" == "127.0.0.1" && "$REDIS_PORT" == "6379" ]] && command -v redis-cli >/dev/null 2>&1; then
  if redis-cli -h "$REDIS_HOST" -p "$REDIS_PORT" ping 2>/dev/null | grep -qx "PONG"; then
    REDIS_READY=1
  fi
fi
if [[ "$HAS_ISURUS" -eq 0 ]]; then
  record_skip "test_redis_live_e2e.isr (isurus binary unavailable)"
elif [[ ! -f "$REDIS_E2E_TEST" ]]; then
  record_skip "test_redis_live_e2e.isr (test file not found: $REDIS_E2E_TEST)"
elif [[ "$REDIS_READY" -eq 0 ]]; then
  record_skip "test_redis_live_e2e.isr (redis not reachable at 127.0.0.1:6379 or redis-cli missing)"
else
  echo "RUN: $ISURUS_BIN test --allow Net.Listen $REDIS_E2E_TEST"
  if "$ISURUS_BIN" test --allow Net.Listen "$REDIS_E2E_TEST"; then
    record_pass "test_redis_live_e2e.isr"
  else
    record_fail "test_redis_live_e2e.isr"
  fi
fi

echo ""
echo "==> Summary: passed=${PASSED} skipped=${SKIPPED} failed=${FAILED}"

if [[ "$FAILED" -gt 0 ]]; then
  exit 1
fi
if [[ "$STRICT" -eq 1 && "$SKIPPED" -gt 0 ]]; then
  echo "ERROR: --strict mode enabled and ${SKIPPED} check(s) were skipped." >&2
  exit 1
fi
exit 0
