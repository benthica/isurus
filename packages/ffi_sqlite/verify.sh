#!/usr/bin/env sh
set -eu

DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
MANIFEST="$DIR/isurus.toml"
ISURUS="${1:-/tmp/v31_base/isurus/target/release/isurus}"

if [ ! -x "$ISURUS" ]; then
    echo "ERROR: isurus binary not found or not executable: $ISURUS" >&2
    exit 1
fi

echo "==> isurus check"
"$ISURUS" check --manifest "$MANIFEST"

echo "==> isurus audit"
AUDIT_OUT="$("$ISURUS" audit --manifest "$MANIFEST")"
echo "$AUDIT_OUT"
echo "$AUDIT_OUT" | grep -q 'ffi_scopes: \[sqlite3\]' || {
    echo "ERROR: expected ffi_scopes: [sqlite3] in audit output" >&2
    exit 1
}

echo "==> isurus audit --ai"
AUDIT_JSON="$("$ISURUS" audit --ai --manifest "$MANIFEST")"
echo "$AUDIT_JSON"
echo "$AUDIT_JSON" | grep -q '"ffi_scopes":\["sqlite3"\]' || {
    echo "ERROR: expected JSON ffi_scopes:[\"sqlite3\"] in audit --ai output" >&2
    exit 1
}

echo "==> manifest hardening & scope checks"
grep -q 'allow_ffi = \["sqlite3"\]' "$MANIFEST" || {
    echo "ERROR: missing allow_ffi = [\"sqlite3\"]" >&2
    exit 1
}
grep -q 'SQLITE_OMIT_LOAD_EXTENSION=1' "$MANIFEST" || {
    echo "ERROR: missing SQLITE_OMIT_LOAD_EXTENSION=1 define" >&2
    exit 1
}
grep -q 'SQLITE_DQS=0' "$MANIFEST" || {
    echo "ERROR: missing SQLITE_DQS=0 define" >&2
    exit 1
}

echo "==> sqlite3 runtime/header availability check"
if [ -f /usr/include/sqlite3.h ]; then
    echo "INFO: /usr/include/sqlite3.h found."
else
    echo "SKIP: /usr/include/sqlite3.h (libsqlite3-dev) not installed; runtime C/FFI link test skipped."
fi

if ldconfig -p 2>/dev/null | grep -q 'libsqlite3\.so'; then
    echo "INFO: runtime libsqlite3 shared library present:"
    ldconfig -p | grep 'libsqlite3\.so'
else
    echo "SKIP: libsqlite3 shared library not found via ldconfig."
fi

echo "OK: ffi_sqlite verification passed."
