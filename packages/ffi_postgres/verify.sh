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
echo "$AUDIT_OUT" | grep -q 'ffi_scopes: \[pq\]' || {
    echo "ERROR: expected ffi_scopes: [pq] in audit output" >&2
    exit 1
}

echo "==> isurus audit --ai"
AUDIT_JSON="$("$ISURUS" audit --ai --manifest "$MANIFEST")"
echo "$AUDIT_JSON"
echo "$AUDIT_JSON" | grep -q '"ffi_scopes":\["pq"\]' || {
    echo "ERROR: expected JSON ffi_scopes:[\"pq\"] in audit --ai output" >&2
    exit 1
}

echo "==> manifest hardening & scope checks"
grep -q 'allow_ffi = \["pq"\]' "$MANIFEST" || {
    echo "ERROR: missing allow_ffi = [\"pq\"]" >&2
    exit 1
}
grep -q 'FFI(\\"pq\\")' "$MANIFEST" || {
    echo "ERROR: missing FFI(\"pq\") in allow list" >&2
    exit 1
}
grep -q 'native_link_libs = \["pq"\]' "$MANIFEST" || {
    echo "ERROR: missing native_link_libs = [\"pq\"]" >&2
    exit 1
}
grep -q 'ISURUS_PG_SSLMODE_VERIFY_DEFAULT=1' "$MANIFEST" || {
    echo "ERROR: missing ISURUS_PG_SSLMODE_VERIFY_DEFAULT=1 define" >&2
    exit 1
}

echo "==> libpq runtime/header availability check"
if [ -f /usr/include/postgresql/libpq-fe.h ]; then
    echo "INFO: /usr/include/postgresql/libpq-fe.h found."
else
    echo "SKIP: /usr/include/postgresql/libpq-fe.h (libpq-dev) not installed; runtime C/FFI link test skipped."
fi

if ldconfig -p 2>/dev/null | grep -q 'libpq\.so'; then
    echo "INFO: runtime libpq shared library present:"
    ldconfig -p | grep 'libpq\.so'
else
    echo "SKIP: libpq shared library not found via ldconfig."
fi

echo "OK: ffi_postgres verification passed."
