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
OS="$(uname -s 2>/dev/null || echo unknown)"

find_first_header() {
    for _hdr in "$@"; do
        if [ -n "$_hdr" ] && [ -f "$_hdr" ]; then
            printf '%s\n' "$_hdr"
            return 0
        fi
    done
    return 1
}

find_dylib() {
    _base="$1"
    shift
    for _dir in "$@"; do
        [ -n "$_dir" ] && [ -d "$_dir" ] || continue
        if [ -f "$_dir/$_base.dylib" ]; then
            printf '%s\n' "$_dir/$_base.dylib"
            return 0
        fi
        for _cand in "$_dir/$_base".*.dylib; do
            if [ -f "$_cand" ]; then
                printf '%s\n' "$_cand"
                return 0
            fi
        done
    done
    return 1
}

find_dll() {
    for _dir in "$@"; do
        [ -n "$_dir" ] && [ -d "$_dir" ] || continue
        for _cand in "$_dir/libpq.dll" "$_dir/libpq"*.dll; do
            if [ -f "$_cand" ]; then
                printf '%s\n' "$_cand"
                return 0
            fi
        done
    done
    return 1
}

case "$OS" in
    Linux*)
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
        ;;
    Darwin*)
        BREW_LIBPQ_PREFIX=""
        if command -v brew >/dev/null 2>&1; then
            BREW_LIBPQ_PREFIX="$(brew --prefix libpq 2>/dev/null || true)"
        fi

        if PQ_HDR="$(find_first_header \
            "${BREW_LIBPQ_PREFIX:+$BREW_LIBPQ_PREFIX/include/libpq-fe.h}" \
            "/opt/homebrew/opt/libpq/include/libpq-fe.h" \
            "/usr/local/opt/libpq/include/libpq-fe.h" \
            "/opt/homebrew/include/libpq-fe.h" \
            "/usr/local/include/libpq-fe.h" \
            "/usr/include/postgresql/libpq-fe.h" \
            "/usr/include/libpq-fe.h")"; then
            echo "INFO: $PQ_HDR found."
        else
            echo "SKIP: libpq-fe.h not found (checked Homebrew Apple Silicon/Intel keg-only libpq and /usr/include); install with 'brew install libpq'."
        fi

        if PQ_LIB="$(find_dylib libpq \
            "${BREW_LIBPQ_PREFIX:+$BREW_LIBPQ_PREFIX/lib}" \
            "/opt/homebrew/opt/libpq/lib" \
            "/usr/local/opt/libpq/lib" \
            "/opt/homebrew/lib" \
            "/usr/local/lib" \
            "/usr/lib")"; then
            echo "INFO: runtime libpq shared library present: $PQ_LIB"
        else
            echo "SKIP: libpq.dylib not found (checked Homebrew Apple Silicon/Intel keg-only libpq and /usr/lib)."
        fi
        ;;
    MINGW*|MSYS*|CYGWIN*)
        VCPKG_BASE="${VCPKG_INSTALLATION_ROOT:-${VCPKG_ROOT:-}}"
        if PQ_HDR="$(find_first_header \
            "${VCPKG_BASE:+$VCPKG_BASE/installed/x64-windows/include/libpq-fe.h}" \
            "/c/vcpkg/installed/x64-windows/include/libpq-fe.h" \
            "/mingw64/include/libpq-fe.h" \
            "/ucrt64/include/libpq-fe.h" \
            "/clang64/include/libpq-fe.h" \
            "/usr/include/postgresql/libpq-fe.h" \
            "/usr/include/libpq-fe.h")"; then
            echo "INFO: $PQ_HDR found."
        else
            echo "SKIP: libpq-fe.h not found (checked vcpkg and MSYS2/MinGW paths); install with vcpkg or 'pacman -S mingw-w64-x86_64-postgresql'."
        fi

        if PQ_LIB="$(find_dll \
            "${VCPKG_BASE:+$VCPKG_BASE/installed/x64-windows/bin}" \
            "/c/vcpkg/installed/x64-windows/bin" \
            "/mingw64/bin" \
            "/ucrt64/bin" \
            "/clang64/bin" \
            "/usr/bin")"; then
            echo "INFO: runtime libpq shared library present: $PQ_LIB"
        else
            echo "SKIP: libpq.dll not found (checked vcpkg and MSYS2/MinGW bin paths)."
        fi
        ;;
    *)
        echo "SKIP: libpq-fe.h check unsupported on OS '$OS'; runtime C/FFI link test skipped."
        echo "SKIP: libpq shared library check unsupported on OS '$OS'."
        ;;
esac

echo "OK: ffi_postgres verification passed."
