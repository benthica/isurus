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
        for _cand in "$_dir/sqlite3.dll" "$_dir/libsqlite3"*.dll; do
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
        ;;
    Darwin*)
        BREW_SQLITE_PREFIX=""
        if command -v brew >/dev/null 2>&1; then
            BREW_SQLITE_PREFIX="$(brew --prefix sqlite 2>/dev/null || true)"
        fi
        SDK_PATH=""
        if command -v xcrun >/dev/null 2>&1; then
            SDK_PATH="$(xcrun --show-sdk-path 2>/dev/null || true)"
        fi

        if SQLITE_HDR="$(find_first_header \
            "${BREW_SQLITE_PREFIX:+$BREW_SQLITE_PREFIX/include/sqlite3.h}" \
            "/opt/homebrew/opt/sqlite/include/sqlite3.h" \
            "/usr/local/opt/sqlite/include/sqlite3.h" \
            "/opt/homebrew/include/sqlite3.h" \
            "/usr/local/include/sqlite3.h" \
            "/usr/include/sqlite3.h" \
            "${SDK_PATH:+$SDK_PATH/usr/include/sqlite3.h}")"; then
            echo "INFO: $SQLITE_HDR found."
        else
            echo "SKIP: sqlite3.h not found (checked Homebrew Apple Silicon/Intel, /usr/include, Xcode SDK); install with 'brew install sqlite'."
        fi

        if SQLITE_LIB="$(find_dylib libsqlite3 \
            "${BREW_SQLITE_PREFIX:+$BREW_SQLITE_PREFIX/lib}" \
            "/opt/homebrew/opt/sqlite/lib" \
            "/usr/local/opt/sqlite/lib" \
            "/opt/homebrew/lib" \
            "/usr/local/lib" \
            "/usr/lib")"; then
            echo "INFO: runtime libsqlite3 shared library present: $SQLITE_LIB"
        else
            echo "SKIP: libsqlite3.dylib not found on disk (checked Homebrew Apple Silicon/Intel and /usr/lib; note macOS dyld shared cache may still provide it)."
        fi
        ;;
    MINGW*|MSYS*|CYGWIN*)
        VCPKG_BASE="${VCPKG_INSTALLATION_ROOT:-${VCPKG_ROOT:-}}"
        if SQLITE_HDR="$(find_first_header \
            "${VCPKG_BASE:+$VCPKG_BASE/installed/x64-windows/include/sqlite3.h}" \
            "/c/vcpkg/installed/x64-windows/include/sqlite3.h" \
            "/mingw64/include/sqlite3.h" \
            "/ucrt64/include/sqlite3.h" \
            "/clang64/include/sqlite3.h" \
            "/usr/include/sqlite3.h")"; then
            echo "INFO: $SQLITE_HDR found."
        else
            echo "SKIP: sqlite3.h not found (checked vcpkg and MSYS2/MinGW paths); install with vcpkg or 'pacman -S mingw-w64-x86_64-sqlite3'."
        fi

        if SQLITE_LIB="$(find_dll \
            "${VCPKG_BASE:+$VCPKG_BASE/installed/x64-windows/bin}" \
            "/c/vcpkg/installed/x64-windows/bin" \
            "/mingw64/bin" \
            "/ucrt64/bin" \
            "/clang64/bin" \
            "/usr/bin")"; then
            echo "INFO: runtime sqlite3 shared library present: $SQLITE_LIB"
        else
            echo "SKIP: sqlite3.dll / libsqlite3*.dll not found (checked vcpkg and MSYS2/MinGW bin paths)."
        fi
        ;;
    *)
        echo "SKIP: sqlite3.h check unsupported on OS '$OS'; runtime C/FFI link test skipped."
        echo "SKIP: libsqlite3 shared library check unsupported on OS '$OS'."
        ;;
esac

echo "OK: ffi_sqlite verification passed."
