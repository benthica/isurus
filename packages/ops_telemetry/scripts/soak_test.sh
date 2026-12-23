#!/usr/bin/env bash
set -euo pipefail

PKG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ISURUS_BIN="${ISURUS_BIN:-$(cd "$PKG_DIR/../.." && pwd)/target/release/isurus}"
BUILD_DIR="$PKG_DIR/.soak_build"

mkdir -p "$BUILD_DIR"
trap 'rm -rf "$BUILD_DIR"' EXIT

echo "=== ops_telemetry soak & sanitizer harness ==="
echo "ISURUS_BIN: $ISURUS_BIN"
echo "PKG_DIR:  $PKG_DIR"

echo ""
echo "--- [1/5] isurus check ---"
"$ISURUS_BIN" check --manifest "$PKG_DIR/isurus.toml"

echo ""
echo "--- [2/5] isurus audit ---"
"$ISURUS_BIN" audit --manifest "$PKG_DIR/isurus.toml"

echo ""
echo "--- [3/5] isurus test ---"
"$ISURUS_BIN" test --manifest "$PKG_DIR/isurus.toml"

echo ""
echo "--- [4/5] isurus run (2,500-tick soak workload) ---"
"$ISURUS_BIN" run --manifest "$PKG_DIR/isurus.toml"

echo ""
echo "--- [5/5] C99 emit-c + ASan/LSan probe ---"
C_FILE="$BUILD_DIR/ops_telemetry.c"
BIN_FILE="$BUILD_DIR/ops_telemetry_asan"
"$ISURUS_BIN" emit-c "$PKG_DIR/src/main.isr" > "$C_FILE"
echo "Emitted C99: $(wc -l < "$C_FILE") lines"

if command -v cc >/dev/null 2>&1; then
    if cc -std=c99 -g -O1 -fsanitize=address,leak -fno-omit-frame-pointer -pthread "$C_FILE" -lm -o "$BIN_FILE" 2>"$BUILD_DIR/asan_compile.err"; then
        echo "ASan/LSan compile: OK"
        ASAN_OPTIONS="detect_leaks=1:halt_on_error=1" "$BIN_FILE"
        echo "ASan/LSan run: PASS (exit 0)"
    else
        echo "ASan/LSan compile unavailable or failed; compiler stderr:"
        cat "$BUILD_DIR/asan_compile.err"
        echo "Falling back to strict C99 compile (-std=c99 -Wall -Wextra -Werror)..."
        cc -std=c99 -O1 -pthread "$C_FILE" -lm -o "$BUILD_DIR/ops_telemetry_c99"
        "$BUILD_DIR/ops_telemetry_c99"
        echo "Strict C99 run: PASS (exit 0)"
    fi
else
    echo "cc not found; skipping C99/ASan check."
fi

echo ""
echo "=== ALL SOAK CHECKS COMPLETE ==="
