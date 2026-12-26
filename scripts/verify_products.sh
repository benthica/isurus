#!/usr/bin/env sh
# Verification runner for Isurus Wave 8 products and stack SDK:
#   1. Strict C99 build via Makefile.products
#   2. Binary --self-test execution for all 7 products
#   3. ASan + UBSan test_*.c suites for all 7 products
#   4. tests/test_isurus_stack_sdk.c under ASan + UBSan
#
# Prints a pass/fail summary table and exits non-zero if any check fails.

set -u

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT" || exit 1

CC="${CC:-cc}"
BIN_DIR="${BIN_DIR:-bin}"
ASAN_DIR="${ASAN_DIR:-$BIN_DIR/asan}"
ASAN_CFLAGS="${ASAN_CFLAGS:--std=c99 -O1 -g -Wall -Wextra -Werror -pthread -fsanitize=address,undefined -fno-omit-frame-pointer -I runtime}"
PRODUCTS="gateway kv ledgerd telemetryd searchd authd mq"

TMP_RESULTS="$(mktemp "${TMPDIR:-/tmp}/isurus_verify_XXXXXX")"
trap 'rm -f "$TMP_RESULTS"' EXIT INT TERM

FAILURES=0

record_result() {
    name="$1"
    build_st="$2"
    selftest_st="$3"
    asan_st="$4"
    printf '%s|%s|%s|%s\n' "$name" "$build_st" "$selftest_st" "$asan_st" >> "$TMP_RESULTS"
    if [ "$build_st" = "FAIL" ] || [ "$selftest_st" = "FAIL" ] || [ "$asan_st" = "FAIL" ]; then
        FAILURES=$((FAILURES + 1))
    fi
}

mkdir -p "$BIN_DIR" "$ASAN_DIR"

echo "=== Isurus Wave 8 Product Verification ==="
echo "CC:       $CC"
echo "BIN_DIR:  $BIN_DIR"
echo "ASAN_DIR: $ASAN_DIR"
echo ""

for p in $PRODUCTS; do
    bin="$BIN_DIR/isurus-$p"
    build_st="SKIP"
    selftest_st="SKIP"
    asan_st="SKIP"

    echo "--- [product: isurus-$p] ---"

    if [ ! -d "products/isurus-$p" ]; then
        echo "  [WARN] products/isurus-$p not found"
        record_result "isurus-$p" "FAIL" "SKIP" "SKIP"
        continue
    fi

    # 1. Strict C99 build
    if make -f Makefile.products CC="$CC" BIN_DIR="$BIN_DIR" "$bin"; then
        build_st="PASS"
    else
        build_st="FAIL"
        selftest_st="SKIP"
    fi

    # 2. --self-test
    if [ "$build_st" = "PASS" ]; then
        if "$bin" --self-test; then
            selftest_st="PASS"
        else
            selftest_st="FAIL"
        fi
    fi

    # 3. ASan/UBSan test_*.c suites
    found_tests=0
    asan_ok=1
    for t in products/"isurus-$p"/test_*.c; do
        [ -f "$t" ] || continue
        found_tests=1
        base="$(basename "$t" .c)"
        out="$ASAN_DIR/isurus-$p-$base"
        echo "  [asan] compiling $t"
        # shellcheck disable=SC2086
        if $CC $ASAN_CFLAGS -I "products/isurus-$p" -o "$out" "$t"; then
            echo "  [asan] running $out"
            if ! "$out"; then
                asan_ok=0
            fi
        else
            asan_ok=0
        fi
    done

    if [ "$found_tests" -eq 0 ]; then
        asan_st="SKIP"
    elif [ "$asan_ok" -eq 1 ]; then
        asan_st="PASS"
    else
        asan_st="FAIL"
    fi

    record_result "isurus-$p" "$build_st" "$selftest_st" "$asan_st"
done

# 4. Stack SDK test
echo "--- [sdk: tests/test_isurus_stack_sdk.c] ---"
SDK_SRC="tests/test_isurus_stack_sdk.c"
SDK_BIN="$ASAN_DIR/test_isurus_stack_sdk"
if [ -f "$SDK_SRC" ]; then
    # shellcheck disable=SC2086
    if $CC $ASAN_CFLAGS -o "$SDK_BIN" "$SDK_SRC"; then
        if "$SDK_BIN"; then
            record_result "stack_sdk" "PASS" "N/A" "PASS"
        else
            record_result "stack_sdk" "PASS" "N/A" "FAIL"
        fi
    else
        record_result "stack_sdk" "FAIL" "N/A" "SKIP"
    fi
else
    echo "  [WARN] $SDK_SRC not found"
    record_result "stack_sdk" "FAIL" "N/A" "SKIP"
fi

echo ""
echo "=== Summary ==="
printf '%-20s | %-8s | %-10s | %-8s\n' "TARGET" "BUILD" "SELF-TEST" "ASAN/UBSAN"
printf '%-20s-+-%-8s-+-%-10s-+-%-8s\n' "--------------------" "--------" "----------" "--------"
while IFS='|' read -r name build_st selftest_st asan_st; do
    printf '%-20s | %-8s | %-10s | %-8s\n' "$name" "$build_st" "$selftest_st" "$asan_st"
done < "$TMP_RESULTS"

echo ""
if [ "$FAILURES" -eq 0 ]; then
    echo "Result: ALL CHECKS PASSED"
    exit 0
else
    echo "Result: $FAILURES target(s) failed"
    exit 1
fi
