#!/usr/bin/env sh
# Master 100-Track Local Verification Runner (Wave 10 #99)
# Zero external dependencies; strict POSIX sh.
#
# Steps:
#   1. ./scripts/verify_products.sh (all 7 products + isurus_stack.h SDK under -O2 & ASan+UBSan)
#   2. tests/test_reactor_net.c under ASan+UBSan
#   3. tests/test_wave6_distributed_e2e.c and tests/test_wave7_storage_fintech_e2e.c under ASan+UBSan
#   4. ./scripts/run_fuzz.sh --iters 20000 (160,000+ fuzzed execs + 111 CT crypto checks)
#
# Cleans up temporary binaries in /tmp/ and bin/ on exit so the working tree stays clean.

set -u

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT" || exit 1

CC="${CC:-cc}"
ASAN_CFLAGS="${ASAN_CFLAGS:--std=c99 -O1 -g -Wall -Wextra -Werror -pthread -fsanitize=address,undefined -fno-omit-frame-pointer -I runtime}"
FUZZ_ITERS="${FUZZ_ITERS:-20000}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/isurus_verify_all_100_XXXXXX")"
TMP_RESULTS="$TMP_DIR/results.txt"
: > "$TMP_RESULTS"

cleanup() {
    rm -rf "$TMP_DIR"
    rm -rf "$REPO_ROOT/bin"
}
trap cleanup EXIT INT TERM

FAILURES=0

record_step() {
    step_id="$1"
    label="$2"
    status="$3"
    detail="$4"
    printf '%s|%s|%s|%s\n' "$step_id" "$label" "$status" "$detail" >> "$TMP_RESULTS"
    if [ "$status" = "FAIL" ]; then
        FAILURES=$((FAILURES + 1))
    fi
}

run_asan_test() {
    step_id="$1"
    label="$2"
    src="$3"
    out="$TMP_DIR/$(basename "$src" .c)"

    echo ""
    echo "=== [$step_id] $label ==="
    if [ ! -f "$src" ]; then
        echo "  [FAIL] missing source file: $src"
        record_step "$step_id" "$label" "FAIL" "missing $src"
        return 1
    fi

    # shellcheck disable=SC2086
    if ! $CC $ASAN_CFLAGS -o "$out" "$src"; then
        echo "  [FAIL] compile failed: $src"
        record_step "$step_id" "$label" "FAIL" "compile error"
        return 1
    fi

    if ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
       UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
       "$out"; then
        record_step "$step_id" "$label" "PASS" "ASan+UBSan clean"
        return 0
    else
        echo "  [FAIL] runtime failure: $src"
        record_step "$step_id" "$label" "FAIL" "runtime error"
        return 1
    fi
}

echo "=================================================================="
echo "  Isurus Wave 10 #99 — Master 100-Track Verification Runner"
echo "=================================================================="
echo "REPO_ROOT:  $REPO_ROOT"
echo "CC:         $CC"
echo "FUZZ_ITERS: $FUZZ_ITERS"

# Step 1: All 7 turnkey products + isurus_stack.h SDK
echo ""
echo "=== [1] ./scripts/verify_products.sh (7 products + stack SDK) ==="
if [ -x "./scripts/verify_products.sh" ] || [ -f "./scripts/verify_products.sh" ]; then
    if CC="$CC" BIN_DIR="$REPO_ROOT/bin" sh ./scripts/verify_products.sh; then
        record_step "1" "verify_products.sh (7 products + SDK)" "PASS" "-O2 + ASan+UBSan"
    else
        record_step "1" "verify_products.sh (7 products + SDK)" "FAIL" "product check failed"
    fi
else
    echo "  [FAIL] ./scripts/verify_products.sh not found"
    record_step "1" "verify_products.sh (7 products + SDK)" "FAIL" "missing script"
fi

# Step 2: Cross-OS non-blocking reactor under ASan+UBSan
run_asan_test "2" "tests/test_reactor_net.c" "tests/test_reactor_net.c"

# Step 3: Wave 6 distributed & Wave 7 storage/fintech E2E suites under ASan+UBSan
run_asan_test "3a" "tests/test_wave6_distributed_e2e.c" "tests/test_wave6_distributed_e2e.c"
run_asan_test "3b" "tests/test_wave7_storage_fintech_e2e.c" "tests/test_wave7_storage_fintech_e2e.c"

# Step 4: Parser fuzzer + constant-time crypto audit
echo ""
echo "=== [4] ./scripts/run_fuzz.sh --iters $FUZZ_ITERS ==="
if [ -x "./scripts/run_fuzz.sh" ] || [ -f "./scripts/run_fuzz.sh" ]; then
    if TMPDIR="$TMP_DIR" sh ./scripts/run_fuzz.sh --iters "$FUZZ_ITERS"; then
        record_step "4" "run_fuzz.sh --iters $FUZZ_ITERS" "PASS" "160k+ execs + 111 CT checks"
    else
        record_step "4" "run_fuzz.sh --iters $FUZZ_ITERS" "FAIL" "fuzz/CT failure"
    fi
else
    echo "  [FAIL] ./scripts/run_fuzz.sh not found"
    record_step "4" "run_fuzz.sh --iters $FUZZ_ITERS" "FAIL" "missing script"
fi

echo ""
echo "=== Wave 10 #99 Verification Summary ==="
printf '%-5s | %-42s | %-6s | %-28s\n' "STEP" "CHECK" "STATUS" "DETAIL"
printf '%-5s-+-%-42s-+-%-6s-+-%-28s\n' "-----" "------------------------------------------" "------" "----------------------------"
while IFS='|' read -r step_id label status detail; do
    printf '%-5s | %-42s | %-6s | %-28s\n' "$step_id" "$label" "$status" "$detail"
done < "$TMP_RESULTS"

echo ""
if [ "$FAILURES" -eq 0 ]; then
    echo "Result: ALL CHECKS PASSED (0 failures)"
    exit 0
else
    echo "Result: $FAILURES CHECK(S) FAILED"
    exit 1
fi
