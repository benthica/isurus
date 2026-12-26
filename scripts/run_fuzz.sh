#!/bin/sh
set -eu

ITERS=50000
SEED=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --iters)
            if [ "$#" -lt 2 ]; then
                echo "Error: --iters requires a value" >&2
                exit 2
            fi
            ITERS="$2"
            shift 2
            ;;
        --seed)
            if [ "$#" -lt 2 ]; then
                echo "Error: --seed requires a value" >&2
                exit 2
            fi
            SEED="$2"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--iters N] [--seed S]"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)"
OUT_BIN="${TMPDIR:-/tmp}/isurus_fuzz_all_parsers"

echo "[run_fuzz] Static audit: checking for non-CT strcmp/strncmp/memcmp on MAC/tag comparisons..."
if grep -nE "(strcmp|strncmp|memcmp)\s*\([^;]*(hmac|mac|tag|sig|digest|expected_sig|expected_hex)" \
    "${REPO_ROOT}/runtime/isurus_jwt_jwks.h" \
    "${REPO_ROOT}/runtime/isurus_oauth2_oidc.h" \
    "${REPO_ROOT}/runtime/isurus_webhook_sec.h" \
    "${REPO_ROOT}/runtime/isurus_webauthn.h"; then
    echo "[run_fuzz] FAIL: potential non-CT comparison on secret/MAC/tag detected!" >&2
    exit 1
fi
echo "[run_fuzz] Static audit: PASS (no non-CT strcmp/strncmp/memcmp on MAC/tag paths)"

echo "[run_fuzz] Compiling tests/fuzz/fuzz_all_parsers.c with ASan+UBSan..."
cc -std=c99 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
    -I"${REPO_ROOT}/runtime" \
    "${REPO_ROOT}/tests/fuzz/fuzz_all_parsers.c" \
    -o "${OUT_BIN}"

trap 'rm -f "${OUT_BIN}"' EXIT INT TERM

if [ -n "${SEED}" ]; then
    ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
    UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
    "${OUT_BIN}" --iters "${ITERS}" --seed "${SEED}"
else
    ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
    UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
    "${OUT_BIN}" --iters "${ITERS}"
fi
