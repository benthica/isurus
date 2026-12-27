#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/isurus_sanitizers.XXXXXX")"
trap 'rm -rf "${OUT_DIR}"' EXIT INT TERM

ITERS="${ISURUS_FUZZ_ITERS:-10000}"
SEED="${ISURUS_FUZZ_SEED:-0x1337C0DE}"
CC_BIN="${CC:-cc}"

BASE_CFLAGS="-std=c99 -O2 -Wall -Wextra -Werror -pthread -I${REPO_ROOT}/runtime"

echo "[1/4] Strict ISO C99 compile check (zero -lm)..."
cat > "${OUT_DIR}/strict_check.c" <<'EOF'
#define _GNU_SOURCE
#include "isurus_os_sandbox.h"
#include "isurus_pg_wire.h"
#include "isurus_tls_transport.h"
#include "isurus_tls_server_live.h"
#include "isurus_nats_wire.h"
#include "isurus_s3_sigv4.h"
#include "isurus_redis_client.h"
#include "isurus_log_otel.h"
int main(void) {
    (void)isurus_sandbox_probe();
    return 0;
}
EOF
${CC_BIN} ${BASE_CFLAGS} "${OUT_DIR}/strict_check.c" -o "${OUT_DIR}/strict_check"
"${OUT_DIR}/strict_check"

echo "[2/4] ASan + UBSan runtime security fuzzer..."
${CC_BIN} -std=c99 -O1 -g -Wall -Wextra -Werror -pthread \
    -fsanitize=address,undefined -fno-omit-frame-pointer \
    -I"${REPO_ROOT}/runtime" \
    "${REPO_ROOT}/tests/fuzz/fuzz_runtime_security.c" \
    -o "${OUT_DIR}/fuzz_runtime_security"
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
"${OUT_DIR}/fuzz_runtime_security" --iters "${ITERS}" --seed "${SEED}"

echo "[3/4] ASan + UBSan existing parser fuzzer..."
sh "${REPO_ROOT}/scripts/run_fuzz.sh" --iters "${ITERS}" --seed "${SEED}"

echo "[4/4] TSan concurrency stress..."
${CC_BIN} -std=c99 -O1 -g -Wall -Wextra -Werror -pthread \
    -fsanitize=thread -fno-omit-frame-pointer \
    -I"${REPO_ROOT}/runtime" \
    "${REPO_ROOT}/tests/fuzz/tsan_concurrency_stress.c" \
    -o "${OUT_DIR}/tsan_concurrency_stress"
if [ "$(uname -s)" = "Linux" ] && command -v setarch >/dev/null 2>&1; then
    TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1 \
    setarch "$(uname -m)" -R "${OUT_DIR}/tsan_concurrency_stress"
else
    TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1 \
    "${OUT_DIR}/tsan_concurrency_stress"
fi

echo "[run_sanitizers] ALL PASS"
