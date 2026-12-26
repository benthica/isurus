#!/usr/bin/env bash
set -euo pipefail

# Local smoke & mini-soak verification script for examples/prod_mcp_gateway.
# Usage:
#   ./scripts/smoke_test.sh [path/to/isurus] [soak_requests]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${APP_DIR}/../.." && pwd)"

ISURUS_BIN="${1:-${REPO_ROOT}/target/release/isurus}"
SOAK_REQUESTS="${2:-30}"
PORT="${GATEWAY_PORT:-18091}"
TMP_DIR="$(mktemp -d)"
mkdir -p "${TMP_DIR}/data"
AUDIT_REL="./data/audit.jsonl"
AUDIT_FILE="${TMP_DIR}/data/audit.jsonl"
GW_BIN="${TMP_DIR}/prod_mcp_gateway"
GW_LOG="${TMP_DIR}/gateway.log"
GW_PID=""

cleanup() {
    if [[ -n "${GW_PID}" ]] && kill -0 "${GW_PID}" 2>/dev/null; then
        kill -INT "${GW_PID}" 2>/dev/null || true
        wait "${GW_PID}" 2>/dev/null || true
    fi
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

if [[ ! -x "${ISURUS_BIN}" ]]; then
    echo "ERROR: isurus binary not found at ${ISURUS_BIN}" >&2
    exit 1
fi

echo "[1/5] Building prod_mcp_gateway..."
(
    cd "${APP_DIR}"
    "${ISURUS_BIN}" lock --manifest isurus.toml
    "${ISURUS_BIN}" build --manifest isurus.toml -o "${GW_BIN}"
)

echo "[2/5] Starting gateway on 127.0.0.1:${PORT}..."
(
    cd "${TMP_DIR}"
    exec env \
        GATEWAY_HOST="127.0.0.1" \
        GATEWAY_PORT="${PORT}" \
        GATEWAY_RATE_CAPACITY=5 \
        GATEWAY_RATE_REFILL_PER_SEC=1 \
        GATEWAY_AUDIT_PATH="${AUDIT_REL}" \
        GATEWAY_LOG_LEVEL="info" \
        "${GW_BIN}"
) >"${GW_LOG}" 2>&1 &
GW_PID=$!

# Wait for listener readiness
for _ in $(seq 1 30); do
    if curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then
        break
    fi
    sleep 0.2
done

echo "[3/5] Running functional smoke assertions..."
code=$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:${PORT}/healthz")
[[ "${code}" == "200" ]] || { echo "FAIL: /healthz returned ${code}"; exit 1; }

code=$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:${PORT}/readyz")
[[ "${code}" == "200" ]] || { echo "FAIL: /readyz returned ${code}"; exit 1; }

code=$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:${PORT}/metrics")
[[ "${code}" == "200" ]] || { echo "FAIL: /metrics returned ${code}"; exit 1; }

# Missing Bearer token -> 401
code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "http://127.0.0.1:${PORT}/api/v1/mcp/invoke" \
    -H "Content-Type: application/json" -d '{"method":"tools/list"}')
[[ "${code}" == "401" ]] || { echo "FAIL: unauth invoke returned ${code}"; exit 1; }

# Valid base64url 3-segment JWT syntax + allowed MCP method -> 200
VALID_TOKEN="eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJtY3AtYWdlbnQifQ.sig_part_abc123"
code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "http://127.0.0.1:${PORT}/api/v1/mcp/invoke" \
    -H "Authorization: Bearer ${VALID_TOKEN}" \
    -H "Content-Type: application/json" -d '{"method":"tools/list"}')
[[ "${code}" == "200" ]] || { echo "FAIL: valid invoke returned ${code}"; exit 1; }

# Guardrail blocked command -> 403
code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "http://127.0.0.1:${PORT}/api/v1/mcp/invoke" \
    -H "Authorization: Bearer ${VALID_TOKEN}" \
    -H "Content-Type: application/json" -d '{"method":"tools/call","tool":"shell_exec"}')
[[ "${code}" == "403" ]] || { echo "FAIL: guardrail invoke returned ${code}"; exit 1; }

# Exhaust token bucket (capacity=5, already used 2 above) -> expect at least one 429
saw_429=0
for _ in $(seq 1 8); do
    code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "http://127.0.0.1:${PORT}/api/v1/mcp/invoke" \
        -H "Authorization: Bearer ${VALID_TOKEN}" \
        -H "Content-Type: application/json" -d '{"method":"tools/list"}')
    if [[ "${code}" == "429" ]]; then
        saw_429=1
        break
    fi
done
[[ "${saw_429}" == "1" ]] || { echo "FAIL: rate limit never returned 429"; exit 1; }

echo "[4/5] Running mini-soak (${SOAK_REQUESTS} /healthz requests)..."
for _ in $(seq 1 "${SOAK_REQUESTS}"); do
    code=$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:${PORT}/healthz")
    [[ "${code}" == "200" ]] || { echo "FAIL: soak /healthz returned ${code}"; exit 1; }
done

echo "[5/5] Verifying audit log, redaction, and graceful SIGINT shutdown..."
[[ -s "${AUDIT_FILE}" ]] || { echo "FAIL: audit log ${AUDIT_FILE} is empty"; exit 1; }
if grep -q "${VALID_TOKEN}" "${GW_LOG}"; then
    echo "FAIL: raw Bearer token leaked into structured logs!"
    exit 1
fi

kill -INT "${GW_PID}"
wait "${GW_PID}"
rc=$?
GW_PID=""
[[ "${rc}" == "0" ]] || { echo "FAIL: expected exit code 0 on SIGINT, got ${rc}"; exit 1; }

echo "PASS: prod_mcp_gateway smoke + soak (${SOAK_REQUESTS} reqs) succeeded cleanly."
