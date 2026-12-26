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
JWT_SECRET="${GATEWAY_JWT_SECRET:-smoke-test-hs256-secret-key-0123456789abcdef}"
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

sign_hs256_jwt() {
    local secret="$1"
    local header_json="$2"
    local payload_json="$3"
    python3 - "${secret}" "${header_json}" "${payload_json}" << 'PY'
import base64, hashlib, hmac, sys

def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

secret, header_json, payload_json = sys.argv[1], sys.argv[2], sys.argv[3]
hdr_b64 = b64url(header_json.encode("utf-8"))
pay_b64 = b64url(payload_json.encode("utf-8"))
signing_input = f"{hdr_b64}.{pay_b64}".encode("ascii")
sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
print(f"{hdr_b64}.{pay_b64}.{b64url(sig)}")
PY
}

echo "[1/5] Building prod_mcp_gateway..."
(
    cd "${APP_DIR}"
    "${ISURUS_BIN}" lock --manifest isurus.toml
    "${ISURUS_BIN}" build --manifest isurus.toml -o "${GW_BIN}"
)

echo "[2/5] Starting gateway on 127.0.0.1:${PORT}..."
# Verify empty/missing GATEWAY_JWT_SECRET is rejected
if (
    cd "${TMP_DIR}"
    env \
        GATEWAY_HOST="127.0.0.1" \
        GATEWAY_PORT="${PORT}" \
        GATEWAY_JWT_SECRET="" \
        GATEWAY_AUDIT_PATH="${AUDIT_REL}" \
        "${GW_BIN}" >/dev/null 2>&1
); then
    echo "FAIL: gateway started with empty GATEWAY_JWT_SECRET!"
    exit 1
fi
echo "  PASS: empty GATEWAY_JWT_SECRET rejected"

(
    cd "${TMP_DIR}"
    exec env \
        GATEWAY_HOST="127.0.0.1" \
        GATEWAY_PORT="${PORT}" \
        GATEWAY_RATE_CAPACITY=5 \
        GATEWAY_RATE_REFILL_PER_SEC=1 \
        GATEWAY_AUDIT_PATH="${AUDIT_REL}" \
        GATEWAY_JWT_SECRET="${JWT_SECRET}" \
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
hdr_file="${TMP_DIR}/resp_headers.txt"
body_file="${TMP_DIR}/resp_body.txt"

code=$(curl -s -D "${hdr_file}" -o /dev/null -w "%{http_code}" "http://127.0.0.1:${PORT}/healthz")
[[ "${code}" == "200" ]] || { echo "FAIL: /healthz returned ${code}"; exit 1; }
grep -qi '^X-Request-Id: req-' "${hdr_file}" || { echo "FAIL: /healthz missing generated X-Request-Id header"; cat "${hdr_file}"; exit 1; }
echo "  PASS: /healthz 200 (generated X-Request-Id)"

code=$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:${PORT}/readyz")
[[ "${code}" == "200" ]] || { echo "FAIL: /readyz returned ${code}"; exit 1; }
echo "  PASS: /readyz 200"

code=$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:${PORT}/metrics")
[[ "${code}" == "200" ]] || { echo "FAIL: /metrics returned ${code}"; exit 1; }
echo "  PASS: /metrics 200"

# Missing Bearer token -> 401
code=$(curl -s -o "${body_file}" -w "%{http_code}" -X POST "http://127.0.0.1:${PORT}/api/v1/mcp/invoke" \
    -H "Content-Type: application/json" -d '{"method":"tools/list"}')
[[ "${code}" == "401" ]] || { echo "FAIL: unauth invoke returned ${code}"; exit 1; }
echo "  PASS: missing bearer token -> 401"

# Sign real HS256 JWT + craft a tampered-signature JWT
VALID_TOKEN="$(sign_hs256_jwt "${JWT_SECRET}" '{"alg":"HS256","typ":"JWT"}' '{"sub":"mcp-agent","iss":"https://auth.benthica.local","aud":"isurus-mcp-gateway"}')"
TAMPERED_TOKEN="${VALID_TOKEN%?}X"
if [[ "${TAMPERED_TOKEN}" == "${VALID_TOKEN}" ]]; then
    TAMPERED_TOKEN="${VALID_TOKEN%?}Y"
fi

# Forged/tampered JWT signature -> 401 (invalid_jwt_signature)
code=$(curl -s -D "${hdr_file}" -o "${body_file}" -w "%{http_code}" -X POST "http://127.0.0.1:${PORT}/api/v1/mcp/invoke" \
    -H "Authorization: Bearer ${TAMPERED_TOKEN}" \
    -H "X-Request-Id: smoke-tampered-001" \
    -H "Content-Type: application/json" -d '{"method":"tools/list"}')
[[ "${code}" == "401" ]] || { echo "FAIL: tampered JWT invoke returned ${code} (body: $(cat "${body_file}"))"; exit 1; }
grep -q 'invalid_jwt_signature' "${body_file}" || { echo "FAIL: tampered JWT body missing invalid_jwt_signature: $(cat "${body_file}")"; exit 1; }
grep -qi '^X-Request-Id: smoke-tampered-001' "${hdr_file}" || { echo "FAIL: tampered JWT response missing propagated X-Request-Id"; exit 1; }
echo "  PASS: tampered-signature HS256 JWT -> 401 (invalid_jwt_signature, X-Request-Id propagated)"

# Validly signed HS256 JWT + allowed MCP method -> 200
code=$(curl -s -D "${hdr_file}" -o "${body_file}" -w "%{http_code}" -X POST "http://127.0.0.1:${PORT}/api/v1/mcp/invoke" \
    -H "Authorization: Bearer ${VALID_TOKEN}" \
    -H "X-Request-Id: smoke-valid-002" \
    -H "Content-Type: application/json" -d '{"method":"tools/list"}')
[[ "${code}" == "200" ]] || { echo "FAIL: valid HS256 JWT invoke returned ${code} (body: $(cat "${body_file}"))"; exit 1; }
grep -qi '^X-Request-Id: smoke-valid-002' "${hdr_file}" || { echo "FAIL: valid JWT response missing propagated X-Request-Id"; exit 1; }
grep -q '"request_id":"smoke-valid-002"' "${body_file}" || { echo "FAIL: valid JWT JSON body missing request_id: $(cat "${body_file}")"; exit 1; }
echo "  PASS: validly signed HS256 JWT -> 200 (X-Request-Id: smoke-valid-002)"

# Guardrail blocked command -> 403
code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "http://127.0.0.1:${PORT}/api/v1/mcp/invoke" \
    -H "Authorization: Bearer ${VALID_TOKEN}" \
    -H "Content-Type: application/json" -d '{"method":"tools/call","tool":"shell_exec"}')
[[ "${code}" == "403" ]] || { echo "FAIL: guardrail invoke returned ${code}"; exit 1; }
echo "  PASS: guardrail shell_exec -> 403"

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
echo "  PASS: rate limit -> 429"

echo "[4/5] Running mini-soak (${SOAK_REQUESTS} /healthz requests)..."
for _ in $(seq 1 "${SOAK_REQUESTS}"); do
    code=$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:${PORT}/healthz")
    [[ "${code}" == "200" ]] || { echo "FAIL: soak /healthz returned ${code}"; exit 1; }
done

echo "[5/5] Verifying audit log, X-Request-Id logs, redaction, and graceful SIGINT shutdown..."
[[ -s "${AUDIT_FILE}" ]] || { echo "FAIL: audit log ${AUDIT_FILE} is empty"; exit 1; }
if grep -q "${VALID_TOKEN}" "${GW_LOG}"; then
    echo "FAIL: raw Bearer token leaked into structured logs!"
    exit 1
fi
if grep -q "${JWT_SECRET}" "${GW_LOG}"; then
    echo "FAIL: GATEWAY_JWT_SECRET leaked into structured logs!"
    exit 1
fi
grep -q 'smoke-tampered-001' "${GW_LOG}" || { echo "FAIL: smoke-tampered-001 missing from structured logs"; exit 1; }
grep -q 'smoke-valid-002' "${GW_LOG}" || { echo "FAIL: smoke-valid-002 missing from structured logs"; exit 1; }

kill -INT "${GW_PID}"
wait "${GW_PID}"
rc=$?
GW_PID=""
[[ "${rc}" == "0" ]] || { echo "FAIL: expected exit code 0 on SIGINT, got ${rc}"; exit 1; }

echo "PASS: prod_mcp_gateway smoke + soak (${SOAK_REQUESTS} reqs) succeeded cleanly."
