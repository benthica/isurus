#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/w13_t5_target}"

echo "==> Running Isurus Compiler Fuzzing & Perceus RC ASan/UBSan Audit"
echo "    repo:   ${ROOT}"
echo "    target: ${TARGET_DIR}"
if [[ -n "${ISURUS_FUZZ_SEED:-}" ]]; then
    echo "    seed:   ${ISURUS_FUZZ_SEED}"
fi

cd "${ROOT}"
CARGO_TARGET_DIR="${TARGET_DIR}" cargo test --test compiler_fuzz_and_rc_audit -- --nocapture
