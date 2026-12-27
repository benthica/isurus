# Isurus Internal Security & Readiness Audit Report (v3.4.0+ `main`)

## Executive Summary
This document records all security invariants, sanitizer runs, fuzzing coverage, and hardening controls verified directly in the `benthica/isurus` repository prior to external 3rd-party cryptographic & runtime sign-off.

## Verified Security Controls
1. **Zero External Rust Crate Supply-Chain Surface**:
   - `Cargo.toml` `[dependencies]` is strictly empty (0 third-party crates).
2. **Compiler Capability Soundness (`src/checker.rs`, PR #224)**:
   - Enforces caller `uses [...]` capability checks across all `Type::Fn` callbacks in `vec`/`opt`/`res`/`iter` combinators (`tests/combinator_capability_soundness.rs`).
3. **Cross-OS Process & Filesystem Sandbox (`runtime/isurus_os_sandbox.h`, PR #225 & PR #238)**:
   - **Linux**: Bounds-checked seccomp-bpf (`prog[96]`) blocking `socketpair`, `accept*`, `sendto`/`recvfrom`/`sendmsg`/`recvmsg`, `fork`/`vfork`, `ptrace`, `pidfd_open`, `memfd_create`, `io_uring_*` + Landlock ABI v2/v3/v5 (`REFER`/`TRUNCATE`/`IOCTL_DEV`).
   - **macOS**: Atomic Seatbelt profile via `sandbox_init_with_parameters`.
   - **Windows**: Win32 Job Object (`KILL_ON_JOB_CLOSE`, `ACTIVE_PROCESS=1`), UI restrictions, `SetProcessMitigationPolicy` (`ProcessImageLoadPolicy`, `ProcessChildProcessPolicy`, `ProcessStrictHandleCheckPolicy`, `ProcessDynamicCodePolicy`), token privilege stripping, plus fail-closed `isurus_sandbox_check_fs_path()` rejecting `..` traversal and UNC prefixes.
4. **TLS & Cryptographic Hygiene (`runtime/isurus_tls_*.h`, `runtime/isurus_s3_sigv4.h`, PR #225)**:
   - Rejects empty SNI when `verify_peer` is enabled; clamps TLS server `INT_MAX` and guards `sni_count` under mutex; volatile secret zeroization via `isurus_sigv4_zeroize`.
5. **Memory, Concurrency & Protocol Fuzzing (`tests/fuzz/`, `fuzz/oss-fuzz/`, PR #228 & PR #240)**:
   - ASan + UBSan + TSan harnesses (`scripts/run_sanitizers.sh`) and 10,000+ adversarial iteration protocol fuzzer (`tests/fuzz/fuzz_crypto_and_protocols.c`) with LibFuzzer/OSS-Fuzz packaging.

## Remaining External Sign-Off Items (Cannot Be Self-Certified)
- Independent 3rd-party cryptographic review of PQC (`ML-DSA-65`, `ML-KEM-768`, `X-Wing`) and TLS 1.3 transport bindings (scope defined in `docs/SECURITY_AUDIT_SCOPE.md`).
- Continuous 24h+ production cluster burn-in telemetry using `scripts/run_soak_24h.sh`.
- Upstream OSS-Fuzz onboarding PR submission to `google/oss-fuzz` using `fuzz/oss-fuzz/`.
