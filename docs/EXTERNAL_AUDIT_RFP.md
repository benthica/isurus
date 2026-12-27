# Request for Proposal (RFP): Independent External Security Audit of Isurus (`v3.5.0`)

**Target Project:** Isurus Systems Language Compiler & ISO C99 Runtime  
**Repository:** `https://github.com/benthica/isurus`  
**License:** MIT  
**Baseline Release / Tag:** `v3.5.0` (commit `ff022ba53672e3270d9cd51e6518f3ea2d366fcb`, dated 2026-12-27)  
**Intended Recipients:** Trail of Bits, Quarkslab, NCC Group, Cure53, OSTIF  
**Reference Documents:** `docs/SECURITY_AUDIT_SCOPE.md`, `docs/INTERNAL_SECURITY_AUDIT_REPORT.md`, `docs/CRYPTO_AUDIT_PACKAGE.md`, `docs/RELEASE_NOTES_v3.5.0.md`

## 1. Objectives

We are seeking an independent white-box security and cryptographic audit covering:
1. **Post-Quantum & Classical Cryptography:** `ML-DSA-65`, `ML-KEM-768`, `X-Wing`, hybrid Ed25519 + ML-DSA-65 signatures, Monocypher `4.0.2` integration, and TLS 1.3 / X.509 transport bindings.
2. **ISO C99 Runtime & FFI Boundary:** Memory safety, integer overflows, constant-time comparisons, volatile zeroization, and concurrency/refcount safety.
3. **Cross-OS Sandbox:** Linux `seccomp-bpf` + Landlock ABI v1–v5, macOS Seatbelt SBPL, and Windows Win32 Job Objects / Mitigation Policies.
4. **Compiler Capability Soundness:** `cap_satisfies`, closure/combinator/`dyn Trait` dispatch, `secret[T]`/`untrusted[T]` flow, `extern "C"`, and org policy enforcement.

## 2. Core In-Scope Components (~47.8K First-Party LOC)

- **Tier 1 (Critical):** `runtime/isurus_os_sandbox.h`, `src/checker.rs`, `src/codegen_c.rs`, `runtime/isurus_tls_*.h`, `runtime/isurus_x509_der.h`, `runtime/isurus_crypto_audited.h`, `runtime/isurus_pqc_bridge.h`, `runtime/isurus_ed25519.h`, `runtime/isurus_xwing_core.h`, `runtime/isurus_hybrid_sig_core.h`, `runtime/isurus_s3_sigv4.h`, `src/mldsa_host.rs`
- **Tier 2 (High):** `runtime/isurus_ffi_runtime.h`, `src/policy.rs`, `src/cap_diff.rs`, `src/audit.rs`
- **Tier 2–3:** `src/macro_expand.rs`, `src/prove.rs`, `runtime/isurus_rt.h`
- **Vendored Primitives (review boundary):** Monocypher `4.0.2`, `mldsa-native`, `mlkem-native`

## 3. Reproducible Baseline Checks

```sh
cargo test --bin isurus
cargo test --test combinator_capability_soundness
cargo test --test derive_default_hash_ord_and_os_sandbox
sh scripts/run_sanitizers.sh
sh scripts/run_compiler_fuzz_audit.sh
scripts/verify_prod_runtime.sh --asan
```

## 4. Requested Deliverables

1. Severity-rated findings report with exact file/line references, root-cause analysis, and PoCs.
2. Publicly publishable summary following remediation.
3. One retest / fix-verification pass against patched commits prior to sign-off.
4. Optional quote for reviewing `scripts/run_soak_24h.sh` and `fuzz/oss-fuzz/`.

Please include person-week allocation by domain, schedule, fixed-fee/cap estimate, and bios for assigned cryptographers and systems engineers.
