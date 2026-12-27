# Isurus Security Audit Scope Pack

This document defines the threat model, attack surface map, formal security invariants, and verification harness for a 3rd-party security audit of the Isurus compiler and C99 runtime (baseline `v3.4.0` + pre-audit hardening PRs #224–#225).

## 1. Threat Model & Trust Boundaries

1. **Untrusted Network / File Inputs -> C99 Runtime (`runtime/isurus_tls_*.h`, `isurus_x509_der.h`, `isurus_pg_wire.h`, `isurus_http_*`)**: Remote unauthenticated attackers sending malformed TLS handshakes, oversized lengths, X.509 certificates, or crafted wire frames.
2. **Untrusted Third-Party Isurus Packages / Macros -> Compiler Frontend (`src/checker.rs`, `src/macro_expand.rs`, `src/policy.rs`)**: Supply-chain or malicious modules attempting to escalate `uses [...]` capabilities or bypass policy checks via closures, combinators, traits, or `extern "C"`.
3. **Unverified `extern "C"` Libraries -> OS Sandbox Boundary (`runtime/isurus_os_sandbox.h`)**: Compromised or buggy native C libraries linked via `FFI` attempting to open sockets, spawn processes, or access unauthorized filesystem paths despite lacking `Net`/`Proc`/`FS` on `fn main()`.
4. **Local Side-Channel / Memory Exposure -> Secret & Crypto Layer (`runtime/isurus_crypto_audited.h`, `isurus_pqc_bridge.h`, `isurus_hybrid_sig_core.h`, `isurus_rt.h`)**: Timing oracles on MAC/tag comparisons, unzeroized keys on error paths, or downgrade to unencrypted transport.

## 2. Attack Surface Map

| Component / Files | Criticality | Primary Audit Focus |
| --- | --- | --- |
| `runtime/isurus_os_sandbox.h` | **Tier 1 (Critical)** | Linux `seccomp-bpf` denylist & bounds guard, Landlock ABI v1–v5, macOS Seatbelt SBPL, Win32 Job Object/Mitigation Policy |
| `src/checker.rs` | **Tier 1 (Critical)** | `cap_satisfies`, closure/combinator/dyn-trait capability soundness, `extern` rules, `secret[T]` / `untrusted[T]` flow |
| `src/codegen_c.rs` | **Tier 1 (Critical)** | Sandbox invocation emission, `c_escape`, FFI call emission, bounds/overflow checks |
| `runtime/isurus_tls_transport.h`, `isurus_tls_server_live.h`, `isurus_tls_server.h`, `isurus_x509_der.h` | **Tier 1 (Critical)** | TLS 1.3 floor, fail-closed OpenSSL gating, hostname/IP SAN verification, mutex/refcount safety |
| `runtime/isurus_crypto_audited.h`, `isurus_pqc_bridge.h`, `isurus_ed25519.h`, `isurus_xwing_core.h`, `isurus_hybrid_sig_core.h` | **Tier 1 (Critical)** | Monocypher/mldsa/mlkem integration, domain separation, zeroization, integer overflow |
| `runtime/isurus_ffi_runtime.h`, `src/policy.rs`, `src/cap_diff.rs`, `src/audit.rs` | **Tier 2 (High)** | Interior NUL rejection, `dlopen`/`LoadLibrary`, org capability policy enforcement & escalation diffing |
| `src/macro_expand.rs`, `src/prove.rs`, `runtime/isurus_rt.h` | **Tier 2–3** | Macro hygiene/recursion limits (`MAX_MACRO_DEPTH`), contract prover soundness, CSPRNG/CT helpers |

## 3. Formal Security Invariants

### In-Scope Promises
- **I-1 (Capability Soundness)**: No Isurus function, closure, combinator callback (`vec.*`, `opt.*`, `res.*`, `iter.*`), or `dyn Trait` dispatch can invoke an operation requiring capability `C` unless its enclosing caller holds a capability satisfying `cap_satisfies(have, C)`. *(Hardened in PR #224.)*
- **I-2 (FFI Containment)**: An `extern "C"` binary compiled with `--os-sandbox-strict` cannot initiate new network I/O without `Net`, spawn/exec/trace processes without `Proc`, or read/write outside `--sandbox-ro`/`--sandbox-rw` (Linux Landlock / macOS Seatbelt). *(Hardened in PR #225.)*
- **I-3 (Fail-Closed Transport)**: Production TLS builds (`-DISURUS_TLS_OPENSSL`) must never skip peer hostname/IP verification when `verify_peer == 1` or silently truncate `size_t` lengths across `SSL_read`/`SSL_write`. *(Hardened in PR #225.)*
- **I-4 (Memory & Crypto Hygiene)**: AEAD auth failures wipe plaintext; Argon2 work buffers are bounded `< 4 GiB` and wiped before `free()`; MAC/tag comparisons execute in constant time.
- **I-5 (Hybrid PQC Non-Substitution)**: Hybrid Ed25519 + ML-DSA-65 verification fails closed unless magic header and *both* component signatures verify against a single canonical domain-separated transcript.
- **I-6 (Zero External Rust Supply Chain)**: Root `Cargo.toml` `[dependencies]` remains empty (0 external Rust crates); vendored C99 primitives are pinned (`monocypher 4.0.2`, `mldsa-native`, `mlkem-native`).

### Explicit Non-Goals
- Host kernel privilege escalation or compromised host OpenSSL shared libraries.
- Physical power/EM side-channel attacks against host CPUs.
- In-process Windows filesystem path allowlisting without AppContainer re-exec (documented in `docs/OS_SANDBOX.md`).
- Memory safety bugs *inside* untrusted third-party C libraries linked via `extern "C"` (sandbox restricts OS effects, not in-process C corruption).

## 4. Reproducible Pre-Audit Verification Commands

```sh
# 1. Compiler unit tests & capability soundness regression tests
cargo test --bin isurus
cargo test --test combinator_capability_soundness
cargo test --test derive_default_hash_ord_and_os_sandbox

# 2. Strict ISO C99 (zero -lm), ASan+UBSan fuzzers, and TSan concurrency stress
sh scripts/run_sanitizers.sh

# 3. Compiler CLI fuzz & RC audit
sh scripts/run_compiler_fuzz_audit.sh
```
