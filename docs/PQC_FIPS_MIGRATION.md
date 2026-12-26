# PQC FIPS Migration Guide (`pqc_*` → FIPS 203/204 & Hybrid)

This guide covers migrating downstream repositories (`sonar`, `veil`, `seabox`)
from legacy transitional `isurus_pqc_*` / `pqc_*` helpers in `runtime/isurus_rt.h`
(custom domain-separated BLAKE2b-256 placeholders, **not** lattice PQC) to the
real vendored FIPS 203, FIPS 204, X-Wing, and Hybrid Ed25519+ML-DSA-65
primitives in Isurus.

## API & Byte-Length Mapping

| Legacy API (BLAKE2b stub) | Target FIPS / Hybrid API | Target Runtime Header | Key / Output Sizes |
|---|---|---|---|
| `pqc_kem_keygen()` / `isurus_pqc_kem_keygen()` | `crypto_mlkem768_keygen()` (`pqc_mlkem_*` alias) | `runtime/isurus_mlkem.h` (`mlkem-native` v2.1.0) | pk=`1184` B, sk=`2400` B |
| `pqc_kem_encap(pk)` / `isurus_pqc_kem_encap()` | `crypto_mlkem768_encapsulate(pk)` (`pqc_mlkem_*` alias) | `runtime/isurus_mlkem.h` | ct=`1088` B, ss=`32` B |
| `pqc_kem_decap(sk, ct)` / `isurus_pqc_kem_decap_raw()` | `crypto_mlkem768_decapsulate(sk, ct)` (`pqc_mlkem_*` alias) | `runtime/isurus_mlkem.h` | ss=`32` B (implicit reject on bad `ct`) |
| `pqc_kem_*` (when hybrid classical+PQC desired) | `crypto_xwing_keygen()` / `encapsulate()` / `decapsulate()` (`pqc_xwing_*` alias) | `runtime/isurus_xwing.h` (`draft-connolly-cfrg-xwing-kem-11`) | pk=`1216` B, sk=`32` B seed, ct=`1120` B, ss=`32` B |
| `pqc_sign(sk, msg)` / `isurus_pqc_sign()` | `crypto_mldsa65_sign(sk, msg)` (`pqc_mldsa_*` alias) | `runtime/isurus_mldsa.h` (`mldsa-native` v2.1.0) | pk=`1952` B, sk=`4032` B, sig=`3309` B |
| `pqc_verify(pk, msg, sig)` / `isurus_pqc_verify()` | `crypto_mldsa65_verify(pk, msg, sig)` (`pqc_mldsa_*` alias) | `runtime/isurus_mldsa.h` | `bool` |
| Dual classical + PQC signing | `crypto_hybrid_sig_keygen()` / `sign()` / `verify()` | `runtime/isurus_hybrid_sig.h` (Ed25519 + ML-DSA-65) | pk=`1984` B, sk=`4064` B, sig=`3381` B (`"YHDSIG1\0"`) |

> **Security note:** Legacy `isurus_pqc_*` uses 32-byte BLAKE2b-256 values encoded
> as 64-char hex strings. It must **not** be used for post-quantum security in
> production.

## Migration Steps by Repository

### 1. `sonar` (artifact signing & attestation)
- Replace `pqc_sign` / `pqc_verify` with `crypto_mldsa65_sign` / `crypto_mldsa65_verify`
  (or `crypto_hybrid_sig_*` for dual RFC 8032 + FIPS 204 attestation envelopes).
- Tag serialized signatures with `ISURUS-PQC-V1|ML-DSA-65|<domain>|...` via
  `packages/isurus_pqc_fips` so verifiers reject cross-domain or legacy payloads.
- Ensure signing functions declare `uses [Crypto.Rng]` and never pass
  `private_key` to logging/I/O without explicit declassification (`E220_MISSING_DECLASSIFY`).

### 2. `veil` (transport / session key establishment)
- Replace `pqc_kem_keygen` / `pqc_kem_encap` / `pqc_kem_decap` with
  `crypto_xwing_*` for hybrid X25519 + ML-KEM-768 key exchange, or
  `crypto_mlkem768_*` for pure FIPS 203 compliance.
- Account for **implicit rejection** on decapsulation: tampered ciphertexts
  return `Ok(ss_rejected)` (different, deterministic 32-byte secret) rather than
  an `Err`. Always bind `ss` into session AEAD key derivation so mismatches fail
  authentication cleanly.
- Update wire buffers from 64-char hex strings to fixed-width byte arrays
  (`1184`/`1088` B for ML-KEM-768; `1216`/`1120` B for X-Wing).

### 3. `seabox` (sandboxed manifest & WAL integrity)
- Use `packages/isurus_pqc_fips` (`allow = []`) inside sandboxed policy code to
  validate envelope headers, domains, and byte lengths before invoking native
  verifiers.
- Migrate manifest signing from `pqc_sign` to `crypto_mldsa65_sign` (or
  `crypto_hybrid_sig_sign` during dual-verify rollout).
- During transition, accept legacy BLAKE2b envelopes only behind an explicit
  read-only migration flag and emit deprecation telemetry; never accept legacy
  keys for newly issued manifests.

## Verification Checklist

1. Run C99 audit suite under sanitizers:
   ```bash
   cc -std=c99 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined,leak -pthread \
       -Iruntime tests/pqc_fips_audit_test.c -o /tmp/pqc_fips_audit_test
   /tmp/pqc_fips_audit_test
   ```
2. Verify pure `.isr` envelope helpers:
   ```bash
   isurus check packages/isurus_pqc_fips/src/lib.isr
   isurus test packages/isurus_pqc_fips/src/lib.isr
   ```
3. Run compiler PQC capability/secret-leak tests:
   ```bash
   cargo test --test mldsa --test mlkem --test hybrid_sig
   ```
