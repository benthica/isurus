# Isurus Cryptography Audit Package (P1 #3)

**Scope:** Maps every cryptographic primitive shipped in `benthica/isurus` to its
exact source location, upstream provenance, audit status, constant-time / zeroize
guarantees, verification status, and remaining audit scope.

**Status:** Pre-audit engineering package. Isurus is **not** FIPS 140-3 validated
and has not yet completed an independent third-party cryptographic audit of the
full runtime.

---

## 1. Primitive Inventory & Provenance Matrix

| Primitive | Standard / Spec | Active Implementation Location | Audited Replacement / Wrapper | Provenance & Pinned Commit | Independent Audit Status | Constant-Time Guarantee | Secret Zeroize Guarantee |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **BLAKE2b** (unkeyed, keyed, incremental) | RFC 7693 | `runtime/isurus_rt.h` (`isurus_blake2b_compress`, `isurus_blake2b_256`, lines 3515–3623) | `runtime/isurus_crypto_audited.h` (`isurus_audited_blake2b*`) → Monocypher `crypto_blake2b*` | Vendored [Monocypher 4.0.2](../../runtime/vendor/README.md) (`0d85f98c9d9b0227e42cf795cb527dff372b40a4`) | Legacy inline C: **unaudited**. Monocypher wrapper: **upstream-audited library** (wrapper newly added, untested externally). | ARX-only operations (no secret-dependent branches or table lookups). | Wrapper wipes incremental `ctx` via `crypto_wipe` in `isurus_audited_blake2b_final`. Legacy wipes `v`, `m`, `h`, `buf` via `isurus_zeroize`. |
| **XChaCha20-Poly1305 AEAD** | `draft-irtf-cfrg-xchacha` | `runtime/isurus_rt.h` (`isurus_hchacha20`, `isurus_chacha20_block`, `isurus_chacha20_xor`, `isurus_poly1305_mac`, `isurus_xchacha_poly_tag`, `isurus_crypto_aead_encrypt_raw`, `isurus_crypto_aead_decrypt_raw`, lines 4124–4335) | `runtime/isurus_crypto_audited.h` (`isurus_audited_aead_encrypt`, `isurus_audited_aead_decrypt`) → Monocypher `crypto_aead_lock` / `crypto_aead_unlock` | Vendored Monocypher 4.0.2 (`0d85f98c9d9b0227e42cf795cb527dff372b40a4`) | Legacy inline C: **unaudited**. Monocypher wrapper: **upstream-audited library** (newly added). | Monocypher uses branch-free Poly1305/ChaCha20 and `crypto_verify16` tag check. | Wrapper calls `crypto_wipe(plain_text, text_size)` on decryption auth failure. Legacy wipes `subkey`, `poly_block`, `expected_tag`, `raw`. |
| **Password KDF (Argon2i / Argon2id / Argon2d)** | RFC 9106 | None previously (`isurus_crypto_kdf_raw` at `runtime/isurus_rt.h:4337` is iterated BLAKE2b, **not memory-hard**) | `runtime/isurus_crypto_audited.h` (`isurus_crypto_kdf_argon2`, `isurus_crypto_kdf_argon2_ex`, `isurus_crypto_kdf_argon2_verify`) → Monocypher `crypto_argon2` (or optional libsodium `crypto_pwhash` under `-DISURUS_USE_LIBSODIUM=1`) | Vendored Monocypher 4.0.2 (`0d85f98c9d9b0227e42cf795cb527dff372b40a4`); optional external `libsodium` | Monocypher `crypto_argon2`: **upstream-audited**. Optional libsodium path: **upstream-audited** (external link). | Default `ISURUS_ARGON2_DEFAULT_ALG = ISURUS_ARGON2_I` (data-independent indexing, side-channel resistant). Verification uses `isurus_audited_ct_eq`. | Allocates `work_area` of `nb_blocks * 1024` bytes, always wipes via `crypto_wipe` before `free()`. Verify always wipes candidate hash buffer. |
| **Legacy `crypto_kdf`** | Custom iterated BLAKE2b | `runtime/isurus_rt.h` (`isurus_crypto_kdf_raw`, lines 4337–4357) | Deprecated for password storage; migrate callers to `isurus_crypto_kdf_argon2` | Isurus original C99 | **Unaudited**, **not memory-hard**. Do not use for password storage. | ARX-only BLAKE2b loop. | Wipes `state`, `seed_buf`, `step_in` via `isurus_zeroize`. |
| **SHA-256 & HMAC-SHA256** | FIPS 180-4 / RFC 2104 | `runtime/isurus_rt.h` (`isurus_sha256_*`, `isurus_hmac_sha256`, lines 3150–3335) | Retain / schedule external review (verified against RFC 4231 in `tests/test_hmac_sha256.c`) | Isurus original C99 | **Unaudited** (RFC 4231 vectors pass). | ARX-only; callers verify MACs with `isurus_ct_eq_mem`. | `isurus_hmac_sha256` wipes `k_pad`, `i_pad`, `o_pad`, `inner_hash`, `ctx`. |
| **SHA-512** | FIPS 180-4 | `runtime/isurus_ed25519.h` (`isurus_sha512_*`) | Used by Ed25519 / hybrid signature helpers | Isurus original C99 | **Unaudited**. | ARX-only operations. | Callers responsible for wiping message/digest buffers. |
| **Ed25519 / Curve25519 EdDSA** | RFC 8032 / EdDSA-BLAKE2b | `runtime/isurus_ed25519.h` + `runtime/vendor/monocypher.c` (`crypto_eddsa_*`) | Backed by Monocypher 4.0.2 curve/scalar primitives | Vendored Monocypher 4.0.2 (`0d85f98c9d9b0227e42cf795cb527dff372b40a4`) | Curve/scalar math: **upstream-audited**. Glue header: **unaudited**. Note: Monocypher `crypto_eddsa_check` uses BLAKE2b (not RFC 8032 SHA-512); verify externally-signed RFC 8037 JWTs via `isurus_ed25519.h`. | Monocypher EdDSA is constant-time on private operations. | Secret scalars wiped per `isurus_ed25519.h` / Monocypher. |
| **X25519** | RFC 7748 | `runtime/vendor/monocypher.c` (`crypto_x25519*`) | Used by X-Wing hybrid KEM (`runtime/isurus_xwing.h`) | Vendored Monocypher 4.0.2 (`0d85f98c9d9b0227e42cf795cb527dff372b40a4`) | **Upstream-audited** (unmodified vendored source). | Constant-time scalar multiplication in Monocypher. | `isurus_crypto_xwing_decapsulate` wipes private key copy via `isurus_zeroize`. |
| **ML-KEM-768** | FIPS 203 | `runtime/isurus_mlkem.h` + `runtime/vendor/mlkem_native.h` | Pinned upstream amalgamation | [`mlkem-native` v2.1.0](../../runtime/vendor/README.md) (`4d69d6b0358e678e3a694ea1bb8404a41770f68e`) | Upstream formal verification scope documented in `mlkem-native` README; Isurus glue **unaudited**. | Upstream constant-time implementation. | Uses OS CSPRNG; no deterministic keygen exposed to Isurus code. |
| **ML-DSA-65** | FIPS 204 | `runtime/isurus_mldsa.h` + `runtime/vendor/mldsa_native.h` | Pinned upstream amalgamation | [`mldsa-native` v2.1.0](../../runtime/vendor/README.md) (`c9999d77599a9f0f0281ad745ad59a83f177b22c`) | Upstream pinned amalgamation; Isurus glue **unaudited**. | Upstream constant-time implementation. | Uses OS CSPRNG. |
| **X-Wing Hybrid KEM** | `draft-connolly-cfrg-xwing-kem` | `runtime/isurus_xwing.h`, `runtime/isurus_xwing_core.h` | Combines `mlkem-native` + Monocypher X25519 | Pinned `mlkem-native` v2.1.0 + Monocypher 4.0.2 | Component libraries upstream-pinned; combiner glue **unaudited**. | Inherits component guarantees. | `seed` and `key` wiped via `isurus_zeroize`; failed encap wipes `result`. |
| **Hybrid PQC Envelopes (legacy)** | Custom domain-separated BLAKE2b | `runtime/isurus_rt.h` (`isurus_pqc_*`, lines 4388–4550) | Transitional envelope helper; prefer `isurus_mlkem.h` / `isurus_mldsa.h` / `isurus_xwing.h` | Isurus original C99 | **Unaudited** (label note: not real lattice ML-KEM/ML-DSA; uses BLAKE2b-256). | Uses `isurus_ct_eq_mem`. | Wipes `sk`, `pk`, `sig`, `expected`, `buf`. |
| **Constant-Time Compare** | N/A | `runtime/isurus_rt.h` (`isurus_ct_eq_mem`, `isurus_ct_eq_str`, lines 1899–1922) | `runtime/isurus_crypto_audited.h` (`isurus_audited_ct_eq`) → `crypto_verify{16,32,64}` | Monocypher 4.0.2 + volatile/branch-free fallback | Fixed-size 16/32/64B: **upstream-audited**. Arbitrary length: **unaudited** simple accumulator loop. | No early return on content mismatch (`len` is public for fixed-size tags/hashes). | N/A (read-only comparison). |
| **Secure Zeroization** | N/A | `runtime/isurus_rt.h` (`isurus_zeroize`, lines 1924–1937) | `runtime/isurus_crypto_audited.h` (`isurus_audited_zeroize`) → `crypto_wipe` | Monocypher 4.0.2 `crypto_wipe`; Win32 `SecureZeroMemory`; Unix volatile + compiler memory barrier | Monocypher `crypto_wipe`: **upstream-audited**. | N/A | Prevents dead-store elimination under `-O2`/`-O3`. |

---

## 2. Vendored Monocypher Summary

- **Path:** `runtime/vendor/monocypher.c`, `runtime/vendor/monocypher.h`, `runtime/vendor/monocypher.LICENCE`
- **Version / Commit:** Monocypher **4.0.2** (commit `0d85f98c9d9b0227e42cf795cb527dff372b40a4`, per `runtime/vendor/README.md`)
- **License:** Dual `BSD-2-Clause OR CC0-1.0`
- **Header version string:** `// Monocypher version __git__` (unmodified upstream amalgamation)
- **Key symbols consumed by `runtime/isurus_crypto_audited.h`:**
  - `crypto_verify16`, `crypto_verify32`, `crypto_verify64`
  - `crypto_wipe`
  - `crypto_blake2b`, `crypto_blake2b_keyed`, `crypto_blake2b_init`, `crypto_blake2b_keyed_init`, `crypto_blake2b_update`, `crypto_blake2b_final`
  - `crypto_aead_lock`, `crypto_aead_unlock`
  - `crypto_argon2` (`CRYPTO_ARGON2_D`, `CRYPTO_ARGON2_I`, `CRYPTO_ARGON2_ID`)

---

## 3. Verification Performed

Command run under strict ISO C99 with AddressSanitizer and UndefinedBehaviorSanitizer:

```sh
cc -std=c99 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined \
   -fno-omit-frame-pointer -I runtime \
   tests/test_crypto_audited.c runtime/vendor/monocypher.c \
   -o /tmp/test_crypto_audited && /tmp/test_crypto_audited
```

Test coverage (`tests/test_crypto_audited.c`, 50/50 checks passing):
- **BLAKE2b (RFC 7693):** Appendix A vectors (`""`, `"abc"` at 64-byte and 32-byte digest sizes), incremental byte-by-byte equivalence, keyed BLAKE2b consistency, invalid argument rejection.
- **XChaCha20-Poly1305 (`draft-irtf-cfrg-xchacha`):** Section A.3.1 official ciphertext & tag vector, decrypt round-trip, empty plaintext with AAD, tamper rejection for ciphertext (plus plaintext buffer wipe check), tag, AAD, nonce, and wrong key.
- **Argon2 (RFC 9106):** Section 5.2 (Argon2i) and Section 5.3 (Argon2id) exact vectors with `key` and `ad`, no-extras password derivation, constant-time `isurus_crypto_kdf_argon2_verify` (correct, wrong password, wrong salt), parameter validation (`algorithm`, `nb_blocks < 8 * nb_lanes`, `nb_blocks > UINT32_MAX / 1024`, short salt, short hash).
- **Constant-time & zeroize:** `isurus_audited_ct_eq` for 0, 16, 32, 33, and 64-byte buffers; `isurus_audited_zeroize` full buffer clear.

---

## 4. Argon2id & Optional `libsodium` Backend

Monocypher 4.0.2 natively implements `CRYPTO_ARGON2_D`, `CRYPTO_ARGON2_I`, and `CRYPTO_ARGON2_ID`.
`isurus_crypto_kdf_argon2` defaults to:
- `algorithm`: `ISURUS_ARGON2_I` (data-independent memory access for cache-timing resistance)
- `nb_blocks`: `65536` (64 MiB)
- `nb_passes`: `3`
- `nb_lanes`: `1` (Monocypher is single-threaded)

To delegate `ISURUS_ARGON2_ID` (with 16-byte `crypto_pwhash_SALTBYTES` and no `key`/`ad` extras) to system `libsodium`, compile with:

```sh
-DISURUS_USE_LIBSODIUM=1 -lsodium
```

---

## 5. Remaining Audit Scope

1. **Wire `runtime/isurus_rt.h` opt-in / default migration:** Route `isurus_blake2b_256`, `isurus_crypto_aead_encrypt_raw`, and `isurus_crypto_aead_decrypt_raw` through `isurus_crypto_audited.h` (and link `runtime/vendor/monocypher.c` in `src/codegen_c.rs` whenever crypto is enabled).
2. **Expose `crypto_kdf_argon2` in the Isurus language / stdlib:** Deprecate `crypto_kdf` for password storage and add compiler diagnostics warning when `crypto_kdf` is called with password-like arguments.
3. **Update `THIRD-PARTY-NOTICES.md`:** List vendored `monocypher`, `mlkem-native`, and `mldsa-native` alongside `runtime/vendor/README.md`.
4. **Independent external review:** Commission a third-party audit covering:
   - `runtime/isurus_rt.h` inline SHA-256, HMAC-SHA256, and `isurus_pqc_*` helpers
   - `runtime/isurus_ed25519.h` SHA-512 and RFC 8032 glue
   - `runtime/isurus_xwing_core.h` and `runtime/isurus_hybrid_sig_core.h` combiners
   - `src/codegen_c.rs` zeroize-on-drop and `isurus_secret_barrier` placement
   - Platform CSPRNG error handling on Linux, macOS, and Windows
5. **Side-channel verification:** Run `ctgrind` / `dudect` or Valgrind taint checks on compiled `isurus_crypto_audited.h` and `isurus_ed25519.h` entry points.
6. **Hardware/FIPS path:** Isurus remains non-FIPS validated; regulated deployments must link a FIPS-validated provider via `FFI`.
