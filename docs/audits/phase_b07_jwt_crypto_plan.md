# Phase B #7: Real Cryptographic JWT Verification Plan (`HS256` / `Ed25519` / `EdDSA`)

**Repo / Snapshot:** `/tmp/isurus_320` at HEAD `cdd0c84` (Wave P merged, read-only audit).  
**Scope:** `packages/http_guard`, `packages/jwt_policy`, `runtime/isurus_rt.h`, vendored `runtime/vendor/monocypher.{h,c}`, `runtime/isurus_hybrid_sig_core.h`, and compiler wiring in `src/codegen_c.rs` / `src/checker.rs`.  
**Constraint:** Do not modify `/tmp/isurus_320` during this audit; plan lists only verified existing symbols and explicitly marks missing APIs.

---

## 1. Executive Summary

- **`packages/http_guard`** (`allow = []`) provides strict `Bearer ` extraction, constant-time string equality (`ct_eq` -> `isurus_ct_eq_str`), overflow-safe fixed-window rate limiting, and `application/json` `Content-Type` checking. No JWT parsing or cryptography exists here.
- **`packages/jwt_policy`** (`allow = []`) provides **policy validation only** on caller-supplied, already-parsed `JwtHeader` and `JwtClaims` structs: CRLF rejection, 3-segment unpadded base64url syntax validation, `alg: none`/missing rejection, `expected_key_alg` confusion guard, exact `iss`/`aud` allowlists, `exp`/`nbf`/`iat` temporal checks with bounded clock skew & max TTL, and `jti` format/bounds checks. **It does not decode base64url, parse JSON, or verify any cryptographic signature.**
- **`runtime/isurus_rt.h`** already contains:
  - Constant-time comparison: `isurus_ct_eq_mem` (L1752) and `isurus_ct_eq_str` (L1762, wired to Isurus intrinsic `ct_eq`).
  - Secret wiping: `isurus_zeroize` (L1777).
  - Self-contained FIPS 180-4 SHA-256: `isurus_sha256_ctx`, `isurus_sha256_init`, `isurus_sha256_update`, `isurus_sha256_final`, `isurus_sha256` (L2882–3029).
  - JSON parsing/querying primitives exposed to Isurus stdlib: `isurus_raw_json_is_valid` (L6345), `isurus_raw_json_has_key` (L6481), `isurus_raw_json_get_str` (L6487), `isurus_raw_json_get_i64` (L6522), `isurus_raw_json_get_bool` (L6529), `isurus_raw_json_array_len` (L6540), `isurus_raw_json_array_at` (L6560).
  - Hex helpers: `isurus_bytes_to_hex` (L3319), `isurus_hex_nibble` (L3331), `isurus_hex_decode` (L3338).
  - Wall-clock access (`clock_gettime(CLOCK_REALTIME, &ts)` at L973, L7054).
  - **Other crypto (not JWT):** BLAKE2b-256 (L3209–3271), XChaCha20-Poly1305 AEAD (L3366–3577), and a BLAKE2b-based `isurus_pqc_sign`/`isurus_pqc_verify` envelope (L3626–3792 — *not* Ed25519 or ML-DSA).
- **Vendored Ed25519 already exists in the repo** (`runtime/vendor/monocypher.{h,c}`):
  - `crypto_eddsa_check(signature[64], public_key[32], message, message_size)` (`monocypher.h:225`) and low-level `crypto_eddsa_check_equation` (`monocypher.h:240`).
  - `runtime/isurus_hybrid_sig_core.h` already defines `isurus_ed25519_keypair` (L204), `isurus_ed25519_sign` (L214), and `isurus_ed25519_verify` (L250).
  - **Caveat:** `src/codegen_c.rs:1779–1783` only embeds `monocypher.c`/`monocypher.h` when `self.emits_xwing || self.emits_hybrid_sig` is true.
- **What is missing (zero invented APIs):**
  1. **No RFC 2104 `HMAC-SHA256`** helper in `runtime/isurus_rt.h` (or exposed as an Isurus builtin).
  2. **No Ed25519 (`EdDSA`) verify/sign builtin** wired from `monocypher.c` / `isurus_hybrid_sig_core.h` into `src/checker.rs` and `src/codegen_c.rs`.
  3. **No strict unpadded RFC 4648 base64url decoder/encoder** in `runtime/isurus_rt.h` (only a local standard Base64 encoder table exists at L7604 for WebSocket handshake).
  4. **No end-to-end JWT verifier** that ties `extract_bearer_token` -> syntax -> base64url decode -> JSON parse -> `alg` / `kid` check -> cryptographic signature verification (`HS256` or `EdDSA`) -> `validate_jwt_policy` (`exp`, `nbf`, `iat`, `iss`, `aud`, `jti`).

---

## 2. Detailed Inventory: Exists vs. Missing

### A. `packages/http_guard` (`isurus.toml`: `allow = []`)
- `lib.isr` (164 lines), `test_http_guard.isr` (140 lines), `README.md` (79 lines).
- **Existing APIs:**
  - `extract_bearer_token(auth_header: str) -> opt[str]` (L19): exact `"Bearer "` case-sensitive prefix; rejects empty tokens and ASCII whitespace (` `, `\t`, `\r`, `\n`).
  - `token_matches(expected: str, provided: str) -> bool` (L47): calls `ct_eq(expected, provided)` (`isurus_ct_eq_str`) and rejects empty `expected`.
  - `rate_window_new(max_requests: i64, window_ms: i64) -> RateWindow` (L58)
  - `rate_window_allow(w: RateWindow, now_ms: i64) -> RateDecision` (L95): overflow-safe `i64` arithmetic; fail-closed on backward clock jumps.
  - `is_valid_content_type_json(header_val: str) -> bool` (L152): ASCII case-insensitive `application/json` media type check before optional `;`.
- **Missing:**
  - No JWT verification hook or `Authorization: Bearer <jwt>` middleware helper (integration belongs in a thin caller or new helper after crypto builtins land).
  - Note: `token_matches` uses `isurus_ct_eq_str` which loops over `max(la, lb)`—acceptable for fixed/high-entropy tokens, and fine for comparing fixed-length 32-byte digests, though `isurus_ct_eq_mem(..., 32)` is strictly better for HMAC-SHA256 tag verification in C.

### B. `packages/jwt_policy` (`isurus.toml`: `allow = []`)
- `lib.isr` (616 lines), `test_jwt_policy.isr` (355 lines), `README.md` (45 lines).
- **Existing APIs:**
  - Structs: `JwtHeader` (`alg`, `typ`, `kid`), `JwtClaims` (`iss`, `aud`, `sub`, `jti`, `exp`, `nbf`, `iat`, `has_exp`, `has_nbf`, `has_iat`), `JwtPolicy`, `ValidationResult` (`ok`, `err`).
  - Constructors: `policy_new(...)`, `policy_strict(...)` (`clock_skew_secs = 30`, `max_clock_skew_secs = 300`, `max_ttl_secs = 3600`, `require_nbf = true`, `require_iat = true`, `require_jti = true`, `max_token_len = 8192`, `jti_min_len = 8`, `jti_max_len = 128`), `header_empty()`, `claims_empty()`.
  - `has_crlf(s)` (L156).
  - `is_alg_none_or_missing(alg)` (L225): trims and rejects empty or case-insensitive `"none"`.
  - `alg_family(alg)` (L247): classifies `hmac`, `rsa`, `rsa_pss`, `ecdsa`, `eddsa`, `unknown`.
  - `is_alg_allowed(alg, allowed_algs)` (L270) & `validate_alg(alg, expected_key_alg, allowed_algs)` (L293).
  - `validate_iss_aud(iss, aud, allowed_iss, allowed_aud)` (L339): exact non-empty string matching.
  - `validate_token_syntax(token, max_len)` (L376): enforces `<= max_len`, no CRLF, exactly 2 `.` separators, 3 non-empty unpadded `[A-Za-z0-9_-]` segments.
  - `validate_jti(jti, require_jti, min_len, max_len)` (L441).
  - `validate_temporal(claims, clock_skew_secs, max_clock_skew_secs, max_ttl_secs, require_nbf, require_iat, now)` (L477).
  - `validate_jwt_policy(token, header, claims, policy, now)` (L553) & `is_jwt_policy_valid(...)` (L605).
- **Subtle bugs / edge cases to fix in `jwt_policy` during Phase B #7:**
  1. **Signed integer overflow in `validate_temporal` (L503, L513, L527, L533, L537):**
     - `now - clock_skew_secs` can underflow if `now < clock_skew_secs` (note `now >= 0` is checked, `clock_skew_secs` up to `max_clock_skew_secs`).
     - `now + clock_skew_secs` can overflow `i64` if `now` is near `INT64_MAX`.
     - `claims.exp - claims.iat` / `claims.exp - claims.nbf` are safe once `exp > iat >= 0` and `exp > nbf >= 0`, which are already checked right above L533/L537.
     - Rewrite L503/L513/L527 with overflow-safe comparisons (matching `http_guard`'s pattern).
  2. **`aud` as JSON array:** RFC 7519 §4.1.3 allows `aud` to be either a single string or an array of strings. `JwtClaims` currently only holds `aud: str`. Keep strict single-string default or add explicit `aud_list: vec[str]` handling if multi-audience tokens are needed.
  3. **Canonical base64url check:** `is_base64url_segment` checks the alphabet `[A-Za-z0-9_-]` and non-emptiness, but does **not** reject `len % 4 == 1` (impossible in RFC 4648 base64url) or non-zero trailing unused bits in the final base64url character. The new C base64url decoder must enforce canonical decoding.

### C. `runtime/isurus_rt.h` & Vendored Crypto

| Primitive | Status in `/tmp/isurus_320` (`cdd0c84`) | Location / Notes |
| --- | --- | --- |
| Constant-time memory compare | **Exists** | `isurus_ct_eq_mem(a, b, len)` (`runtime/isurus_rt.h:1752`) |
| Constant-time string compare | **Exists (builtin `ct_eq`)** | `isurus_ct_eq_str(a, b)` (`runtime/isurus_rt.h:1762`), wired in `src/checker.rs:3908` & `src/codegen_c.rs:1129,3449` |
| Memory zeroization | **Exists** | `isurus_zeroize(ptr, len)` (`runtime/isurus_rt.h:1777`) |
| SHA-256 (FIPS 180-4) | **Exists (C only, not Isurus builtin)** | `isurus_sha256_init/update/final/isurus_sha256` (`runtime/isurus_rt.h:2882–3029`) |
| HMAC-SHA256 (RFC 2104) | **Missing** | Must add ~45 lines of strict C99 on top of `isurus_sha256_ctx` |
| Ed25519 verify (`EdDSA`, RFC 8032 / RFC 8037) | **Exists in vendor (not wired for JWT)** | `crypto_eddsa_check` (`runtime/vendor/monocypher.h:225`); `isurus_ed25519_verify` (`runtime/isurus_hybrid_sig_core.h:250`). Codegen only embeds `monocypher.c` when `emits_xwing \|\| emits_hybrid_sig` (`src/codegen_c.rs:1779`). |
| Strict base64url decode (RFC 4648 §5) | **Missing** | Only std base64 encode table exists (`runtime/isurus_rt.h:7604`). Must add canonical unpadded base64url decode (+ optional encode for tests). |
| JSON object parsing | **Exists (wired to stdlib)** | `isurus_raw_json_is_valid`, `_has_key`, `_get_str`, `_get_i64`, `_get_bool`, `_array_len`, `_array_at` (`runtime/isurus_rt.h:6345–6560`; `src/codegen_c.rs:914,922,3596–3597`) |
| Duplicate JSON key rejection | **Needs audit before trusting** | `isurus_jx_obj_find` (`runtime/isurus_rt.h:6438`) returns first match or last match? JWT parsers must reject duplicate keys in header and payload (RFC 7515 §10.12). |

---

## 3. Mandatory Security Invariants

1. **Reject `alg: none` and missing/unknown `alg` unconditionally.** Never skip signature verification even if `allowed_algs` erroneously contains `"none"` or `""`. (Already enforced by `validate_alg`.)
2. **Prevent algorithm / key confusion (`HS256` vs `EdDSA` vs `RS256`).**
   - Require the caller to bind each verification key to **one explicit algorithm** (`expected_key_alg` must be non-empty: `"HS256"` or `"EdDSA"`).
   - Verify the parsed header `alg` **equals** `expected_key_alg` *and* is in `policy.allowed_algs` *before* touching the crypto primitive.
   - Never accept an Ed25519 public key (32 bytes) as an HMAC-SHA256 secret key.
3. **Verify the signature over the exact raw ASCII signing input.**
   - Signing input is the exact byte slice `<header_b64url>.<payload_b64url>` from the original token (i.e. `token[0..dot2]`), **never** re-serialized JSON.
   - Verify the signature **before** trusting or returning any parsed claims. (Header `alg` and `kid` may be parsed strictly to select the key, then immediately checked against `key.alg`.)
4. **Constant-time signature comparison for `HS256`.**
   - Decode the token's 3rd segment (base64url) to raw bytes; require **exact length `== 32`** before comparing.
   - Compare `computed_mac[32]` vs `decoded_sig[32]` using `isurus_ct_eq_mem(computed_mac, decoded_sig, 32)`. Never use `strcmp`, `memcmp`, or `str_eq`.
   - Zeroize `key` copies, HMAC ipad/opad buffers, and intermediate digests via `isurus_zeroize`.
5. **Strict `Ed25519` (`EdDSA`) verification.**
   - Require decoded public key length `== 32` and decoded signature length `== 64`.
   - Reject non-canonical / malformed base64url segments (`len % 4 == 1`, padding `=`, `+`, `/`, whitespace, non-zero trailing unused bits).
   - Delegate directly to `crypto_eddsa_check(sig_bytes, pk_bytes, signing_input, signing_input_len)` from vendored `monocypher.c` (verify `return == 0`).
   - Do **not** use the BLAKE2b stub `isurus_pqc_verify` (`runtime/isurus_rt.h:3778`).
6. **Strict `exp`, `nbf`, `iat`, `iss`, `aud`, `jti` validation.**
   - Require `exp` present and `> 0`; reject if `exp <= now - clock_skew_secs` (overflow-safe).
   - Enforce `0 <= clock_skew_secs <= max_clock_skew_secs` (default `30` / `300`).
   - When `nbf` is present (required in strict mode), reject if `nbf > now + clock_skew_secs` or `exp <= nbf`.
   - When `iat` is present (required in strict mode), reject if `iat > now + clock_skew_secs` or `exp <= iat` or `exp - iat > max_ttl_secs`.
   - Exact non-empty allowlist match for `iss` and `aud` (no prefix, suffix, trailing-slash, or case-folding match).
   - Reject `\r` and `\n` in token, header, and claims.
   - Enforce `max_token_len` (default `8192`) *before* allocating decode buffers to bound memory/CPU.
7. **JSON hardening for decoded header & payload.**
   - Validate decoded bytes are valid UTF-8 with no embedded NUL (`\0`) bytes (C string truncation attack).
   - Reject duplicate object keys (at minimum `alg`, `typ`, `kid`, `crit`, `iss`, `aud`, `sub`, `jti`, `exp`, `nbf`, `iat`).
   - Reject tokens with an unsupported `crit` header parameter (RFC 7515 §4.1.11).
   - Require `typ` if present (and policy-checked) to match `"JWT"` / `"application/jwt"` case-insensitively per policy.
   - Ensure `exp`/`nbf`/`iat` are JSON integers (not floats, strings, or booleans).
8. **HS256 key strength check.**
   - Fail closed (reject verification) if an `HS256` secret is empty or shorter than 32 bytes (256 bits) in strict mode.

---

## 4. Minimal Step-by-Step Implementation Plan

### Step 1: C Runtime Primitives (`runtime/isurus_rt.h`) — Pure, Zero External Deps
Add a new guarded section `/* === ISURUS_RT_SEC:JWT_CRYPTO_BEGIN === */` (or place inside `CRYPTO_BEGIN`, keeping `isurus_sha256` accessible without requiring `ISURUS_RT_SLIM` breakage):
1. **`isurus_hmac_sha256(uint8_t out[32], const uint8_t* key, size_t key_len, const uint8_t* msg, size_t msg_len)`**
   - Standard RFC 2104 using existing `isurus_sha256_ctx` / `isurus_sha256_init` / `isurus_sha256_update` / `isurus_sha256_final` (block size 64, digest size 32).
   - If `key_len > 64`, hash key with `isurus_sha256` into 32 bytes first.
   - Construct `ipad[64]` (`^ 0x36`) and `opad[64]` (`^ 0x5c`), compute `H(opad || H(ipad || msg))`.
   - Call `isurus_zeroize` on `k_block`, `ipad`, `opad`, and `inner_hash`.
2. **`isurus_jwt_hs256_verify(const char* signing_input, size_t signing_input_len, const uint8_t* key, size_t key_len, const char* sig_b64url)`**
   - Enforce `key != NULL && key_len >= 32` (or configurable flag if testing RFC 7515 short-key vectors in a separate raw helper).
   - Canonical base64url decode `sig_b64url` into `sig_raw[32]`; fail if decoded length `!= 32`.
   - Compute `isurus_hmac_sha256(expected, key, key_len, signing_input, signing_input_len)`.
   - Return `isurus_ct_eq_mem(expected, sig_raw, 32)`.
   - Zeroize `expected` and `sig_raw`.
3. **`isurus_base64url_decode_strict(const char* in, size_t in_len, uint8_t** out_buf, size_t* out_len)`**
   - Accept only `[A-Za-z0-9_-]`, unpadded.
   - Reject `in_len == 0` or `(in_len % 4) == 1`.
   - Reject non-zero trailing padding bits on the final 2-char (`bits & 0x0F`) or 3-char (`bits & 0x03`) group.
   - Allocate exact output length `(in_len / 4) * 3 + rem_bytes`.
4. **Reject embedded NUL bytes** when converting decoded header/payload bytes to a C string (`memchr(buf, '\0', len) != NULL` -> error).

### Step 2: Wire `Ed25519` (`crypto_eddsa_check`) via Vendored Monocypher
- In `src/codegen_c.rs`, add a small flag `emits_ed25519: bool` (parallel to `emits_xwing` / `emits_hybrid_sig` at L1779).
- When `self.emits_ed25519 || self.emits_xwing || self.emits_hybrid_sig`, embed `runtime/vendor/monocypher.c` + `monocypher.h` (already in the repo; zero new vendor dependencies).
- Add a tiny C wrapper `isurus_ed25519_verify_raw(const uint8_t pk[32], const uint8_t* msg, size_t msg_len, const uint8_t sig[64]) -> bool` calling `crypto_eddsa_check(sig, pk, msg, msg_len) == 0`.
  - Note: Check whether `monocypher.c` compiles cleanly with the same C99 flags when `emits_hybrid_sig` is false (it already does for `emits_xwing`, which also uses it).

### Step 3: Expose Minimal Builtins to Isurus (`src/checker.rs` & `src/codegen_c.rs`)
Keep the surface minimal and explicit (using `Crypto` or pure capability per repo policy—note `ct_eq` is currently pure):
- `base64url_decode(s: str) -> opt[str]` (strict unpadded RFC 4648 §5, rejects embedded `\0` for text segments like JWT header/payload).
- `hmac_sha256_verify_b64url(key: str, msg: str, sig_b64url: str) -> bool` (uses `isurus_hmac_sha256` + strict decode + `isurus_ct_eq_mem`).
- `ed25519_verify_b64url(pk_b64url: str, msg: str, sig_b64url: str) -> bool` (decodes 32-byte pk and 64-byte sig strictly, calls `crypto_eddsa_check`).
- *(Optional for test vectors / signing)* `hmac_sha256_b64url(key: str, msg: str) -> str` (or keep signing separate from verify-only policy package).

### Step 4: Harden & Extend `packages/jwt_policy` (or Add `packages/jwt_verify`)
Recommendation: Keep `packages/jwt_policy` strictly zero-dependency / policy-only for backwards compatibility, and add a focused `verify_jwt_hs256(...)` / `verify_jwt_ed25519(...)` (either in a new `packages/jwt_verify` or as opt-in functions in `packages/jwt_policy` if builtins are pure):
1. Enforce `validate_token_syntax(token, policy.max_token_len)` first.
2. Split `token` at `dot1` and `dot2`; `signing_input = str_slice(token, 0, dot2)`.
3. Strictly decode `header_seg` via `base64url_decode`, validate JSON (`json_is_valid`), reject duplicate keys and unsupported `crit`, extract `alg`, `typ`, `kid` into `JwtHeader`.
4. Call `validate_alg(header.alg, expected_key_alg, policy.allowed_algs)` **before** signature verification (`expected_key_alg` must be `"HS256"` for HMAC key or `"EdDSA"` for Ed25519 key).
5. Run the matching crypto check:
   - `"HS256"` -> `hmac_sha256_verify_b64url(key, signing_input, sig_seg)` (enforce `str_len(key) >= 32` in strict mode).
   - `"EdDSA"` -> `ed25519_verify_b64url(pk_b64url, signing_input, sig_seg)`.
   - Anything else -> fail closed (`"unsupported_alg"`).
6. **Only after signature verification returns `true`**, decode `payload_seg`, validate JSON, reject duplicate keys, extract `iss`, `aud`, `sub`, `jti`, `exp`, `nbf`, `iat` (with `has_exp`, `has_nbf`, `has_iat` flags) into `JwtClaims`.
7. Call `validate_jwt_policy(token, header, claims, policy, now)` (with the overflow-safe temporal fix in `validate_temporal`).
8. Return a typed result (e.g. `VerifyResult { ok: bool, err: str, header: JwtHeader, claims: JwtClaims }`) so callers never see unverified claims.

### Step 5: Wire `packages/http_guard` (Minimal Helper)
- Keep `http_guard` pure and focused; callers compose `extract_bearer_token(auth_header)` with `verify_jwt_hs256` / `verify_jwt_ed25519`.
- Optionally add a tiny documented example in `packages/http_guard/README.md` showing Bearer JWT verification rather than bloating `http_guard`'s API.

### Step 6: Verification / Test Vectors
1. **RFC 4231 / FIPS 198-1 HMAC-SHA256 KATs** (C unit test or Isurus test): verify exact 32-byte digest for keys shorter than 64 bytes, equal to 64 bytes, and longer than 64 bytes.
2. **RFC 7515 Appendix A.1 (`HS256`)** & **RFC 8037 Appendix A.4 (`EdDSA` / Ed25519)** golden JWT vectors (pass on valid token, fail on 1-bit flip in header, payload, or signature).
3. **Adversarial tests:**
   - `alg: "none"`, `"NONE"`, `"NoNe"`, `""`, and `"none"` inside `allowed_algs`.
   - Algorithm confusion: `HS256` token verified against an `EdDSA` key (and vice versa).
   - Non-canonical base64url: trailing `=`, `+`, `/`, `len % 4 == 1`, non-zero trailing padding bits.
   - Embedded NUL byte in decoded header/payload JSON.
   - Duplicate keys in JSON header or payload (e.g., `{"alg":"EdDSA","alg":"HS256"}`).
   - Unsupported `crit` header parameter.
   - Temporal edge cases: `exp == now - skew` (reject), `exp == now - skew + 1` (accept), `nbf > now + skew` (reject), `now = INT64_MAX` (no overflow), `max_ttl_secs` exceeded.
   - Exact `iss` / `aud` mismatch (trailing slash, suffix, case difference).
   - Short `HS256` key (`< 32` bytes) rejected in strict mode.

---

## 5. `UNVERIFIED / GAPS`
- Did not inspect the body of `isurus_jx_obj_find` (`runtime/isurus_rt.h:6438`) line-by-line to confirm whether it detects duplicate JSON keys or returns the first match; assumed duplicate-key rejection needs to be verified/added before trusting JWT JSON header/payload parsing.
- Did not execute compiler builds or tests (strictly read-only task on `/tmp/isurus_320`).
- Did not inspect `src/checker.rs` / `src/codegen_c.rs` for the exact Isurus capability enum variant for crypto (`Crypto`), which should be confirmed when deciding whether `hmac_sha256_verify_b64url` / `ed25519_verify_b64url` are pure (`uses []`) or capability-gated.
