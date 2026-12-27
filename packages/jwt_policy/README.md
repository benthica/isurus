# jwt_policy

Zero-capability (`allow = []`) strict JWT header, token syntax, and claims policy validator for Isurus. Pure policy checks only — no cryptographic signing or signature verification.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in this package are **pure** (`uses []`) and require zero capabilities.

## Types

- `JwtHeader`: `alg: str`, `typ: str`, `kid: str`
- `JwtClaims`: `iss: str`, `aud: str`, `sub: str`, `jti: str`, `exp: i64`, `nbf: i64`, `iat: i64`, `has_exp: bool`, `has_nbf: bool`, `has_iat: bool`
- `JwtPolicy`: `allowed_algs: vec[str]`, `expected_key_alg: str`, `allowed_iss: vec[str]`, `allowed_aud: vec[str]`, `clock_skew_secs: i64`, `max_clock_skew_secs: i64`, `max_ttl_secs: i64`, `require_nbf: bool`, `require_iat: bool`, `require_jti: bool`, `max_token_len: i64`, `jti_min_len: i64`, `jti_max_len: i64`
- `ValidationResult`: `ok: bool`, `err: str`

## API

- Constructors:
  - `policy_new(...) -> JwtPolicy`
  - `policy_strict(allowed_algs, expected_key_alg, allowed_iss, allowed_aud) -> JwtPolicy` (`clock_skew_secs = 30`, `max_clock_skew_secs = 300`, `max_ttl_secs = 3600`, `require_nbf = true`, `require_iat = true`, `require_jti = true`, `max_token_len = 8192`, `jti_min_len = 8`, `jti_max_len = 128`)
  - `header_empty() -> JwtHeader`
  - `claims_empty() -> JwtClaims`
- Injection guard:
  - `has_crlf(s) -> bool` — rejects `\r` and `\n` across token, header, and claim fields.
- Token syntax:
  - `validate_token_syntax(token, max_len) -> ValidationResult` — enforces non-empty token, length cap, no CRLF, and exactly 3 non-empty unpadded RFC 4648 base64url segments (`A-Z`, `a-z`, `0-9`, `-`, `_`).
- Algorithm policy & confusion guards:
  - `is_alg_none_or_missing(alg) -> bool` — rejects empty/whitespace and case-insensitive `"none"`.
  - `alg_family(alg) -> str` — classifies `hmac`, `rsa`, `rsa_pss`, `ecdsa`, `eddsa`, or `unknown`.
  - `is_alg_allowed(alg, allowed_algs) -> bool` — rejects empty allowlist, CRLF, and `"none"` even if listed.
  - `validate_alg(alg, expected_key_alg, allowed_algs) -> ValidationResult` — enforces allowlist and exact `alg == expected_key_alg` when `expected_key_alg` is non-empty.
- Issuer & audience allowlists:
  - `validate_iss_aud(iss, aud, allowed_iss, allowed_aud) -> ValidationResult` — exact non-empty match against allowlists.
- Temporal checks:
  - `validate_temporal(claims, clock_skew_secs, max_clock_skew_secs, max_ttl_secs, require_nbf, require_iat, now) -> ValidationResult` — enforces `exp > now - clock_skew_secs`, `nbf <= now + clock_skew_secs`, `iat <= now + clock_skew_secs`, `0 <= clock_skew_secs <= max_clock_skew_secs`, `exp > nbf`, `exp > iat`, and max TTL (`exp - iat <= max_ttl_secs`, or `exp - nbf <= max_ttl_secs` when `iat` is absent).
- Token ID check:
  - `validate_jti(jti, require_jti, min_len, max_len) -> ValidationResult` — enforces length bounds and `[A-Za-z0-9._-]` charset.
- Full policy check:
  - `validate_jwt_policy(token, header, claims, policy, now) -> ValidationResult`
  - `is_jwt_policy_valid(token, header, claims, policy, now) -> bool`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```
