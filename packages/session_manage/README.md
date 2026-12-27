# session_manage

Cookie session management for Isurus with signed stateless session tokens, strict claim validation, rotation, and `__Host-` cookie helpers. The only capability used is `Crypto.Rng` (for `session_generate_id`).

## Types

- `SessionPolicy { issuer, audience: str, max_ttl_ms, clock_skew_ms, max_token_len: i64 }`
- `SessionClaims { sid, sub, iss, aud: str, iat_ms, exp_ms: i64 }`
- `SessionValidation { ok: bool, error: str }`
- `SessionSignResult { ok: bool, token: str, error: str }`
- `SessionVerifyResult { ok: bool, claims: SessionClaims, error: str }`
- `SessionCookieResult { ok: bool, header: str, error: str }`

## API

- `session_policy_new(issuer, audience, max_ttl_ms, clock_skew_ms, max_token_len) -> SessionPolicy`
- `session_default_policy() -> SessionPolicy` (1 hour TTL, 60s skew, 4 KiB token cap)
- `session_claims_new(sid, sub, iss, aud, iat_ms, exp_ms) -> SessionClaims`
- `validate_session_claims(claims, policy) -> SessionValidation`
- `session_sign(claims, key: secret[str], policy) -> SessionSignResult` produces `v1.<base64url(payload)>.<base64url(hmac_sha256)>`
- `session_verify(token, key: secret[str], policy, now_ms) -> SessionVerifyResult` checks version, constant-time HMAC, JSON payload fields, issuer/audience, TTL, expiry, not-before with clock skew
- `session_generate_id() -> str uses [Crypto.Rng]` returns a 64-character lowercase hex session ID from `csprng_bytes()`
- `session_needs_refresh(claims, now_ms, refresh_before_ms) -> bool` (negative disables proactive refresh)
- `session_rotate(claims, key, policy, now_ms, ttl_ms) -> SessionSignResult` re-signs a still-valid session with a new `iat`/`exp`
- `session_set_cookie(name, token, max_age_secs) -> SessionCookieResult` builds a hardened `__Host-` `Set-Cookie` header (`Path=/; HttpOnly; Secure; SameSite=Lax`)
- `session_clear_cookie(name) -> SessionCookieResult` emits a clearing `Max-Age=0` header
- `session_cookie_value(cookie_header, name) -> opt[str]` extracts a session cookie value, failing closed on malformed/unsafe input

## Key Requirements and Limits

- Callers must supply a high-entropy HMAC key (at least 32 bytes) as `secret[str]`; this package cannot inspect or enforce key provisioning. Rotate keys at the application layer.
- Signing authenticates integrity only; serve tokens over HTTPS.
- The runtime HMAC is part of Isurus's runtime and has not undergone an independent cryptographic audit.
- Error codes are returned in the result structs (for example `invalid_signature`, `session_expired`, `session_not_yet_valid`, `malformed_token`, `token_too_long`).

## Capabilities

Requires `Crypto.Rng` (`allow = ["Crypto.Rng"]`) only for `session_generate_id`; all signing/verification/cookie APIs declare `uses []`.
