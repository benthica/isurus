mod session_manage

// Cookie session management for Isurus:
// - signed, stateless session tokens (`v1.<base64url(payload)>.<base64url(hmac)>`)
//   using the zero-capability `hmac_sha256*` and `base64url_*` builtins
// - strict issuer/audience/TTL/clock-skew validation and constant-time MAC checks
// - CSPRNG session ID generation (only capability: `Crypto.Rng`)
// - `__Host-` prefixed cookie header builder/parser with CRLF injection guards
// - rotation and refresh helpers
//
// Key requirements: callers must provide a high-entropy HMAC key (>= 32 bytes)
// as `secret[str]`; this package cannot inspect secret lengths or enforce key
// provisioning. Signing authenticates integrity only; use HTTPS for transport.

pub struct SessionPolicy {
    issuer: str,
    audience: str,
    max_ttl_ms: i64,
    clock_skew_ms: i64,
    max_token_len: i64,
}

pub struct SessionClaims {
    sid: str,
    sub: str,
    iss: str,
    aud: str,
    iat_ms: i64,
    exp_ms: i64,
}

pub struct SessionValidation {
    ok: bool,
    error: str,
}

pub struct SessionSignResult {
    ok: bool,
    token: str,
    error: str,
}

pub struct SessionVerifyResult {
    ok: bool,
    claims: SessionClaims,
    error: str,
}

pub struct SessionCookieResult {
    ok: bool,
    header: str,
    error: str,
}

fn ses_empty_claims() -> SessionClaims
    uses []
{
    return SessionClaims { sid: "", sub: "", iss: "", aud: "", iat_ms: 0, exp_ms: 0 }
}

fn ses_sign_err(code: str) -> SessionSignResult
    uses []
{
    return SessionSignResult { ok: false, token: "", error: code }
}

fn ses_verify_err(code: str) -> SessionVerifyResult
    uses []
{
    return SessionVerifyResult { ok: false, claims: ses_empty_claims(), error: code }
}

fn ses_cookie_err(code: str) -> SessionCookieResult
    uses []
{
    return SessionCookieResult { ok: false, header: "", error: code }
}

fn ses_has_bad(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n") || str_contains(s, "\t")
}

fn ses_all_chars_in(s: str, allowed: str) -> bool
    uses []
{
    let n = str_len(s)
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if str_len(ch) != 1 || !str_contains(allowed, ch) {
            return false
        }
        i = i + 1
    }
    return true
}

fn ses_valid_id(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n < 8 || n > 128 {
        return false
    }
    return ses_all_chars_in(s, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_-")
}

fn ses_valid_sub(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n < 1 || n > 256 {
        return false
    }
    return !ses_has_bad(s)
}

fn ses_valid_label(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n < 1 || n > 128 {
        return false
    }
    return !ses_has_bad(s)
}

// Creates a session policy with explicit issuer, audience, and temporal bounds.
pub fn session_policy_new(issuer: str, audience: str, max_ttl_ms: i64, clock_skew_ms: i64, max_token_len: i64) -> SessionPolicy
    uses []
{
    return SessionPolicy {
        issuer: issuer,
        audience: audience,
        max_ttl_ms: max_ttl_ms,
        clock_skew_ms: clock_skew_ms,
        max_token_len: max_token_len,
    }
}

// Conservative default policy: 1 hour TTL, 60s clock skew, 4 KiB token cap.
pub fn session_default_policy() -> SessionPolicy
    uses []
{
    return SessionPolicy {
        issuer: "isurus",
        audience: "web",
        max_ttl_ms: 3600000,
        clock_skew_ms: 60000,
        max_token_len: 4096,
    }
}

pub fn session_claims_new(sid: str, sub: str, iss: str, aud: str, iat_ms: i64, exp_ms: i64) -> SessionClaims
    uses []
{
    return SessionClaims { sid: sid, sub: sub, iss: iss, aud: aud, iat_ms: iat_ms, exp_ms: exp_ms }
}

fn ses_policy_error(p: SessionPolicy) -> str
    uses []
{
    if !ses_valid_label(p.issuer) {
        return "invalid_policy_issuer"
    }
    if !ses_valid_label(p.audience) {
        return "invalid_policy_audience"
    }
    if p.max_ttl_ms <= 0 {
        return "invalid_policy_ttl"
    }
    if p.clock_skew_ms < 0 || p.clock_skew_ms > p.max_ttl_ms {
        return "invalid_policy_skew"
    }
    if p.max_token_len < 128 || p.max_token_len > 65536 {
        return "invalid_policy_token_len"
    }
    return ""
}

fn ses_claims_error(c: SessionClaims, p: SessionPolicy) -> str
    uses []
{
    if ses_has_bad(c.iss) || ses_has_bad(c.aud) || ses_has_bad(c.sid) || ses_has_bad(c.sub) {
        return "invalid_claim_characters"
    }
    if !str_eq(c.iss, p.issuer) {
        return "invalid_issuer"
    }
    if !str_eq(c.aud, p.audience) {
        return "invalid_audience"
    }
    if !ses_valid_id(c.sid) {
        return "invalid_session_id"
    }
    if !ses_valid_sub(c.sub) {
        return "invalid_subject"
    }
    if c.iat_ms <= 0 || c.exp_ms <= 0 {
        return "invalid_temporal_claims"
    }
    if c.exp_ms <= c.iat_ms {
        return "invalid_ttl"
    }
    if c.exp_ms - c.iat_ms > p.max_ttl_ms {
        return "ttl_exceeds_policy"
    }
    return ""
}

// Validates session policy-independent structure and policy matching.
pub fn validate_session_claims(c: SessionClaims, p: SessionPolicy) -> SessionValidation
    uses []
{
    let perr = ses_policy_error(p)
    if str_len(perr) > 0 {
        return SessionValidation { ok: false, error: perr }
    }
    let cerr = ses_claims_error(c, p)
    if str_len(cerr) > 0 {
        return SessionValidation { ok: false, error: cerr }
    }
    return SessionValidation { ok: true, error: "" }
}

fn ses_json_object(fields: vec[str]) -> str
    uses []
{
    let mut out = "{"
    let mut i = 0
    while i < fields.len() {
        if i > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, fields[i])
        i = i + 1
    }
    return str_concat(out, "}")
}

// Signs session claims into a compact token. Returns error codes:
// `invalid_policy_*`, `invalid_claim_characters`, `invalid_issuer`,
// `invalid_audience`, `invalid_session_id`, `invalid_subject`,
// `invalid_temporal_claims`, `invalid_ttl`, `ttl_exceeds_policy`,
// `token_too_long`.
pub fn session_sign(c: SessionClaims, key: secret[str], p: SessionPolicy) -> SessionSignResult
    uses []
{
    let perr = ses_policy_error(p)
    if str_len(perr) > 0 {
        return ses_sign_err(perr)
    }
    let cerr = ses_claims_error(c, p)
    if str_len(cerr) > 0 {
        return ses_sign_err(cerr)
    }
    let fields: vec[str] = [
        json_raw_field_str("v", "1"),
        json_raw_field_str("iss", c.iss),
        json_raw_field_str("aud", c.aud),
        json_raw_field_str("sid", c.sid),
        json_raw_field_str("sub", c.sub),
        json_raw_field_i64("iat", c.iat_ms),
        json_raw_field_i64("exp", c.exp_ms),
    ]
    let payload = ses_json_object(fields)
    let b64 = base64url_encode(payload)
    let signing_input = str_concat("v1.", b64)
    let sig = hmac_sha256_b64url(key, signing_input)
    let token = str_concat(str_concat(signing_input, "."), sig)
    if str_len(token) > p.max_token_len {
        return ses_sign_err("token_too_long")
    }
    return SessionSignResult { ok: true, token: token, error: "" }
}

fn ses_exp_plus_skew(exp_ms: i64, skew_ms: i64) -> i64
    uses []
{
    if exp_ms > 9223372036854775807 - skew_ms {
        return 9223372036854775807
    }
    return exp_ms + skew_ms
}

fn ses_now_plus_skew(now_ms: i64, skew_ms: i64) -> i64
    uses []
{
    if now_ms > 9223372036854775807 - skew_ms {
        return 9223372036854775807
    }
    return now_ms + skew_ms
}

// Verifies a session token at `now_ms`. Returns error codes:
// `invalid_policy_*`, `malformed_token`, `token_too_long`, `unsupported_version`,
// `invalid_signature`, `malformed_payload`, `invalid_payload`, claim/policy
// mismatch codes, `invalid_ttl`, `ttl_exceeds_policy`, `session_expired`,
// `session_not_yet_valid`.
pub fn session_verify(token: str, key: secret[str], p: SessionPolicy, now_ms: i64) -> SessionVerifyResult
    uses []
{
    let perr = ses_policy_error(p)
    if str_len(perr) > 0 {
        return ses_verify_err(perr)
    }
    if str_len(token) == 0 || ses_has_bad(token) {
        return ses_verify_err("malformed_token")
    }
    if str_len(token) > p.max_token_len {
        return ses_verify_err("token_too_long")
    }
    if !ses_all_chars_in(token, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_.") {
        return ses_verify_err("malformed_token")
    }
    let parts = str_split(token, ".")
    if parts.len() != 3 {
        return ses_verify_err("malformed_token")
    }
    if str_len(parts[0]) == 0 || str_len(parts[1]) == 0 || str_len(parts[2]) == 0 {
        return ses_verify_err("malformed_token")
    }
    if !str_eq(parts[0], "v1") {
        return ses_verify_err("unsupported_version")
    }
    let signing_input = str_concat(str_concat(parts[0], "."), parts[1])
    if !hmac_sha256_verify_b64url(key, signing_input, parts[2]) {
        return ses_verify_err("invalid_signature")
    }
    let mut payload_ok = false
    let mut payload = ""
    match base64url_decode(parts[1]) {
        Some(decoded) => {
            payload = decoded
            payload_ok = true
        }
        None => { payload_ok = false },
    }
    if !payload_ok {
        return ses_verify_err("malformed_payload")
    }
    if !json_is_valid(payload) {
        return ses_verify_err("invalid_payload")
    }
    let mut version = ""
    match json_get_str(payload, "v") {
        Some(v) => { version = v },
        None => { return ses_verify_err("invalid_payload") },
    }
    if !str_eq(version, "1") {
        return ses_verify_err("invalid_payload")
    }
    let mut iss = ""
    let mut aud = ""
    let mut sid = ""
    let mut sub = ""
    let mut iat: i64 = 0
    let mut exp: i64 = 0
    match json_get_str(payload, "iss") {
        Some(v) => { iss = v },
        None => { return ses_verify_err("invalid_payload") },
    }
    match json_get_str(payload, "aud") {
        Some(v) => { aud = v },
        None => { return ses_verify_err("invalid_payload") },
    }
    match json_get_str(payload, "sid") {
        Some(v) => { sid = v },
        None => { return ses_verify_err("invalid_payload") },
    }
    match json_get_str(payload, "sub") {
        Some(v) => { sub = v },
        None => { return ses_verify_err("invalid_payload") },
    }
    match json_get_i64(payload, "iat") {
        Some(v) => { iat = v },
        None => { return ses_verify_err("invalid_payload") },
    }
    match json_get_i64(payload, "exp") {
        Some(v) => { exp = v },
        None => { return ses_verify_err("invalid_payload") },
    }
    let claims = SessionClaims { sid: sid, sub: sub, iss: iss, aud: aud, iat_ms: iat, exp_ms: exp }
    let cerr = ses_claims_error(claims, p)
    if str_len(cerr) > 0 {
        return ses_verify_err(cerr)
    }
    if now_ms > ses_exp_plus_skew(exp, p.clock_skew_ms) {
        return ses_verify_err("session_expired")
    }
    if iat > ses_now_plus_skew(now_ms, p.clock_skew_ms) {
        return ses_verify_err("session_not_yet_valid")
    }
    return SessionVerifyResult { ok: true, claims: claims, error: "" }
}

// Generates a 256-bit session ID as 64 lowercase hex characters using the
// runtime CSPRNG. Requires `Crypto.Rng`.
pub fn session_generate_id() -> str
    uses [Crypto.Rng]
{
    let raw: bytes[32] = csprng_bytes()
    return crypto_bytes_to_hex(raw)
}

// Returns true when the session expires within `refresh_before_ms` or is
// already expired. Negative `refresh_before_ms` disables proactive refresh.
pub fn session_needs_refresh(c: SessionClaims, now_ms: i64, refresh_before_ms: i64) -> bool
    uses []
{
    if refresh_before_ms < 0 {
        return false
    }
    if now_ms >= c.exp_ms {
        return true
    }
    return c.exp_ms - now_ms <= refresh_before_ms
}

// Rotates a still-valid session into a fresh token with a new `iat_ms` and
// `exp_ms = now_ms + ttl_ms`, preserving sid/sub/iss/aud. Rejects expired
// sessions (beyond policy clock skew) and TTLs outside the policy.
pub fn session_rotate(c: SessionClaims, key: secret[str], p: SessionPolicy, now_ms: i64, ttl_ms: i64) -> SessionSignResult
    uses []
{
    let perr = ses_policy_error(p)
    if str_len(perr) > 0 {
        return ses_sign_err(perr)
    }
    let cerr = ses_claims_error(c, p)
    if str_len(cerr) > 0 {
        return ses_sign_err(cerr)
    }
    if ttl_ms <= 0 || ttl_ms > p.max_ttl_ms {
        return ses_sign_err("invalid_ttl")
    }
    if now_ms <= 0 {
        return ses_sign_err("invalid_temporal_claims")
    }
    if now_ms > ses_exp_plus_skew(c.exp_ms, p.clock_skew_ms) {
        return ses_sign_err("session_expired")
    }
    if now_ms > 9223372036854775807 - ttl_ms {
        return ses_sign_err("invalid_temporal_claims")
    }
    let next = SessionClaims {
        sid: c.sid,
        sub: c.sub,
        iss: c.iss,
        aud: c.aud,
        iat_ms: now_ms,
        exp_ms: now_ms + ttl_ms,
    }
    return session_sign(next, key, p)
}

fn ses_valid_cookie_name(name: str) -> bool
    uses []
{
    let n = str_len(name)
    if n < 8 || n > 64 {
        return false
    }
    if !str_starts_with(name, "__Host-") {
        return false
    }
    return ses_all_chars_in(str_slice(name, 7, n), "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_-")
}

fn ses_valid_cookie_value(v: str) -> bool
    uses []
{
    let n = str_len(v)
    if n < 1 || n > 4096 {
        return false
    }
    return ses_all_chars_in(v, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._~-")
}

// Builds a hardened `Set-Cookie` header for a session token. The cookie name
// must use the `__Host-` prefix and the header always sets `Path=/`, `Secure`,
// `HttpOnly`, and `SameSite=Lax` with no Domain attribute.
pub fn session_set_cookie(name: str, token: str, max_age_secs: i64) -> SessionCookieResult
    uses []
{
    if !ses_valid_cookie_name(name) {
        return ses_cookie_err("invalid_cookie_name")
    }
    if !ses_valid_cookie_value(token) {
        return ses_cookie_err("invalid_cookie_value")
    }
    if max_age_secs < 0 || max_age_secs > 31536000 {
        return ses_cookie_err("invalid_max_age")
    }
    let header = str_concat(
        str_concat(str_concat(str_concat(name, "="), token), "; Path=/; Max-Age="),
        str_concat(str_concat(i64_to_str(max_age_secs), "; HttpOnly; Secure; SameSite=Lax"), ""),
    )
    return SessionCookieResult { ok: true, header: header, error: "" }
}

// Builds a `Set-Cookie` header that clears the session cookie.
pub fn session_clear_cookie(name: str) -> SessionCookieResult
    uses []
{
    if !ses_valid_cookie_name(name) {
        return ses_cookie_err("invalid_cookie_name")
    }
    let header = str_concat(name, "=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax")
    return SessionCookieResult { ok: true, header: header, error: "" }
}

fn ses_trim_ows(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut a = 0
    while a < n {
        let ch = str_slice(s, a, a + 1)
        if !str_eq(ch, " ") && !str_eq(ch, "\t") {
            break
        }
        a = a + 1
    }
    let mut b = n
    while b > a {
        let ch = str_slice(s, b - 1, b)
        if !str_eq(ch, " ") && !str_eq(ch, "\t") {
            break
        }
        b = b - 1
    }
    return str_slice(s, a, b)
}

// Extracts a session cookie value from a `Cookie` request header.
// Fails closed on CR/LF/tab, malformed pairs, quoted values, or invalid chars.
pub fn session_cookie_value(cookie_header: str, name: str) -> opt[str]
    uses []
{
    if !ses_valid_cookie_name(name) || ses_has_bad(cookie_header) {
        return None
    }
    let parts = str_split(cookie_header, ";")
    let mut i = 0
    while i < parts.len() {
        let part = ses_trim_ows(parts[i])
        let mut eq: i64 = -1
        let mut j = 0
        while j < str_len(part) {
            if str_eq(str_slice(part, j, j + 1), "=") {
                eq = j
                break
            }
            j = j + 1
        }
        if eq > 0 {
            let key = ses_trim_ows(str_slice(part, 0, eq))
            let val = ses_trim_ows(str_slice(part, eq + 1, str_len(part)))
            if str_eq(key, name) {
                if ses_valid_cookie_value(val) {
                    return Some(val)
                }
                return None
            }
        }
        i = i + 1
    }
    return None
}
