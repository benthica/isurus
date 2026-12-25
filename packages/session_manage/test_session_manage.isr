mod test_session_manage

import lib

fn key_material() -> secret[str] {
    return secret("test-session-hmac-key-0123456789abcdef0123456789abcdef")
}

fn opt_str_eq(o: opt[str], expected: str) -> bool {
    match o {
        Some(v) => { return str_eq(v, expected) },
        None => { return false },
    }
    return false
}

fn opt_none(o: opt[str]) -> bool {
    match o {
        Some(_) => { return false },
        None => { return true },
    }
    return true
}

pub fn test_policy_and_claims_validation() -> bool {
    let p = session_policy_new("vault", "api", 60000, 5000, 1024)
    let good = session_claims_new("sid-12345678", "user-42", "vault", "api", 1000, 61000)
    let v_ok = validate_session_claims(good, p)
    let wrong_iss = validate_session_claims(session_claims_new("sid-12345678", "user-42", "other", "api", 1000, 61000), p)
    let wrong_aud = validate_session_claims(session_claims_new("sid-12345678", "user-42", "vault", "web", 1000, 61000), p)
    let short_sid = validate_session_claims(session_claims_new("short", "user-42", "vault", "api", 1000, 61000), p)
    let empty_sub = validate_session_claims(session_claims_new("sid-12345678", "", "vault", "api", 1000, 61000), p)
    let bad_ttl = validate_session_claims(session_claims_new("sid-12345678", "user-42", "vault", "api", 5000, 5000), p)
    let too_long = validate_session_claims(session_claims_new("sid-12345678", "user-42", "vault", "api", 1000, 62001), p)
    let bad_policy = validate_session_claims(good, session_policy_new("vault", "api", 0, 0, 1024))
    let bad_skew = validate_session_claims(good, session_policy_new("vault", "api", 60000, 60001, 1024))
    let bad_len = validate_session_claims(good, session_policy_new("vault", "api", 60000, 0, 64))
    let bad_chars = validate_session_claims(session_claims_new("sid-12345678", "user\r\n", "vault", "api", 1000, 61000), p)
    return v_ok.ok
        && !wrong_iss.ok && str_eq(wrong_iss.error, "invalid_issuer")
        && !wrong_aud.ok && str_eq(wrong_aud.error, "invalid_audience")
        && !short_sid.ok && str_eq(short_sid.error, "invalid_session_id")
        && !empty_sub.ok && str_eq(empty_sub.error, "invalid_subject")
        && !bad_ttl.ok && str_eq(bad_ttl.error, "invalid_ttl")
        && !too_long.ok && str_eq(too_long.error, "ttl_exceeds_policy")
        && !bad_policy.ok && str_eq(bad_policy.error, "invalid_policy_ttl")
        && !bad_skew.ok && str_eq(bad_skew.error, "invalid_policy_skew")
        && !bad_len.ok && str_eq(bad_len.error, "invalid_policy_token_len")
        && !bad_chars.ok && str_eq(bad_chars.error, "invalid_claim_characters")
}

pub fn test_sign_verify_roundtrip_and_tamper() -> bool {
    let key = key_material()
    let p = session_policy_new("vault", "api", 60000, 5000, 1024)
    let claims = session_claims_new("sid-12345678", "user-42", "vault", "api", 10000, 70000)
    let sgn = session_sign(claims, key, p)
    let verified = session_verify(sgn.token, key, p, 20000)
    let wrong_key = session_verify(sgn.token, secret("another-key-0123456789abcdef0123456789abcdef"), p, 20000)
    let parts = str_split(sgn.token, ".")
    let mut tampered = sgn.token
    if parts.len() == 3 {
        let last = str_slice(parts[2], str_len(parts[2]) - 1, str_len(parts[2]))
        let replacement = "A"
        if str_eq(last, "A") {
            tampered = str_concat(str_slice(sgn.token, 0, str_len(sgn.token) - 1), "B")
        } else {
            tampered = str_concat(str_slice(sgn.token, 0, str_len(sgn.token) - 1), replacement)
        }
    }
    let tampered_res = session_verify(tampered, key, p, 20000)
    let malformed = session_verify("not-a-token", key, p, 20000)
    let bad_version = session_verify(str_concat("v2", str_slice(sgn.token, 2, str_len(sgn.token))), key, p, 20000)
    let bad_key_shape = session_verify(str_concat(sgn.token, "\r\n"), key, p, 20000)
    return sgn.ok
        && str_starts_with(sgn.token, "v1.")
        && parts.len() == 3
        && verified.ok
        && str_eq(verified.claims.sid, "sid-12345678")
        && str_eq(verified.claims.sub, "user-42")
        && str_eq(verified.claims.iss, "vault")
        && str_eq(verified.claims.aud, "api")
        && verified.claims.iat_ms == 10000
        && verified.claims.exp_ms == 70000
        && !wrong_key.ok && str_eq(wrong_key.error, "invalid_signature")
        && !tampered_res.ok && str_eq(tampered_res.error, "invalid_signature")
        && !malformed.ok && str_eq(malformed.error, "malformed_token")
        && !bad_version.ok && str_eq(bad_version.error, "unsupported_version")
        && !bad_key_shape.ok && str_eq(bad_key_shape.error, "malformed_token")
}

pub fn test_expiry_and_clock_skew() -> bool {
    let key = key_material()
    let p = session_policy_new("vault", "api", 60000, 5000, 1024)
    let claims = session_claims_new("sid-12345678", "user-42", "vault", "api", 10000, 70000)
    let sgn = session_sign(claims, key, p)
    let at_exp = session_verify(sgn.token, key, p, 70000)
    let in_skew = session_verify(sgn.token, key, p, 75000)
    let expired = session_verify(sgn.token, key, p, 75001)
    let early_skew = session_verify(sgn.token, key, p, 5000)
    let too_early = session_verify(sgn.token, key, p, 4999)
    return sgn.ok
        && at_exp.ok
        && in_skew.ok
        && !expired.ok && str_eq(expired.error, "session_expired")
        && early_skew.ok
        && !too_early.ok && str_eq(too_early.error, "session_not_yet_valid")
}

pub fn test_sign_rejects_invalid_policy_and_claims() -> bool {
    let key = key_material()
    let p = session_policy_new("vault", "api", 60000, 5000, 1024)
    let good = session_claims_new("sid-12345678", "user-42", "vault", "api", 10000, 70000)
    let wrong_iss = session_sign(session_claims_new("sid-12345678", "user-42", "other", "api", 10000, 70000), key, p)
    let too_long = session_sign(session_claims_new("sid-12345678", "user-42", "vault", "api", 10000, 90000), key, p)
    let bad_sid = session_sign(session_claims_new("short", "user-42", "vault", "api", 10000, 70000), key, p)
    let bad_policy = session_sign(good, key, session_policy_new("vault", "api", 0, 0, 1024))
    let tiny = session_policy_new("vault", "api", 60000, 5000, 128)
    let long_sid = session_claims_new("sid-12345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789", "user-42", "vault", "api", 10000, 70000)
    let too_big = session_sign(long_sid, key, tiny)
    let bad_sub = session_sign(session_claims_new("sid-12345678", "user\nname", "vault", "api", 10000, 70000), key, p)
    return !wrong_iss.ok && str_eq(wrong_iss.error, "invalid_issuer")
        && !too_long.ok && str_eq(too_long.error, "ttl_exceeds_policy")
        && !bad_sid.ok && str_eq(bad_sid.error, "invalid_session_id")
        && !bad_policy.ok && str_eq(bad_policy.error, "invalid_policy_ttl")
        && !too_big.ok && str_eq(too_big.error, "token_too_long")
        && !bad_sub.ok && str_eq(bad_sub.error, "invalid_claim_characters")
}

pub fn test_rotate_and_refresh() -> bool {
    let key = key_material()
    let p = session_policy_new("vault", "api", 60000, 5000, 1024)
    let claims = session_claims_new("sid-12345678", "user-42", "vault", "api", 10000, 70000)
    let needs_soon = session_needs_refresh(claims, 10000, 60000)
    let not_yet = session_needs_refresh(claims, 10000, 59999)
    let expired = session_needs_refresh(claims, 70000, 100)
    let disabled = session_needs_refresh(claims, 70000, -1)
    let rotated = session_rotate(claims, key, p, 30000, 20000)
    let verified = session_verify(rotated.token, key, p, 35000)
    let after_expiry = session_rotate(claims, key, p, 80000, 20000)
    let bad_ttl = session_rotate(claims, key, p, 30000, 60001)
    return needs_soon
        && !not_yet
        && expired
        && !disabled
        && rotated.ok
        && verified.ok
        && str_eq(verified.claims.sid, "sid-12345678")
        && str_eq(verified.claims.sub, "user-42")
        && verified.claims.iat_ms == 30000
        && verified.claims.exp_ms == 50000
        && !after_expiry.ok && str_eq(after_expiry.error, "session_expired")
        && !bad_ttl.ok && str_eq(bad_ttl.error, "invalid_ttl")
}

pub fn test_cookie_headers_and_extraction() -> bool {
    let token = "v1.eyJhIjoxfQ.sig-ABC_123"
    let cookie = session_set_cookie("__Host-sid", token, 3600)
    let expected = "__Host-sid=v1.eyJhIjoxfQ.sig-ABC_123; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Lax"
    let bad_name = session_set_cookie("sid", token, 3600)
    let bad_space = session_set_cookie("__Host-bad name", token, 3600)
    let bad_value = session_set_cookie("__Host-sid", "bad\r\nvalue", 3600)
    let bad_quote = session_set_cookie("__Host-sid", "\"quoted\"", 3600)
    let bad_age = session_set_cookie("__Host-sid", token, -1)
    let too_long_age = session_set_cookie("__Host-sid", token, 31536001)
    let cleared = session_clear_cookie("__Host-sid")
    let extracted = session_cookie_value("a=1; __Host-sid=v1.eyJhIjoxfQ.sig-ABC_123; b=2", "__Host-sid")
    let spaced = session_cookie_value(" __Host-sid = v1.token.sig ", "__Host-sid")
    let missing = session_cookie_value("a=1; other=2", "__Host-sid")
    let crlf = session_cookie_value("__Host-sid=abc\r\nX: y", "__Host-sid")
    let quoted = session_cookie_value("__Host-sid=\"abc\"", "__Host-sid")
    let empty = session_cookie_value("__Host-sid=", "__Host-sid")
    return cookie.ok
        && str_eq(cookie.header, expected)
        && !bad_name.ok && str_eq(bad_name.error, "invalid_cookie_name")
        && !bad_space.ok && str_eq(bad_space.error, "invalid_cookie_name")
        && !bad_value.ok && str_eq(bad_value.error, "invalid_cookie_value")
        && !bad_quote.ok && str_eq(bad_quote.error, "invalid_cookie_value")
        && !bad_age.ok && str_eq(bad_age.error, "invalid_max_age")
        && !too_long_age.ok && str_eq(too_long_age.error, "invalid_max_age")
        && cleared.ok
        && str_eq(cleared.header, "__Host-sid=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax")
        && opt_str_eq(extracted, "v1.eyJhIjoxfQ.sig-ABC_123")
        && opt_str_eq(spaced, "v1.token.sig")
        && opt_none(missing)
        && opt_none(crlf)
        && opt_none(quoted)
        && opt_none(empty)
}

pub fn test_generate_session_id() -> bool
    uses [Crypto.Rng]
{
    let id1 = session_generate_id()
    let id2 = session_generate_id()
    let allowed = "0123456789abcdef"
    let mut hex_ok = true
    let mut i = 0
    while i < str_len(id1) {
        if str_len(str_slice(id1, i, i + 1)) != 1 || !str_contains(allowed, str_slice(id1, i, i + 1)) {
            hex_ok = false
        }
        i = i + 1
    }
    return str_len(id1) == 64
        && hex_ok
        && !str_eq(id1, id2)
}
