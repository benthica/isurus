mod test_http_guard

import lib

pub fn test_extract_bearer_token_valid() -> bool {
    match extract_bearer_token("Bearer abc.def.ghi") {
        Some(tok) => {
            return str_eq(tok, "abc.def.ghi")
        }
        None => {
            return false
        }
    }
}

pub fn test_extract_bearer_token_rejects_invalid() -> bool {
    let mut ok = true
    match extract_bearer_token("") {
        Some(_) => { ok = false }
        None => {}
    }
    match extract_bearer_token("Bearer ") {
        Some(_) => { ok = false }
        None => {}
    }
    match extract_bearer_token("Bearer   ") {
        Some(_) => { ok = false }
        None => {}
    }
    match extract_bearer_token("bearer abc") {
        Some(_) => { ok = false }
        None => {}
    }
    match extract_bearer_token("Basic dXNlcjpwYXNz") {
        Some(_) => { ok = false }
        None => {}
    }
    match extract_bearer_token(" Bearer abc") {
        Some(_) => { ok = false }
        None => {}
    }
    match extract_bearer_token("Bearer  abc") {
        Some(_) => { ok = false }
        None => {}
    }
    match extract_bearer_token("Bearer abc def") {
        Some(_) => { ok = false }
        None => {}
    }
    match extract_bearer_token("Bearer abc\tdef") {
        Some(_) => { ok = false }
        None => {}
    }
    match extract_bearer_token("Bearer abc\r\n") {
        Some(_) => { ok = false }
        None => {}
    }
    return ok
}

pub fn test_token_matches() -> bool {
    return token_matches("secret-token-123", "secret-token-123")
        && !token_matches("secret-token-123", "secret-token-124")
        && !token_matches("secret-token-123", "secret-token-12")
        && !token_matches("secret-token-123", "secret-token-1234")
        && !token_matches("secret-token-123", "")
        && !token_matches("", "")
        && !token_matches("", "abc")
}

pub fn test_rate_window_allow_deny_reset() -> bool {
    let w0 = rate_window_new(2, 1000)

    let d1 = rate_window_allow(w0, 5000)
    let d2 = rate_window_allow(d1.window, 5200)
    let d3 = rate_window_allow(d2.window, 5999)
    // Exact boundary at 5000 + 1000 = 6000 resets the window.
    let d4 = rate_window_allow(d3.window, 6000)
    let d5 = rate_window_allow(d4.window, 6500)
    let d6 = rate_window_allow(d5.window, 6999)

    return d1.allowed
        && d1.window.count == 1
        && d2.allowed
        && d2.window.count == 2
        && !d3.allowed
        && d3.window.count == 2
        && d4.allowed
        && d4.window.count == 1
        && d4.window.window_start_ms == 6000
        && d5.allowed
        && d5.window.count == 2
        && !d6.allowed
}

pub fn test_rate_window_clock_skew_and_overflow_safety() -> bool {
    let w0 = rate_window_new(1, 1000)
    let d1 = rate_window_allow(w0, 9223372036854775800)
    // Near INT64_MAX: must not overflow when checking expiration.
    let d2 = rate_window_allow(d1.window, 9223372036854775807)
    // Clock moved backwards: stay fail-closed.
    let d3 = rate_window_allow(d1.window, 100)

    // Cross-sign timestamps (negative start, positive now) must expire safely without overflow.
    let wn0 = rate_window_new(1, 1000)
    let dn1 = rate_window_allow(wn0, -500)
    let dn2 = rate_window_allow(dn1.window, 499)
    let dn3 = rate_window_allow(dn1.window, 500)

    // Invalid config fails closed.
    let wz = rate_window_new(0, 1000)
    let dz = rate_window_allow(wz, 1000)
    let ww = rate_window_new(5, 0)
    let dw = rate_window_allow(ww, 1000)

    return d1.allowed
        && !d2.allowed
        && !d3.allowed
        && dn1.allowed
        && !dn2.allowed
        && dn3.allowed
        && !dz.allowed
        && !dw.allowed
}

pub fn test_is_valid_content_type_json() -> bool {
    return is_valid_content_type_json("application/json")
        && is_valid_content_type_json("  application/json  ")
        && is_valid_content_type_json("application/json; charset=utf-8")
        && is_valid_content_type_json("APPLICATION/JSON;charset=UTF-8")
        && is_valid_content_type_json("Application/Json ; charset=\"utf-8\"")
        && !is_valid_content_type_json("")
        && !is_valid_content_type_json("   ")
        && !is_valid_content_type_json("text/plain")
        && !is_valid_content_type_json("text/html; charset=utf-8")
        && !is_valid_content_type_json("application/json-patch+json")
        && !is_valid_content_type_json("application/ld+json")
        && !is_valid_content_type_json("application/x-www-form-urlencoded")
}

pub fn test_verify_jwt_hs256() -> bool {
    let key = secret("0123456789abcdef0123456789abcdef")
    let h = base64url_encode("{\"alg\":\"HS256\",\"typ\":\"JWT\"}")
    let p = base64url_encode("{\"sub\":\"1\"}")
    let si = str_concat(str_concat(h, "."), p)
    let sig = hmac_sha256_b64url(key, si)
    let token = str_concat(str_concat(si, "."), sig)

    match verify_jwt_hs256(token, key) {
        Some(payload) => {
            if !str_eq(payload, p) { return false }
        }
        None => { return false }
    }
    // Wrong key must fail.
    match verify_jwt_hs256(token, secret("ffffffffffffffffffffffffffffffff")) {
        Some(_) => { return false }
        None => {}
    }
    // Tampered payload must fail.
    let bad = str_concat(str_concat(h, "."), base64url_encode("{\"sub\":\"2\"}"))
    let bad_token = str_concat(str_concat(bad, "."), sig)
    match verify_jwt_hs256(bad_token, key) {
        Some(_) => { return false }
        None => {}
    }
    // alg: none downgrade must fail even with a valid HMAC.
    let hn = base64url_encode("{\"alg\":\"none\"}")
    let sin = str_concat(str_concat(hn, "."), p)
    let sign = hmac_sha256_b64url(key, sin)
    let tn = str_concat(str_concat(sin, "."), sign)
    match verify_jwt_hs256(tn, key) {
        Some(_) => { return false }
        None => {}
    }
    // Bearer wrapper.
    let bearer = str_concat("Bearer ", token)
    match verify_bearer_jwt_hs256(bearer, key) {
        Some(payload) => { return str_eq(payload, p) }
        None => { return false }
    }
}

pub fn test_verify_jwt_ed25519_rejects_bad_key() -> bool {
    // alg is EdDSA, signature is too short: must fail closed, not trap.
    match verify_jwt_ed25519("eyJhbGciOiJFZERTQSJ9.e30.AAAA", "not-a-key") {
        Some(_) => { return false }
        None => {}
    }
    match verify_bearer_jwt_ed25519("Basic dXNlcjpwYXNz", "not-a-key") {
        Some(_) => { return false }
        None => {}
    }
    return true
}
