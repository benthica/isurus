mod http_guard

pub struct RateWindow {
    max_requests: i64,
    window_ms: i64,
    window_start_ms: i64,
    count: i64,
    initialized: bool,
}

pub struct RateDecision {
    window: RateWindow,
    allowed: bool,
}

// Strictly extracts a Bearer token from an Authorization header value.
// Requires exact "Bearer " prefix (case-sensitive) and rejects empty tokens
// or tokens containing ASCII whitespace (space, tab, CR, LF).
pub fn extract_bearer_token(auth_header: str) -> opt[str] {
    let prefix = "Bearer "
    if !str_starts_with(auth_header, prefix) {
        return None
    }
    let total_len = str_len(auth_header)
    let prefix_len = 7
    if total_len <= prefix_len {
        return None
    }
    let token = str_slice(auth_header, prefix_len, total_len)
    if str_len(token) == 0 {
        return None
    }
    if str_contains(token, " ")
        || str_contains(token, "\t")
        || str_contains(token, "\r")
        || str_contains(token, "\n") {
        return None
    }
    return Some(token)
}

// Compares two tokens using Isurus's runtime constant-time string helper
// (`ct_eq`, backed by `isurus_ct_eq_str` in `runtime/isurus_rt.h`), which
// XORs lengths and folds byte differences over `max(len(expected), len(provided))`
// into a volatile accumulator without early exit on byte mismatch.
// Rejects an empty expected secret so an unconfigured secret cannot match "".
pub fn token_matches(expected: str, provided: str) -> bool {
    let same = ct_eq(expected, provided)
    if str_len(expected) == 0 {
        return false
    }
    return same
}

// Creates a new fixed-window rate limiter state.
// Non-positive `max_requests` yields a deny-all limiter (clamped to 0).
// Non-positive `window_ms` yields a closed limiter (clamped to 0).
pub fn rate_window_new(max_requests: i64, window_ms: i64) -> RateWindow {
    let mut safe_max = max_requests
    if safe_max < 0 {
        safe_max = 0
    }
    let mut safe_window = window_ms
    if safe_window < 0 {
        safe_window = 0
    }
    return RateWindow {
        max_requests: safe_max,
        window_ms: safe_window,
        window_start_ms: 0,
        count: 0,
        initialized: false,
    }
}

fn is_window_expired(window_start_ms: i64, window_ms: i64, now_ms: i64) -> bool {
    if window_ms <= 0 {
        return false
    }
    if now_ms < window_start_ms {
        // Clock moved backwards: stay fail-closed in the current window.
        return false
    }
    // Overflow-safe check for (now_ms - window_start_ms) >= window_ms.
    if window_start_ms < 0 && now_ms >= 0 {
        // window_ms > 0 and window_start_ms < 0, so (window_ms + window_start_ms) cannot overflow.
        return now_ms >= (window_ms + window_start_ms)
    }
    // Same sign and now_ms >= window_start_ms, so subtraction cannot overflow i64.
    return (now_ms - window_start_ms) >= window_ms
}

// Evaluates whether a request at `now_ms` is allowed under the fixed window,
// returning the updated RateWindow state and an `allowed` flag.
pub fn rate_window_allow(w: RateWindow, now_ms: i64) -> RateDecision {
    if w.max_requests <= 0 || w.window_ms <= 0 {
        return RateDecision { window: w, allowed: false }
    }
    if !w.initialized || is_window_expired(w.window_start_ms, w.window_ms, now_ms) {
        let next = RateWindow {
            max_requests: w.max_requests,
            window_ms: w.window_ms,
            window_start_ms: now_ms,
            count: 1,
            initialized: true,
        }
        return RateDecision { window: next, allowed: true }
    }
    if w.count < w.max_requests {
        // Safe increment: w.count < w.max_requests <= INT64_MAX.
        let next = RateWindow {
            max_requests: w.max_requests,
            window_ms: w.window_ms,
            window_start_ms: w.window_start_ms,
            count: w.count + 1,
            initialized: true,
        }
        return RateDecision { window: next, allowed: true }
    }
    return RateDecision { window: w, allowed: false }
}

fn char_eq_ci(ch: str, lower: str, upper: str) -> bool {
    return str_eq(ch, lower) || str_eq(ch, upper)
}

fn is_application_json_media_type(media: str) -> bool {
    if str_len(media) != 16 {
        return false
    }
    return char_eq_ci(str_slice(media, 0, 1), "a", "A")
        && char_eq_ci(str_slice(media, 1, 2), "p", "P")
        && char_eq_ci(str_slice(media, 2, 3), "p", "P")
        && char_eq_ci(str_slice(media, 3, 4), "l", "L")
        && char_eq_ci(str_slice(media, 4, 5), "i", "I")
        && char_eq_ci(str_slice(media, 5, 6), "c", "C")
        && char_eq_ci(str_slice(media, 6, 7), "a", "A")
        && char_eq_ci(str_slice(media, 7, 8), "t", "T")
        && char_eq_ci(str_slice(media, 8, 9), "i", "I")
        && char_eq_ci(str_slice(media, 9, 10), "o", "O")
        && char_eq_ci(str_slice(media, 10, 11), "n", "N")
        && str_eq(str_slice(media, 11, 12), "/")
        && char_eq_ci(str_slice(media, 12, 13), "j", "J")
        && char_eq_ci(str_slice(media, 13, 14), "s", "S")
        && char_eq_ci(str_slice(media, 14, 15), "o", "O")
        && char_eq_ci(str_slice(media, 15, 16), "n", "N")
}

// Validates that a Content-Type header represents `application/json`
// (ASCII case-insensitive media type, allowing optional `; parameters` such as
// `; charset=utf-8` and surrounding whitespace).
pub fn is_valid_content_type_json(header_val: str) -> bool {
    let trimmed = str_trim(header_val)
    if str_len(trimmed) == 0 {
        return false
    }
    let parts = str_split(trimmed, ";")
    if parts.len() == 0 {
        return false
    }
    let media = str_trim(parts[0])
    return is_application_json_media_type(media)
}

// ---- JWT (JWS compact) signature verification (Phase B #7) ----

fn jwt_header_alg(header_seg: str) -> opt[str] {
    match base64url_decode(header_seg) {
        Some(hdr) => return json_get_str(hdr, "alg"),
        None => return None,
    }
}

// Returns the payload segment of a 3-segment compact JWS, or None when the
// token is malformed, the header `alg` does not match, or the signature fails.
fn jwt_verified_payload(token: str, expected_alg: str, sig_ok: bool) -> opt[str] {
    let parts = str_split(token, ".")
    if parts.len() != 3 {
        return None
    }
    if str_len(parts[0]) == 0 || str_len(parts[1]) == 0 || str_len(parts[2]) == 0 {
        return None
    }
    match jwt_header_alg(parts[0]) {
        Some(alg) => {
            if !str_eq(alg, expected_alg) {
                return None
            }
        }
        None => { return None }
    }
    if !sig_ok {
        return None
    }
    return Some(parts[1])
}

// Verifies a compact JWS signed with HMAC-SHA256 (`alg: HS256`) and returns
// its payload segment (still base64url-encoded) on success.
pub fn verify_jwt_hs256(token: str, key: secret[str]) -> opt[str] {
    let parts = str_split(token, ".")
    if parts.len() != 3 {
        return None
    }
    let signing_input = str_concat(str_concat(parts[0], "."), parts[1])
    let ok = hmac_sha256_verify_b64url(key, signing_input, parts[2])
    return jwt_verified_payload(token, "HS256", ok)
}

// Verifies a compact JWS signed with Ed25519 (`alg: EdDSA`) and returns its
// payload segment on success. `pk_b64url` is the 32-byte public key.
pub fn verify_jwt_ed25519(token: str, pk_b64url: str) -> opt[str] {
    let parts = str_split(token, ".")
    if parts.len() != 3 {
        return None
    }
    let signing_input = str_concat(str_concat(parts[0], "."), parts[1])
    let ok = ed25519_verify_b64url(pk_b64url, signing_input, parts[2])
    return jwt_verified_payload(token, "EdDSA", ok)
}

// Bearer-header convenience wrappers: extract the token, then verify it.
pub fn verify_bearer_jwt_hs256(auth_header: str, key: secret[str]) -> opt[str] {
    match extract_bearer_token(auth_header) {
        Some(token) => return verify_jwt_hs256(token, key),
        None => return None,
    }
}

pub fn verify_bearer_jwt_ed25519(auth_header: str, pk_b64url: str) -> opt[str] {
    match extract_bearer_token(auth_header) {
        Some(token) => return verify_jwt_ed25519(token, pk_b64url),
        None => return None,
    }
}
