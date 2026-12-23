mod csrf_policy

// Strict zero-capability CSRF protection policy for Isurus.
// Implements:
// - Safe method exemptions (GET, HEAD, OPTIONS)
// - Sec-Fetch-Site enforcement (same-origin allowed; cross-site/same-site/none denied)
// - Exact Origin / Referer scheme+host+port matching
// - Constant-time double-submit token comparison with min/max length & charset checks
// - Fail-closed CRLF injection rejection across policy and request inputs

pub struct CsrfPolicy {
    expected_origin: str,
    min_token_len: i64,
    max_token_len: i64,
    require_sec_fetch_site: bool,
    allow_referer_fallback: bool,
    require_token: bool,
}

pub struct CsrfDecision {
    allowed: bool,
    status: i64,
    reason: str,
    method_safe: bool,
    origin_source: str,
    token_checked: bool,
}

// Constructs a CsrfPolicy with explicit settings.
pub fn csrf_policy_new(
    expected_origin: str,
    min_token_len: i64,
    max_token_len: i64,
    require_sec_fetch_site: bool,
    allow_referer_fallback: bool,
    require_token: bool,
) -> CsrfPolicy
    uses []
{
    return CsrfPolicy {
        expected_origin: expected_origin,
        min_token_len: min_token_len,
        max_token_len: max_token_len,
        require_sec_fetch_site: require_sec_fetch_site,
        allow_referer_fallback: allow_referer_fallback,
        require_token: require_token,
    }
}

// Constructs a strict default CsrfPolicy:
// - 32..256 char double-submit token
// - Sec-Fetch-Site optional when absent (still strictly enforced when present)
// - Referer fallback enabled when Origin is absent
// - Double-submit token required on state-changing requests
pub fn csrf_policy_default(expected_origin: str) -> CsrfPolicy
    uses []
{
    return CsrfPolicy {
        expected_origin: expected_origin,
        min_token_len: 32,
        max_token_len: 256,
        require_sec_fetch_site: false,
        allow_referer_fallback: true,
        require_token: true,
    }
}

fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// Returns true when `s` is non-empty and free of CR, LF, space, and tab.
pub fn is_safe_token(s: str) -> bool
    uses []
{
    if str_len(s) == 0 {
        return false
    }
    if str_contains(s, "\r")
        || str_contains(s, "\n")
        || str_contains(s, " ")
        || str_contains(s, "\t") {
        return false
    }
    return true
}

fn ascii_char_lower(ch: str) -> str
    uses []
{
    if str_eq(ch, "A") { return "a" }
    if str_eq(ch, "B") { return "b" }
    if str_eq(ch, "C") { return "c" }
    if str_eq(ch, "D") { return "d" }
    if str_eq(ch, "E") { return "e" }
    if str_eq(ch, "F") { return "f" }
    if str_eq(ch, "G") { return "g" }
    if str_eq(ch, "H") { return "h" }
    if str_eq(ch, "I") { return "i" }
    if str_eq(ch, "J") { return "j" }
    if str_eq(ch, "K") { return "k" }
    if str_eq(ch, "L") { return "l" }
    if str_eq(ch, "M") { return "m" }
    if str_eq(ch, "N") { return "n" }
    if str_eq(ch, "O") { return "o" }
    if str_eq(ch, "P") { return "p" }
    if str_eq(ch, "Q") { return "q" }
    if str_eq(ch, "R") { return "r" }
    if str_eq(ch, "S") { return "s" }
    if str_eq(ch, "T") { return "t" }
    if str_eq(ch, "U") { return "u" }
    if str_eq(ch, "V") { return "v" }
    if str_eq(ch, "W") { return "w" }
    if str_eq(ch, "X") { return "x" }
    if str_eq(ch, "Y") { return "y" }
    if str_eq(ch, "Z") { return "z" }
    return ch
}

fn ascii_lower(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut out = ""
    let mut i = 0
    while i < n {
        out = str_concat(out, ascii_char_lower(str_slice(s, i, i + 1)))
        i = i + 1
    }
    return out
}

fn str_eq_ascii_ci(a: str, b: str) -> bool
    uses []
{
    let la = str_len(a)
    let lb = str_len(b)
    if la != lb {
        return false
    }
    let mut i = 0
    while i < la {
        let ca = ascii_char_lower(str_slice(a, i, i + 1))
        let cb = ascii_char_lower(str_slice(b, i, i + 1))
        if !str_eq(ca, cb) {
            return false
        }
        i = i + 1
    }
    return true
}

fn is_ascii_digit(ch: str) -> bool
    uses []
{
    if str_eq(ch, "0") { return true }
    if str_eq(ch, "1") { return true }
    if str_eq(ch, "2") { return true }
    if str_eq(ch, "3") { return true }
    if str_eq(ch, "4") { return true }
    if str_eq(ch, "5") { return true }
    if str_eq(ch, "6") { return true }
    if str_eq(ch, "7") { return true }
    if str_eq(ch, "8") { return true }
    if str_eq(ch, "9") { return true }
    return false
}

fn digit_value(ch: str) -> i64
    uses []
{
    if str_eq(ch, "0") { return 0 }
    if str_eq(ch, "1") { return 1 }
    if str_eq(ch, "2") { return 2 }
    if str_eq(ch, "3") { return 3 }
    if str_eq(ch, "4") { return 4 }
    if str_eq(ch, "5") { return 5 }
    if str_eq(ch, "6") { return 6 }
    if str_eq(ch, "7") { return 7 }
    if str_eq(ch, "8") { return 8 }
    if str_eq(ch, "9") { return 9 }
    return -1
}

fn is_ascii_alpha(ch: str) -> bool
    uses []
{
    let c = ascii_char_lower(ch)
    if str_eq(c, "a") { return true }
    if str_eq(c, "b") { return true }
    if str_eq(c, "c") { return true }
    if str_eq(c, "d") { return true }
    if str_eq(c, "e") { return true }
    if str_eq(c, "f") { return true }
    if str_eq(c, "g") { return true }
    if str_eq(c, "h") { return true }
    if str_eq(c, "i") { return true }
    if str_eq(c, "j") { return true }
    if str_eq(c, "k") { return true }
    if str_eq(c, "l") { return true }
    if str_eq(c, "m") { return true }
    if str_eq(c, "n") { return true }
    if str_eq(c, "o") { return true }
    if str_eq(c, "p") { return true }
    if str_eq(c, "q") { return true }
    if str_eq(c, "r") { return true }
    if str_eq(c, "s") { return true }
    if str_eq(c, "t") { return true }
    if str_eq(c, "u") { return true }
    if str_eq(c, "v") { return true }
    if str_eq(c, "w") { return true }
    if str_eq(c, "x") { return true }
    if str_eq(c, "y") { return true }
    if str_eq(c, "z") { return true }
    return false
}

// Allowed CSRF token charset: URL-safe unreserved ASCII [A-Za-z0-9._~-].
pub fn is_valid_token_char(ch: str) -> bool
    uses []
{
    if is_ascii_alpha(ch) || is_ascii_digit(ch) {
        return true
    }
    if str_eq(ch, "-") || str_eq(ch, "_") || str_eq(ch, ".") || str_eq(ch, "~") {
        return true
    }
    return false
}

// Validates a CSRF token for CRLF/whitespace, length bounds, and charset.
pub fn is_valid_csrf_token(token: str, min_len: i64, max_len: i64) -> bool
    uses []
{
    if min_len <= 0 || max_len < min_len {
        return false
    }
    if !is_safe_token(token) {
        return false
    }
    let n = str_len(token)
    if n < min_len || n > max_len {
        return false
    }
    let mut i = 0
    while i < n {
        if !is_valid_token_char(str_slice(token, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

// Constant-time double-submit CSRF token comparison backed by Isurus's built-in
// `ct_eq` intrinsic. Always validates both tokens' length and charset and always
// invokes `ct_eq` before returning so comparison does not short-circuit.
pub fn tokens_match_ct(
    cookie_token: str,
    header_token: str,
    min_len: i64,
    max_len: i64,
) -> bool
    uses []
{
    let cookie_valid = is_valid_csrf_token(cookie_token, min_len, max_len)
    let header_valid = is_valid_csrf_token(header_token, min_len, max_len)
    let same = ct_eq(cookie_token, header_token)
    if !cookie_valid || !header_valid {
        return false
    }
    return same
}

// Returns true for HTTP safe methods exempted from CSRF checks (GET, HEAD, OPTIONS).
// Exact uppercase match; rejects CRLF, whitespace, and lowercase variants.
pub fn is_safe_method(method: str) -> bool
    uses []
{
    if !is_safe_token(method) {
        return false
    }
    return str_eq(method, "GET") || str_eq(method, "HEAD") || str_eq(method, "OPTIONS")
}

fn is_valid_port(port_str: str) -> bool
    uses []
{
    let n = str_len(port_str)
    if n == 0 || n > 5 {
        return false
    }
    let mut acc: i64 = 0
    let mut i = 0
    while i < n {
        let d = digit_value(str_slice(port_str, i, i + 1))
        if d < 0 {
            return false
        }
        acc = (acc * 10) + d
        i = i + 1
    }
    return acc >= 1 && acc <= 65535
}

fn is_valid_host_char(ch: str) -> bool
    uses []
{
    if is_ascii_alpha(ch) || is_ascii_digit(ch) {
        return true
    }
    if str_eq(ch, ".") || str_eq(ch, "-") || str_eq(ch, "[") || str_eq(ch, "]") {
        return true
    }
    return false
}

// Validates a serialized origin of the form `scheme://host[:port]`.
// Rejects CR/LF/space/tab, "*", "null", userinfo "@", paths/queries/fragments,
// trailing slashes, schemes other than http/https, and invalid ports.
pub fn is_valid_origin(origin: str) -> bool
    uses []
{
    if !is_safe_token(origin) {
        return false
    }
    if str_eq(origin, "*") || str_eq_ascii_ci(origin, "null") {
        return false
    }
    if str_contains(origin, "@") || str_contains(origin, "?") || str_contains(origin, "#") {
        return false
    }
    let lower = ascii_lower(origin)
    let mut prefix_len: i64 = 0
    if str_starts_with(lower, "https://") {
        prefix_len = 8
    } else {
        if str_starts_with(lower, "http://") {
            prefix_len = 7
        } else {
            return false
        }
    }
    let total = str_len(origin)
    if total <= prefix_len {
        return false
    }
    let authority = str_slice(origin, prefix_len, total)
    if str_contains(authority, "/") || str_contains(authority, "\\") {
        return false
    }

    let auth_len = str_len(authority)
    let mut host = authority
    let mut port_str = ""
    let mut has_port = false

    // Handle bracketed IPv6 host `[::1]:8443` vs regular `host:port`.
    if str_starts_with(authority, "[") {
        let mut close_idx: i64 = -1
        let mut i = 1
        while i < auth_len {
            if str_eq(str_slice(authority, i, i + 1), "]") {
                close_idx = i
                i = auth_len
            } else {
                i = i + 1
            }
        }
        if close_idx <= 1 {
            return false
        }
        host = str_slice(authority, 0, close_idx + 1)
        if close_idx + 1 < auth_len {
            if !str_eq(str_slice(authority, close_idx + 1, close_idx + 2), ":") {
                return false
            }
            has_port = true
            port_str = str_slice(authority, close_idx + 2, auth_len)
        }
    } else {
        let mut colon_idx: i64 = -1
        let mut colon_count: i64 = 0
        let mut i = 0
        while i < auth_len {
            if str_eq(str_slice(authority, i, i + 1), ":") {
                colon_idx = i
                colon_count = colon_count + 1
            }
            i = i + 1
        }
        if colon_count > 1 {
            return false
        }
        if colon_count == 1 {
            host = str_slice(authority, 0, colon_idx)
            has_port = true
            port_str = str_slice(authority, colon_idx + 1, auth_len)
        }
    }

    let host_len = str_len(host)
    if host_len == 0 {
        return false
    }
    let mut j = 0
    while j < host_len {
        let ch = str_slice(host, j, j + 1)
        if str_starts_with(host, "[") {
            if !is_valid_host_char(ch) && !str_eq(ch, ":") {
                return false
            }
        } else {
            if !is_valid_host_char(ch) {
                return false
            }
        }
        j = j + 1
    }
    if has_port {
        return is_valid_port(port_str)
    }
    return true
}

// Extracts `scheme://host[:port]` from a Referer URL.
// Returns "" if the Referer is invalid, contains CRLF/whitespace, or lacks a valid origin.
pub fn extract_origin_from_referer(referer: str) -> str
    uses []
{
    if !is_safe_token(referer) {
        return ""
    }
    let lower = ascii_lower(referer)
    let mut prefix_len: i64 = 0
    if str_starts_with(lower, "https://") {
        prefix_len = 8
    } else {
        if str_starts_with(lower, "http://") {
            prefix_len = 7
        } else {
            return ""
        }
    }
    let n = str_len(referer)
    let mut end_idx = n
    let mut i = prefix_len
    while i < n {
        let ch = str_slice(referer, i, i + 1)
        if str_eq(ch, "/") || str_eq(ch, "?") || str_eq(ch, "#") {
            end_idx = i
            i = n
        } else {
            i = i + 1
        }
    }
    if end_idx <= prefix_len {
        return ""
    }
    let candidate = str_slice(referer, 0, end_idx)
    if !is_valid_origin(candidate) {
        return ""
    }
    return candidate
}

// Exact scheme+host+port match between two serialized origins.
// Scheme and host are matched ASCII case-insensitively; port must match explicitly.
pub fn origins_match_exact(expected_origin: str, candidate_origin: str) -> bool
    uses []
{
    if !is_valid_origin(expected_origin) || !is_valid_origin(candidate_origin) {
        return false
    }
    return str_eq(ascii_lower(expected_origin), ascii_lower(candidate_origin))
}

// Fail-closed policy validity check.
pub fn is_policy_valid(policy: CsrfPolicy) -> bool
    uses []
{
    if has_crlf(policy.expected_origin) {
        return false
    }
    if !is_valid_origin(policy.expected_origin) {
        return false
    }
    if policy.min_token_len <= 0 || policy.max_token_len < policy.min_token_len {
        return false
    }
    return true
}

fn allow_decision(method_safe: bool, origin_source: str, token_checked: bool) -> CsrfDecision
    uses []
{
    return CsrfDecision {
        allowed: true,
        status: 200,
        reason: "",
        method_safe: method_safe,
        origin_source: origin_source,
        token_checked: token_checked,
    }
}

fn deny_decision(reason: str) -> CsrfDecision
    uses []
{
    return CsrfDecision {
        allowed: false,
        status: 403,
        reason: reason,
        method_safe: false,
        origin_source: "",
        token_checked: false,
    }
}

// Validates the Sec-Fetch-Site header for state-changing requests.
// - "same-origin" is allowed
// - "cross-site" is denied
// - "same-site" is denied
// - "none" is denied
// - CRLF/whitespace or unknown values are denied
pub fn check_sec_fetch_site(sec_fetch_site: str, require_present: bool) -> CsrfDecision
    uses []
{
    if has_crlf(sec_fetch_site) {
        return deny_decision("crlf_injection")
    }
    if str_len(sec_fetch_site) == 0 {
        if require_present {
            return deny_decision("missing_sec_fetch_site")
        }
        return allow_decision(false, "", false)
    }
    if !is_safe_token(sec_fetch_site) {
        return deny_decision("invalid_sec_fetch_site")
    }
    let val = ascii_lower(sec_fetch_site)
    if str_eq(val, "same-origin") {
        return allow_decision(false, "", false)
    }
    if str_eq(val, "cross-site") {
        return deny_decision("cross_site_request")
    }
    if str_eq(val, "same-site") {
        return deny_decision("same_site_not_allowed")
    }
    if str_eq(val, "none") {
        return deny_decision("sec_fetch_site_none")
    }
    return deny_decision("invalid_sec_fetch_site")
}

// Checks Origin (primary) or Referer (fallback if enabled) against policy.expected_origin.
pub fn check_origin_or_referer(
    policy: CsrfPolicy,
    origin: str,
    referer: str,
) -> CsrfDecision
    uses []
{
    if !is_policy_valid(policy) {
        return deny_decision("invalid_policy")
    }
    if has_crlf(origin) || has_crlf(referer) {
        return deny_decision("crlf_injection")
    }
    if str_len(origin) > 0 {
        if !is_valid_origin(origin) {
            return deny_decision("invalid_origin")
        }
        if !origins_match_exact(policy.expected_origin, origin) {
            return deny_decision("origin_mismatch")
        }
        return allow_decision(false, "origin", false)
    }
    if !policy.allow_referer_fallback {
        return deny_decision("missing_origin")
    }
    if str_len(referer) == 0 {
        return deny_decision("missing_origin_and_referer")
    }
    let ref_origin = extract_origin_from_referer(referer)
    if str_len(ref_origin) == 0 {
        return deny_decision("invalid_referer")
    }
    if !origins_match_exact(policy.expected_origin, ref_origin) {
        return deny_decision("referer_mismatch")
    }
    return allow_decision(false, "referer", false)
}

// Full fail-closed CSRF request validation pipeline:
// 1. Validate policy configuration
// 2. Reject CRLF injection in method or any header field
// 3. Reject invalid/empty HTTP method
// 4. Exempt safe methods (GET, HEAD, OPTIONS)
// 5. Enforce Sec-Fetch-Site
// 6. Enforce exact Origin / Referer scheme+host+port match
// 7. Enforce constant-time double-submit token comparison (if require_token is true)
pub fn validate_csrf_request(
    policy: CsrfPolicy,
    method: str,
    sec_fetch_site: str,
    origin: str,
    referer: str,
    cookie_token: str,
    header_token: str,
) -> CsrfDecision
    uses []
{
    if !is_policy_valid(policy) {
        return deny_decision("invalid_policy")
    }
    if has_crlf(method)
        || has_crlf(sec_fetch_site)
        || has_crlf(origin)
        || has_crlf(referer)
        || has_crlf(cookie_token)
        || has_crlf(header_token) {
        return deny_decision("crlf_injection")
    }
    if !is_safe_token(method) {
        return deny_decision("invalid_method")
    }
    if is_safe_method(method) {
        return allow_decision(true, "exempt", false)
    }

    let sfs_decision = check_sec_fetch_site(sec_fetch_site, policy.require_sec_fetch_site)
    if !sfs_decision.allowed {
        return sfs_decision
    }

    let orig_decision = check_origin_or_referer(policy, origin, referer)
    if !orig_decision.allowed {
        return orig_decision
    }

    if policy.require_token {
        let cookie_ok = is_valid_csrf_token(cookie_token, policy.min_token_len, policy.max_token_len)
        let header_ok = is_valid_csrf_token(header_token, policy.min_token_len, policy.max_token_len)
        let same = ct_eq(cookie_token, header_token)
        if !cookie_ok {
            return deny_decision("invalid_cookie_token")
        }
        if !header_ok {
            return deny_decision("invalid_header_token")
        }
        if !same {
            return deny_decision("token_mismatch")
        }
    }

    return allow_decision(false, orig_decision.origin_source, policy.require_token)
}
