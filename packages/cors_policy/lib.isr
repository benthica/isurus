mod cors_policy

// Strict zero-capability CORS policy and preflight (OPTIONS) validator.
// Fails closed on unsafe configurations (e.g. "*" with allow_credentials = true),
// CRLF/whitespace injection, and trailing-slash origin mismatches.

pub struct CorsPolicy {
    allowed_origins: str,
    allowed_methods: str,
    allowed_headers: str,
    allow_credentials: bool,
    max_age_secs: i64,
}

pub struct CorsDecision {
    allowed: bool,
    status: i64,
    allow_origin: str,
    allow_credentials: bool,
    allow_methods: str,
    allow_headers: str,
    vary: str,
    max_age_secs: i64,
    reason: str,
}

// Constructs a CorsPolicy with clamped non-negative max_age_secs.
pub fn cors_policy_new(
    allowed_origins: str,
    allowed_methods: str,
    allowed_headers: str,
    allow_credentials: bool,
    max_age_secs: i64,
) -> CorsPolicy
    uses []
{
    let mut safe_max_age = max_age_secs
    if safe_max_age < 0 {
        safe_max_age = 0
    }
    return CorsPolicy {
        allowed_origins: allowed_origins,
        allowed_methods: allowed_methods,
        allowed_headers: allowed_headers,
        allow_credentials: allow_credentials,
        max_age_secs: safe_max_age,
    }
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

// Validates a request Origin header value:
// - non-empty, no CR/LF/space/tab
// - no trailing slash
// - must start with "http://" or "https://" and have a non-empty host
// - must not be "*"
pub fn is_valid_origin(origin: str) -> bool
    uses []
{
    if !is_safe_token(origin) {
        return false
    }
    if str_eq(origin, "*") {
        return false
    }
    if str_ends_with(origin, "/") {
        return false
    }
    let len = str_len(origin)
    if str_starts_with(origin, "https://") {
        return len > 8
    }
    if str_starts_with(origin, "http://") {
        return len > 7
    }
    return false
}

fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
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

// Returns true if the policy allows wildcard "*" origin.
pub fn policy_has_wildcard_origin(policy: CorsPolicy) -> bool
    uses []
{
    if str_len(policy.allowed_origins) == 0 {
        return false
    }
    let entries = str_split(policy.allowed_origins, ",")
    let mut i = 0
    while i < entries.len() {
        let entry = entries[i]
        if str_eq(entry, "*") || str_eq(str_trim(entry), "*") {
            return true
        }
        i = i + 1
    }
    return false
}

// Fail-closed policy check:
// - rejects CR/LF in any policy field
// - rejects wildcard "*" in allowed_origins when allow_credentials == true
pub fn is_policy_valid(policy: CorsPolicy) -> bool
    uses []
{
    if has_crlf(policy.allowed_origins)
        || has_crlf(policy.allowed_methods)
        || has_crlf(policy.allowed_headers) {
        return false
    }
    if policy.allow_credentials && policy_has_wildcard_origin(policy) {
        return false
    }
    return true
}

fn deny_decision(reason: str) -> CorsDecision
    uses []
{
    return CorsDecision {
        allowed: false,
        status: 403,
        allow_origin: "",
        allow_credentials: false,
        allow_methods: "",
        allow_headers: "",
        vary: "Origin",
        max_age_secs: 0,
        reason: reason,
    }
}

// Matches `origin` against the exact comma-separated allowlist.
// Rejects CRLF, whitespace, trailing slashes, and wildcard with credentials.
// Returns the Access-Control-Allow-Origin value ("" if denied).
pub fn match_allowed_origin(policy: CorsPolicy, origin: str) -> str
    uses []
{
    if !is_policy_valid(policy) {
        return ""
    }
    if !is_valid_origin(origin) {
        return ""
    }
    if str_len(policy.allowed_origins) == 0 {
        return ""
    }
    let entries = str_split(policy.allowed_origins, ",")
    let mut i = 0
    while i < entries.len() {
        let entry = entries[i]
        if str_eq(entry, "*") && !policy.allow_credentials {
            return "*"
        }
        if is_valid_origin(entry) && str_eq(entry, origin) {
            return origin
        }
        i = i + 1
    }
    return ""
}

pub fn origin_allowed(policy: CorsPolicy, origin: str) -> bool
    uses []
{
    return str_len(match_allowed_origin(policy, origin)) > 0
}

// Exact case-sensitive match against comma-separated allowed_methods.
pub fn method_allowed(policy: CorsPolicy, method: str) -> bool
    uses []
{
    if !is_policy_valid(policy) {
        return false
    }
    if !is_safe_token(method) {
        return false
    }
    if str_len(policy.allowed_methods) == 0 {
        return false
    }
    let methods = str_split(policy.allowed_methods, ",")
    let mut i = 0
    while i < methods.len() {
        let allowed = methods[i]
        if is_safe_token(allowed) && str_eq(allowed, method) {
            return true
        }
        i = i + 1
    }
    return false
}

// ASCII case-insensitive match against comma-separated allowed_headers.
pub fn header_allowed(policy: CorsPolicy, header: str) -> bool
    uses []
{
    if !is_policy_valid(policy) {
        return false
    }
    if !is_safe_token(header) {
        return false
    }
    if str_len(policy.allowed_headers) == 0 {
        return false
    }
    let headers = str_split(policy.allowed_headers, ",")
    let mut i = 0
    while i < headers.len() {
        let allowed = str_trim(headers[i])
        if is_safe_token(allowed) && str_eq_ascii_ci(allowed, header) {
            return true
        }
        i = i + 1
    }
    return false
}

// Validates all comma-separated names from Access-Control-Request-Headers.
// Empty string is allowed (no extra request headers requested).
pub fn all_request_headers_allowed(policy: CorsPolicy, req_headers: str) -> bool
    uses []
{
    if !is_policy_valid(policy) {
        return false
    }
    if str_len(req_headers) == 0 {
        return true
    }
    if has_crlf(req_headers) {
        return false
    }
    let parts = str_split(req_headers, ",")
    let mut i = 0
    while i < parts.len() {
        let name = str_trim(parts[i])
        if !header_allowed(policy, name) {
            return false
        }
        i = i + 1
    }
    return true
}

// Validates a CORS preflight OPTIONS request.
pub fn validate_preflight(
    policy: CorsPolicy,
    origin: str,
    req_method: str,
    req_headers: str,
) -> CorsDecision
    uses []
{
    if has_crlf(policy.allowed_origins)
        || has_crlf(policy.allowed_methods)
        || has_crlf(policy.allowed_headers) {
        return deny_decision("invalid_policy")
    }
    if policy.allow_credentials && policy_has_wildcard_origin(policy) {
        return deny_decision("wildcard_with_credentials")
    }
    if !is_valid_origin(origin) {
        return deny_decision("invalid_origin")
    }
    let matched = match_allowed_origin(policy, origin)
    if str_len(matched) == 0 {
        return deny_decision("origin_not_allowed")
    }
    if !is_safe_token(req_method) {
        return deny_decision("invalid_method")
    }
    if !method_allowed(policy, req_method) {
        return deny_decision("method_not_allowed")
    }
    if has_crlf(req_headers) {
        return deny_decision("invalid_header")
    }
    if !all_request_headers_allowed(policy, req_headers) {
        return deny_decision("header_not_allowed")
    }
    return CorsDecision {
        allowed: true,
        status: 204,
        allow_origin: matched,
        allow_credentials: policy.allow_credentials,
        allow_methods: policy.allowed_methods,
        allow_headers: policy.allowed_headers,
        vary: "Origin",
        max_age_secs: policy.max_age_secs,
        reason: "",
    }
}

// Validates a standard (non-preflight) CORS request.
pub fn validate_request(policy: CorsPolicy, origin: str, method: str) -> CorsDecision
    uses []
{
    if has_crlf(policy.allowed_origins)
        || has_crlf(policy.allowed_methods)
        || has_crlf(policy.allowed_headers) {
        return deny_decision("invalid_policy")
    }
    if policy.allow_credentials && policy_has_wildcard_origin(policy) {
        return deny_decision("wildcard_with_credentials")
    }
    if !is_valid_origin(origin) {
        return deny_decision("invalid_origin")
    }
    let matched = match_allowed_origin(policy, origin)
    if str_len(matched) == 0 {
        return deny_decision("origin_not_allowed")
    }
    if !is_safe_token(method) {
        return deny_decision("invalid_method")
    }
    if !method_allowed(policy, method) {
        return deny_decision("method_not_allowed")
    }
    return CorsDecision {
        allowed: true,
        status: 200,
        allow_origin: matched,
        allow_credentials: policy.allow_credentials,
        allow_methods: "",
        allow_headers: "",
        vary: "Origin",
        max_age_secs: 0,
        reason: "",
    }
}

// Formats CRLF-terminated CORS response headers.
// Always emits `Vary: Origin`. On deny, omits all Access-Control-Allow-* headers.
pub fn format_response_headers(decision: CorsDecision) -> str
    uses []
{
    let mut vary_val = decision.vary
    if str_len(vary_val) == 0 {
        vary_val = "Origin"
    }
    if !decision.allowed {
        return str_concat(str_concat("Vary: ", vary_val), "\r\n")
    }
    let mut out = "Access-Control-Allow-Origin: "
    out = str_concat(out, decision.allow_origin)
    out = str_concat(out, "\r\n")
    if decision.allow_credentials {
        out = str_concat(out, "Access-Control-Allow-Credentials: true\r\n")
    }
    if str_len(decision.allow_methods) > 0 {
        out = str_concat(out, "Access-Control-Allow-Methods: ")
        out = str_concat(out, decision.allow_methods)
        out = str_concat(out, "\r\n")
    }
    if str_len(decision.allow_headers) > 0 {
        out = str_concat(out, "Access-Control-Allow-Headers: ")
        out = str_concat(out, decision.allow_headers)
        out = str_concat(out, "\r\n")
    }
    if decision.max_age_secs > 0 {
        out = str_concat(out, "Access-Control-Max-Age: ")
        out = str_concat(out, i64_to_str(decision.max_age_secs))
        out = str_concat(out, "\r\n")
    }
    out = str_concat(out, "Vary: ")
    out = str_concat(out, vary_val)
    out = str_concat(out, "\r\n")
    return out
}

// Formats a complete HTTP/1.1 preflight response (204 No Content or 403 Forbidden).
pub fn format_preflight_response(decision: CorsDecision) -> str
    uses []
{
    let headers = format_response_headers(decision)
    if decision.allowed {
        let mut res = "HTTP/1.1 204 No Content\r\n"
        res = str_concat(res, headers)
        res = str_concat(res, "\r\n")
        return res
    }
    let mut res = "HTTP/1.1 403 Forbidden\r\n"
    res = str_concat(res, headers)
    res = str_concat(res, "Content-Length: 0\r\n\r\n")
    return res
}
