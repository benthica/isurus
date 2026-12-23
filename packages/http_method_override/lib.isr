mod http_method_override

// Pure zero-capability HTTP method override & idempotency classifier for Isurus.
// Implements:
// - Allowlist-only method override strictly from POST to PUT, PATCH, or DELETE
// - Never allows GET, HEAD, OPTIONS, PUT, PATCH, or DELETE to override/escalate
// - Rejects TRACE, CONNECT, and unknown methods on both base and override inputs
// - Fail-closed CRLF and ASCII control character rejection
// - Classifiers: is_safe_method, is_idempotent_method, requires_csrf_check

pub struct MethodOverridePolicy {
    allow_override: bool,
    allow_put: bool,
    allow_patch: bool,
    allow_delete: bool,
    allow_lowercase_override: bool,
    allow_whitespace_trim: bool,
}

pub struct MethodDecision {
    allowed: bool,
    status: i64,
    effective_method: str,
    overridden: bool,
    safe: bool,
    idempotent: bool,
    csrf_required: bool,
    reason: str,
}

// Constructs a MethodOverridePolicy with explicit settings.
pub fn method_override_policy_new(
    allow_override: bool,
    allow_put: bool,
    allow_patch: bool,
    allow_delete: bool,
    allow_lowercase_override: bool,
    allow_whitespace_trim: bool,
) -> MethodOverridePolicy
    uses []
{
    return MethodOverridePolicy {
        allow_override: allow_override,
        allow_put: allow_put,
        allow_patch: allow_patch,
        allow_delete: allow_delete,
        allow_lowercase_override: allow_lowercase_override,
        allow_whitespace_trim: allow_whitespace_trim,
    }
}

// Strict default policy:
// - Override enabled strictly from POST to PUT, PATCH, or DELETE
// - Exact uppercase override header required
// - Whitespace trimming disabled (fail-closed)
pub fn method_override_policy_default() -> MethodOverridePolicy
    uses []
{
    return MethodOverridePolicy {
        allow_override: true,
        allow_put: true,
        allow_patch: true,
        allow_delete: true,
        allow_lowercase_override: false,
        allow_whitespace_trim: false,
    }
}

// Policy that forbids all method overrides while still validating and classifying requests.
pub fn method_override_policy_disabled() -> MethodOverridePolicy
    uses []
{
    return MethodOverridePolicy {
        allow_override: false,
        allow_put: false,
        allow_patch: false,
        allow_delete: false,
        allow_lowercase_override: false,
        allow_whitespace_trim: false,
    }
}

fn ascii_char_upper(ch: str) -> str
    uses []
{
    if str_eq(ch, "a") { return "A" }
    if str_eq(ch, "b") { return "B" }
    if str_eq(ch, "c") { return "C" }
    if str_eq(ch, "d") { return "D" }
    if str_eq(ch, "e") { return "E" }
    if str_eq(ch, "f") { return "F" }
    if str_eq(ch, "g") { return "G" }
    if str_eq(ch, "h") { return "H" }
    if str_eq(ch, "i") { return "I" }
    if str_eq(ch, "j") { return "J" }
    if str_eq(ch, "k") { return "K" }
    if str_eq(ch, "l") { return "L" }
    if str_eq(ch, "m") { return "M" }
    if str_eq(ch, "n") { return "N" }
    if str_eq(ch, "o") { return "O" }
    if str_eq(ch, "p") { return "P" }
    if str_eq(ch, "q") { return "Q" }
    if str_eq(ch, "r") { return "R" }
    if str_eq(ch, "s") { return "S" }
    if str_eq(ch, "t") { return "T" }
    if str_eq(ch, "u") { return "U" }
    if str_eq(ch, "v") { return "V" }
    if str_eq(ch, "w") { return "W" }
    if str_eq(ch, "x") { return "X" }
    if str_eq(ch, "y") { return "Y" }
    if str_eq(ch, "z") { return "Z" }
    return ch
}

fn ascii_upper(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut out = ""
    let mut i = 0
    while i < n {
        out = str_concat(out, ascii_char_upper(str_slice(s, i, i + 1)))
        i = i + 1
    }
    return out
}

fn is_upper_alpha(ch: str) -> bool
    uses []
{
    if str_eq(ch, "A") { return true }
    if str_eq(ch, "B") { return true }
    if str_eq(ch, "C") { return true }
    if str_eq(ch, "D") { return true }
    if str_eq(ch, "E") { return true }
    if str_eq(ch, "F") { return true }
    if str_eq(ch, "G") { return true }
    if str_eq(ch, "H") { return true }
    if str_eq(ch, "I") { return true }
    if str_eq(ch, "J") { return true }
    if str_eq(ch, "K") { return true }
    if str_eq(ch, "L") { return true }
    if str_eq(ch, "M") { return true }
    if str_eq(ch, "N") { return true }
    if str_eq(ch, "O") { return true }
    if str_eq(ch, "P") { return true }
    if str_eq(ch, "Q") { return true }
    if str_eq(ch, "R") { return true }
    if str_eq(ch, "S") { return true }
    if str_eq(ch, "T") { return true }
    if str_eq(ch, "U") { return true }
    if str_eq(ch, "V") { return true }
    if str_eq(ch, "W") { return true }
    if str_eq(ch, "X") { return true }
    if str_eq(ch, "Y") { return true }
    if str_eq(ch, "Z") { return true }
    return false
}

fn is_printable_ascii(ch: str) -> bool
    uses []
{
    if is_upper_alpha(ch) { return true }
    if str_eq(ch, "a") { return true }
    if str_eq(ch, "b") { return true }
    if str_eq(ch, "c") { return true }
    if str_eq(ch, "d") { return true }
    if str_eq(ch, "e") { return true }
    if str_eq(ch, "f") { return true }
    if str_eq(ch, "g") { return true }
    if str_eq(ch, "h") { return true }
    if str_eq(ch, "i") { return true }
    if str_eq(ch, "j") { return true }
    if str_eq(ch, "k") { return true }
    if str_eq(ch, "l") { return true }
    if str_eq(ch, "m") { return true }
    if str_eq(ch, "n") { return true }
    if str_eq(ch, "o") { return true }
    if str_eq(ch, "p") { return true }
    if str_eq(ch, "q") { return true }
    if str_eq(ch, "r") { return true }
    if str_eq(ch, "s") { return true }
    if str_eq(ch, "t") { return true }
    if str_eq(ch, "u") { return true }
    if str_eq(ch, "v") { return true }
    if str_eq(ch, "w") { return true }
    if str_eq(ch, "x") { return true }
    if str_eq(ch, "y") { return true }
    if str_eq(ch, "z") { return true }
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
    if str_eq(ch, " ") { return true }
    if str_eq(ch, "!") { return true }
    if str_eq(ch, "\"") { return true }
    if str_eq(ch, "#") { return true }
    if str_eq(ch, "$") { return true }
    if str_eq(ch, "%") { return true }
    if str_eq(ch, "&") { return true }
    if str_eq(ch, "'") { return true }
    if str_eq(ch, "(") { return true }
    if str_eq(ch, ")") { return true }
    if str_eq(ch, "*") { return true }
    if str_eq(ch, "+") { return true }
    if str_eq(ch, ",") { return true }
    if str_eq(ch, "-") { return true }
    if str_eq(ch, ".") { return true }
    if str_eq(ch, "/") { return true }
    if str_eq(ch, ":") { return true }
    if str_eq(ch, ";") { return true }
    if str_eq(ch, "<") { return true }
    if str_eq(ch, "=") { return true }
    if str_eq(ch, ">") { return true }
    if str_eq(ch, "?") { return true }
    if str_eq(ch, "@") { return true }
    if str_eq(ch, "[") { return true }
    if str_eq(ch, "\\") { return true }
    if str_eq(ch, "]") { return true }
    if str_eq(ch, "^") { return true }
    if str_eq(ch, "_") { return true }
    if str_eq(ch, "`") { return true }
    if str_eq(ch, "{") { return true }
    if str_eq(ch, "|") { return true }
    if str_eq(ch, "}") { return true }
    if str_eq(ch, "~") { return true }
    return false
}

// Returns true when `s` contains CR or LF.
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// Returns true when `s` contains any ASCII control character (including TAB, NUL, DEL)
// or non-ASCII byte.
pub fn has_control_or_non_ascii(s: str) -> bool
    uses []
{
    let n = str_len(s)
    let mut i = 0
    while i < n {
        if !is_printable_ascii(str_slice(s, i, i + 1)) {
            return true
        }
        i = i + 1
    }
    return false
}

fn trim_ascii_spaces(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut start = 0
    while start < n && str_eq(str_slice(s, start, start + 1), " ") {
        start = start + 1
    }
    let mut end = n
    while end > start && str_eq(str_slice(s, end - 1, end), " ") {
        end = end - 1
    }
    return str_slice(s, start, end)
}

// Returns true when `method` is non-empty and consists strictly of uppercase ASCII letters [A-Z].
// Rejects CRLF, control characters, whitespace, lowercase letters, digits, and punctuation.
pub fn is_valid_method_token(method: str) -> bool
    uses []
{
    let n = str_len(method)
    if n == 0 || n > 16 {
        return false
    }
    let mut i = 0
    while i < n {
        if !is_upper_alpha(str_slice(method, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

// Returns true for explicitly forbidden HTTP methods (TRACE, CONNECT).
pub fn is_forbidden_method(method: str) -> bool
    uses []
{
    if !is_valid_method_token(method) {
        return false
    }
    return str_eq(method, "TRACE") || str_eq(method, "CONNECT")
}

// Returns true for recognized, permitted HTTP methods (GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS).
// TRACE, CONNECT, and unknown methods return false.
pub fn is_known_method(method: str) -> bool
    uses []
{
    if !is_valid_method_token(method) {
        return false
    }
    return str_eq(method, "GET")
        || str_eq(method, "HEAD")
        || str_eq(method, "POST")
        || str_eq(method, "PUT")
        || str_eq(method, "PATCH")
        || str_eq(method, "DELETE")
        || str_eq(method, "OPTIONS")
}

// Returns true for RFC 9110 safe methods (GET, HEAD, OPTIONS).
// Exact uppercase match; rejects CRLF, control chars, whitespace, and lowercase variants.
pub fn is_safe_method(method: str) -> bool
    uses []
{
    if !is_valid_method_token(method) {
        return false
    }
    return str_eq(method, "GET")
        || str_eq(method, "HEAD")
        || str_eq(method, "OPTIONS")
}

// Returns true for RFC 9110 idempotent methods (GET, HEAD, OPTIONS, PUT, DELETE).
// POST, PATCH, TRACE, CONNECT, and unknown/invalid methods return false.
pub fn is_idempotent_method(method: str) -> bool
    uses []
{
    if !is_valid_method_token(method) {
        return false
    }
    return str_eq(method, "GET")
        || str_eq(method, "HEAD")
        || str_eq(method, "OPTIONS")
        || str_eq(method, "PUT")
        || str_eq(method, "DELETE")
}

// Fail-closed CSRF requirement classifier:
// - Returns false only for exact uppercase safe methods (GET, HEAD, OPTIONS).
// - Returns true for state-changing methods (POST, PUT, PATCH, DELETE) and
//   for unknown, forbidden, lowercase, or malformed inputs.
pub fn requires_csrf_check(method: str) -> bool
    uses []
{
    return !is_safe_method(method)
}

// Returns true when `target` is permitted as an override target under `policy`.
// Only PUT, PATCH, and DELETE can ever be allowed as override targets.
pub fn is_allowed_override_target(policy: MethodOverridePolicy, target: str) -> bool
    uses []
{
    if !policy.allow_override {
        return false
    }
    if !is_valid_method_token(target) {
        return false
    }
    if str_eq(target, "PUT") {
        return policy.allow_put
    }
    if str_eq(target, "PATCH") {
        return policy.allow_patch
    }
    if str_eq(target, "DELETE") {
        return policy.allow_delete
    }
    return false
}

fn allow_decision(effective_method: str, overridden: bool) -> MethodDecision
    uses []
{
    let safe = is_safe_method(effective_method)
    let idemp = is_idempotent_method(effective_method)
    let csrf = requires_csrf_check(effective_method)
    return MethodDecision {
        allowed: true,
        status: 200,
        effective_method: effective_method,
        overridden: overridden,
        safe: safe,
        idempotent: idemp,
        csrf_required: csrf,
        reason: "",
    }
}

fn deny_decision(status: i64, reason: str) -> MethodDecision
    uses []
{
    return MethodDecision {
        allowed: false,
        status: status,
        effective_method: "",
        overridden: false,
        safe: false,
        idempotent: false,
        csrf_required: true,
        reason: reason,
    }
}

// Fail-closed HTTP method override resolution & classification pipeline:
// 1. Reject CRLF injection in base_method or override_header (400 crlf_injection)
// 2. Reject ASCII control / non-ASCII bytes (400 control_char)
// 3. Validate base_method syntax (400 invalid_method)
// 4. Reject TRACE / CONNECT base_method (405 forbidden_method)
// 5. Reject unknown base_method (405 unknown_method)
// 6. If override_header is empty, return classified base_method
// 7. Validate override_header syntax, optionally trimming ASCII spaces / uppercasing per policy
// 8. Reject TRACE / CONNECT override target (405 forbidden_override_method)
// 9. Reject unknown override target (405 unknown_override_method)
// 10. Reject if overrides are disabled by policy (403 override_disabled)
// 11. Reject if base_method is not exactly POST (403 override_base_not_post)
// 12. Reject if target is not in allowlist {PUT, PATCH, DELETE} or disabled (403 override_target_not_allowed)
// 13. Return effective overridden method with safe/idempotent/csrf_required classification
pub fn resolve_method_override(
    policy: MethodOverridePolicy,
    base_method: str,
    override_header: str,
) -> MethodDecision
    uses []
{
    if has_crlf(base_method) || has_crlf(override_header) {
        return deny_decision(400, "crlf_injection")
    }
    if has_control_or_non_ascii(base_method) || has_control_or_non_ascii(override_header) {
        return deny_decision(400, "control_char")
    }
    if !is_valid_method_token(base_method) {
        return deny_decision(400, "invalid_method")
    }
    if is_forbidden_method(base_method) {
        return deny_decision(405, "forbidden_method")
    }
    if !is_known_method(base_method) {
        return deny_decision(405, "unknown_method")
    }

    if str_len(override_header) == 0 {
        return allow_decision(base_method, false)
    }

    let mut candidate = override_header
    if policy.allow_whitespace_trim {
        candidate = trim_ascii_spaces(candidate)
    }
    if policy.allow_lowercase_override {
        candidate = ascii_upper(candidate)
    }

    if !is_valid_method_token(candidate) {
        return deny_decision(400, "invalid_override_method")
    }
    if is_forbidden_method(candidate) {
        return deny_decision(405, "forbidden_override_method")
    }
    if !is_known_method(candidate) {
        return deny_decision(405, "unknown_override_method")
    }
    if !policy.allow_override {
        return deny_decision(403, "override_disabled")
    }
    if !str_eq(base_method, "POST") {
        return deny_decision(403, "override_base_not_post")
    }
    if !is_allowed_override_target(policy, candidate) {
        return deny_decision(403, "override_target_not_allowed")
    }

    return allow_decision(candidate, true)
}

// Convenience wrapper using method_override_policy_default().
pub fn resolve_method_override_default(
    base_method: str,
    override_header: str,
) -> MethodDecision
    uses []
{
    return resolve_method_override(method_override_policy_default(), base_method, override_header)
}
