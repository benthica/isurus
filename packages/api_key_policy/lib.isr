mod api_key_policy

// Zero-capability (`allow = []`) API key format/prefix validator, environment
// mismatch guard, constant-time equality comparator, and safe redaction masker.
//
// All validation, verification, and masking decisions fail closed and reject
// CR/LF control characters.

// Policy governing API key prefix, environment binding, and length bounds.
pub struct ApiKeyPolicy {
    expected_prefix: str,
    env: str,
    min_body_len: i64,
    max_body_len: i64,
    min_total_len: i64,
    max_total_len: i64,
}

// Result of validating or verifying an API key against an ApiKeyPolicy.
pub struct ApiKeyDecision {
    allowed: bool,
    err: str,
    env: str,
    prefix: str,
}

// Result of safely masking an API key for logging or display.
pub struct ApiKeyMaskResult {
    ok: bool,
    masked: str,
    err: str,
}

fn decision_allow(env: str, prefix: str) -> ApiKeyDecision
    uses []
{
    return ApiKeyDecision {
        allowed: true,
        err: "",
        env: env,
        prefix: prefix,
    }
}

fn decision_deny(code: str) -> ApiKeyDecision
    uses []
{
    return ApiKeyDecision {
        allowed: false,
        err: code,
        env: "",
        prefix: "",
    }
}

fn mask_ok(masked: str) -> ApiKeyMaskResult
    uses []
{
    return ApiKeyMaskResult {
        ok: true,
        masked: masked,
        err: "",
    }
}

fn mask_err(code: str) -> ApiKeyMaskResult
    uses []
{
    return ApiKeyMaskResult {
        ok: false,
        masked: "****",
        err: code,
    }
}

// ── Constructors ──────────────────────────────────────────────────────────────

// Creates an ApiKeyPolicy with explicit prefix, environment, and length bounds.
pub fn api_key_policy_new(
    expected_prefix: str,
    env: str,
    min_body_len: i64,
    max_body_len: i64,
    min_total_len: i64,
    max_total_len: i64,
) -> ApiKeyPolicy
    uses []
{
    return ApiKeyPolicy {
        expected_prefix: expected_prefix,
        env: env,
        min_body_len: min_body_len,
        max_body_len: max_body_len,
        min_total_len: min_total_len,
        max_total_len: max_total_len,
    }
}

// Default production policy: `sk_live_` prefix, `prod` env, body 24..128 chars.
pub fn policy_live_default() -> ApiKeyPolicy
    uses []
{
    return api_key_policy_new("sk_live_", "prod", 24, 128, 32, 136)
}

// Default test policy: `sk_test_` prefix, `test` env, body 24..128 chars.
pub fn policy_test_default() -> ApiKeyPolicy
    uses []
{
    return api_key_policy_new("sk_test_", "test", 24, 128, 32, 136)
}

// Builds a policy for a custom prefix and environment, deriving total length
// bounds directly from `str_len(prefix) + body_len`.
pub fn policy_custom(
    prefix: str,
    env: str,
    min_body_len: i64,
    max_body_len: i64,
) -> ApiKeyPolicy
    uses []
{
    let p_len = str_len(prefix)
    return api_key_policy_new(
        prefix,
        env,
        min_body_len,
        max_body_len,
        p_len + min_body_len,
        p_len + max_body_len,
    )
}

// ── Character & string guards ─────────────────────────────────────────────────

// Returns true if `s` contains CR (`\r`) or LF (`\n`).
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// Returns true if `ch` is a single character in `[A-Za-z0-9_-]`.
fn is_key_char(ch: str) -> bool
    uses []
{
    if str_len(ch) != 1 {
        return false
    }
    let allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
    return str_contains(allowed, ch)
}

fn str_starts_with(s: str, prefix: str) -> bool
    uses []
{
    let n = str_len(s)
    let p = str_len(prefix)
    if p > n {
        return false
    }
    return str_eq(str_slice(s, 0, p), prefix)
}

// Returns true iff `prefix` is non-empty, CRLF-free, and uses `[A-Za-z0-9_-]`.
pub fn is_valid_prefix(prefix: str) -> bool
    uses []
{
    if has_crlf(prefix) {
        return false
    }
    let n = str_len(prefix)
    if n == 0 {
        return false
    }
    let mut i = 0
    while i < n {
        if !is_key_char(str_slice(prefix, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

// Returns true iff every character in `body` is in `[A-Za-z0-9_-]`.
pub fn validate_body_charset(body: str) -> bool
    uses []
{
    if has_crlf(body) {
        return false
    }
    let n = str_len(body)
    if n == 0 {
        return false
    }
    let mut i = 0
    while i < n {
        if !is_key_char(str_slice(body, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

// Identifies the environment implied by well-known key prefixes.
pub fn detect_key_env(key: str) -> str
    uses []
{
    if has_crlf(key) {
        return "unknown"
    }
    if str_starts_with(key, "sk_live_") {
        return "prod"
    }
    if str_starts_with(key, "sk_test_") {
        return "test"
    }
    return "unknown"
}

// ── Format, prefix, length & environment validation ───────────────────────────

// Validates `key` against `policy`. Fails closed on invalid policy, CRLF,
// empty input, length bound violations, environment mismatch (e.g., `sk_test_`
// in `prod`), prefix mismatch, and non-`[A-Za-z0-9_-]` body characters.
pub fn validate_api_key(key: str, policy: ApiKeyPolicy) -> ApiKeyDecision
    uses []
{
    if !is_valid_prefix(policy.expected_prefix) {
        return decision_deny("invalid_policy_prefix")
    }
    if has_crlf(policy.env) || str_len(policy.env) == 0 {
        return decision_deny("invalid_policy_env")
    }
    if policy.min_body_len < 1
        || policy.max_body_len < policy.min_body_len
        || policy.min_total_len < 1
        || policy.max_total_len < policy.min_total_len
    {
        return decision_deny("invalid_policy_bounds")
    }
    if has_crlf(key) {
        return decision_deny("crlf_detected")
    }
    let n = str_len(key)
    if n == 0 {
        return decision_deny("empty_api_key")
    }
    if n < policy.min_total_len {
        return decision_deny("key_too_short")
    }
    if n > policy.max_total_len {
        return decision_deny("key_too_long")
    }

    // Fail-closed environment guard before generic prefix rejection.
    if str_starts_with(key, "sk_test_") && str_eq(policy.env, "prod") {
        return decision_deny("env_mismatch_test_in_prod")
    }
    if str_starts_with(key, "sk_live_") && str_eq(policy.env, "test") {
        return decision_deny("env_mismatch_live_in_test")
    }
    if str_starts_with(key, "sk_test_") && !str_eq(policy.expected_prefix, "sk_test_") {
        return decision_deny("env_mismatch")
    }
    if str_starts_with(key, "sk_live_") && !str_eq(policy.expected_prefix, "sk_live_") {
        return decision_deny("env_mismatch")
    }

    if !str_starts_with(key, policy.expected_prefix) {
        return decision_deny("invalid_prefix")
    }

    let p_len = str_len(policy.expected_prefix)
    let body = str_slice(key, p_len, n)
    let body_len = str_len(body)
    if body_len < policy.min_body_len {
        return decision_deny("body_too_short")
    }
    if body_len > policy.max_body_len {
        return decision_deny("body_too_long")
    }

    let mut i = 0
    while i < body_len {
        let ch = str_slice(body, i, i + 1)
        if !is_key_char(ch) {
            return decision_deny("invalid_body_char")
        }
        i = i + 1
    }

    return decision_allow(policy.env, policy.expected_prefix)
}

// Returns true iff `key` passes `validate_api_key(key, policy)`.
pub fn is_valid_api_key(key: str, policy: ApiKeyPolicy) -> bool
    uses []
{
    return validate_api_key(key, policy).allowed
}

// Validates a key against `policy_live_default()`.
pub fn validate_live_key(key: str) -> ApiKeyDecision
    uses []
{
    return validate_api_key(key, policy_live_default())
}

// Validates a key against `policy_test_default()`.
pub fn validate_test_key(key: str) -> ApiKeyDecision
    uses []
{
    return validate_api_key(key, policy_test_default())
}

// ── Constant-time comparison & verification ───────────────────────────────────

// Compares two API keys in constant time using Isurus's built-in `ct_eq`
// runtime intrinsic (`isurus_ct_eq_str`). Fails closed on empty or CRLF inputs.
pub fn api_key_ct_eq(expected: str, provided: str) -> bool
    uses []
{
    if has_crlf(expected) || has_crlf(provided) {
        return false
    }
    if str_len(expected) == 0 || str_len(provided) == 0 {
        return false
    }
    return ct_eq(expected, provided)
}

// Validates both `expected` and `provided` under `policy`, then compares them
// using constant-time `ct_eq`. Fails closed on any policy or equality failure.
pub fn verify_api_key(
    expected: str,
    provided: str,
    policy: ApiKeyPolicy,
) -> ApiKeyDecision
    uses []
{
    let ev = validate_api_key(expected, policy)
    if !ev.allowed {
        return decision_deny("invalid_expected_key")
    }
    let pv = validate_api_key(provided, policy)
    if !pv.allowed {
        return pv
    }
    if !ct_eq(expected, provided) {
        return decision_deny("key_mismatch")
    }
    return decision_allow(policy.env, policy.expected_prefix)
}

// ── Safe masked display ───────────────────────────────────────────────────────

// Produces a redacted representation of `key` for logs and error messages:
//   - `<prefix>****<last4>` when the key starts with `prefix` and the body has
//     at least 8 characters.
//   - `<prefix>****` when the body is shorter than 8 characters (avoids leaking
//     most or all of a short secret).
//   - `"****"` with `ok: false` on CRLF, empty input, or unmatched prefix.
// If `prefix` is empty, well-known prefixes `sk_live_` and `sk_test_` are
// auto-detected.
pub fn mask_api_key(key: str, prefix: str) -> ApiKeyMaskResult
    uses []
{
    if has_crlf(key) || has_crlf(prefix) {
        return mask_err("crlf_detected")
    }
    let n = str_len(key)
    if n == 0 {
        return mask_err("empty_api_key")
    }

    let mut eff_prefix = prefix
    if str_len(eff_prefix) == 0 {
        if str_starts_with(key, "sk_live_") {
            eff_prefix = "sk_live_"
        } else if str_starts_with(key, "sk_test_") {
            eff_prefix = "sk_test_"
        } else {
            return mask_err("unrecognized_prefix")
        }
    } else if !is_valid_prefix(eff_prefix) {
        return mask_err("invalid_prefix")
    }

    if !str_starts_with(key, eff_prefix) {
        return mask_err("prefix_mismatch")
    }

    let p_len = str_len(eff_prefix)
    let body_len = n - p_len
    if body_len < 8 {
        return mask_ok(str_concat(eff_prefix, "****"))
    }
    let last4 = str_slice(key, n - 4, n)
    let head = str_concat(eff_prefix, "****")
    return mask_ok(str_concat(head, last4))
}

// Convenience wrapper returning the masked string or `"****"` on any failure.
pub fn mask_api_key_str(key: str, prefix: str) -> str
    uses []
{
    let res = mask_api_key(key, prefix)
    if !res.ok {
        return "****"
    }
    return res.masked
}
