mod oauth_scope

// Zero-capability (`allow = []`) OAuth 2.0 scope string parser, RFC 6749
// scope-token validator, deduplicator, and hierarchical authorization checker.
//
// RFC 6749 Section 3.3:
//   scope       = scope-token *( SP scope-token )
//   scope-token = 1*NQCHAR
//   NQCHAR      = %x21 / %x23-5B / %x5D-7E
//
// All validation and authorization decisions fail closed.

// Policy governing OAuth scope parsing limits and wildcard matching.
pub struct ScopePolicy {
    max_tokens: i64,
    max_token_len: i64,
    allow_admin_wildcard: bool,
    allow_prefix_wildcard: bool,
}

// Result of parsing a space-delimited OAuth 2.0 scope string.
pub struct ScopeParseResult {
    ok: bool,
    scopes: vec[str],
    err: str,
    duplicate_count: i64,
}

// Result of a scope validation or authorization check.
pub struct ScopeDecision {
    allowed: bool,
    err: str,
    matched_count: i64,
}

fn decision_allow(matched_count: i64) -> ScopeDecision
    uses []
{
    return ScopeDecision {
        allowed: true,
        err: "",
        matched_count: matched_count,
    }
}

fn decision_deny(code: str) -> ScopeDecision
    uses []
{
    return ScopeDecision {
        allowed: false,
        err: code,
        matched_count: 0,
    }
}

fn parse_err(code: str) -> ScopeParseResult
    uses []
{
    return ScopeParseResult {
        ok: false,
        scopes: [],
        err: code,
        duplicate_count: 0,
    }
}

// ── Constructors ──────────────────────────────────────────────────────────────

// Creates a ScopePolicy with explicit limits and wildcard flags.
pub fn policy_new(
    max_tokens: i64,
    max_token_len: i64,
    allow_admin_wildcard: bool,
    allow_prefix_wildcard: bool,
) -> ScopePolicy
    uses []
{
    return ScopePolicy {
        max_tokens: max_tokens,
        max_token_len: max_token_len,
        allow_admin_wildcard: allow_admin_wildcard,
        allow_prefix_wildcard: allow_prefix_wildcard,
    }
}

// Default policy: up to 32 tokens, max 128 chars per token, both `admin`/`*`
// and `prefix:*` wildcards enabled.
pub fn policy_default() -> ScopePolicy
    uses []
{
    return policy_new(32, 128, true, true)
}

// Exact-match-only policy with wildcards disabled.
pub fn policy_exact_only(max_tokens: i64, max_token_len: i64) -> ScopePolicy
    uses []
{
    return policy_new(max_tokens, max_token_len, false, false)
}

// ── Character & RFC 6749 NQCHAR guards ────────────────────────────────────────

// Returns true if `s` contains CR (`\r`) or LF (`\n`).
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// Returns true if `ch` is a single RFC 6749 NQCHAR:
// %x21 / %x23-5B / %x5D-7E (printable ASCII excluding space, `"`, and `\`).
fn is_nqchar(ch: str) -> bool
    uses []
{
    if str_len(ch) != 1 {
        return false
    }
    let allowed = "!#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{|}~"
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

fn str_ends_with(s: str, suffix: str) -> bool
    uses []
{
    let n = str_len(s)
    let p = str_len(suffix)
    if p > n {
        return false
    }
    return str_eq(str_slice(s, n - p, n), suffix)
}

fn vec_contains_exact(items: vec[str], target: str) -> bool
    uses []
{
    let mut i = 0
    while i < items.len() {
        if str_eq(items[i], target) {
            return true
        }
        i = i + 1
    }
    return false
}

// ── Token validation ──────────────────────────────────────────────────────────

// Validates a single RFC 6749 `scope-token` (`1*NQCHAR`) and max length bound.
pub fn validate_scope_token(token: str, max_token_len: i64) -> ScopeDecision
    uses []
{
    if max_token_len < 1 {
        return decision_deny("invalid_max_token_len")
    }
    if has_crlf(token) {
        return decision_deny("crlf_detected")
    }
    let n = str_len(token)
    if n == 0 {
        return decision_deny("empty_scope_token")
    }
    if n > max_token_len {
        return decision_deny("scope_token_too_long")
    }
    let mut i = 0
    while i < n {
        let ch = str_slice(token, i, i + 1)
        if str_eq(ch, "\"") {
            return decision_deny("quote_not_allowed")
        }
        if str_eq(ch, "\\") {
            return decision_deny("backslash_not_allowed")
        }
        if str_eq(ch, "\t") {
            return decision_deny("control_char_detected")
        }
        if str_eq(ch, " ") {
            return decision_deny("space_in_scope_token")
        }
        if !is_nqchar(ch) {
            return decision_deny("invalid_scope_char")
        }
        i = i + 1
    }
    return decision_allow(1)
}

// Returns true iff `token` passes `validate_scope_token`.
pub fn is_valid_scope_token(token: str, max_token_len: i64) -> bool
    uses []
{
    return validate_scope_token(token, max_token_len).allowed
}

// ── Deduplication & parsing ───────────────────────────────────────────────────

// Deduplicates `scopes` while preserving first-seen order.
pub fn dedup_scopes(scopes: vec[str]) -> vec[str]
    uses []
{
    let mut out: vec[str] = []
    let mut i = 0
    while i < scopes.len() {
        let tok = scopes[i]
        if !vec_contains_exact(out, tok) {
            out.push(tok)
        }
        i = i + 1
    }
    return out
}

// Joins scope tokens with a single ASCII space.
pub fn format_scopes(scopes: vec[str]) -> str
    uses []
{
    let mut out = ""
    let mut i = 0
    while i < scopes.len() {
        if i > 0 {
            out = str_concat(out, " ")
        }
        out = str_concat(out, scopes[i])
        i = i + 1
    }
    return out
}

// Parses a space-delimited OAuth 2.0 `scope` string strictly per RFC 6749
// Section 3.3, enforcing max token count, max token length, and deduplication.
// Fails closed on empty input, CRLF, control characters, quotes, backslashes,
// non-ASCII characters, or exceeding policy bounds.
pub fn parse_scopes(raw: str, policy: ScopePolicy) -> ScopeParseResult
    uses []
{
    if policy.max_tokens < 1 {
        return parse_err("invalid_max_tokens")
    }
    if policy.max_token_len < 1 {
        return parse_err("invalid_max_token_len")
    }
    if has_crlf(raw) {
        return parse_err("crlf_detected")
    }
    let n = str_len(raw)
    if n == 0 {
        return parse_err("empty_scope_string")
    }

    let mut out: vec[str] = []
    let mut raw_count: i64 = 0
    let mut dup_count: i64 = 0
    let mut start: i64 = 0
    let mut i: i64 = 0

    while i <= n {
        let mut at_sep = false
        if i == n {
            at_sep = true
        } else {
            let ch = str_slice(raw, i, i + 1)
            if str_eq(ch, " ") {
                at_sep = true
            } else if str_eq(ch, "\"") {
                return parse_err("quote_not_allowed")
            } else if str_eq(ch, "\\") {
                return parse_err("backslash_not_allowed")
            } else if str_eq(ch, "\t") {
                return parse_err("control_char_detected")
            }
        }

        if at_sep {
            if i > start {
                let tok = str_slice(raw, start, i)
                raw_count = raw_count + 1
                if raw_count > policy.max_tokens {
                    return parse_err("too_many_scopes")
                }
                let vr = validate_scope_token(tok, policy.max_token_len)
                if !vr.allowed {
                    return parse_err(vr.err)
                }
                if vec_contains_exact(out, tok) {
                    dup_count = dup_count + 1
                } else {
                    out.push(tok)
                }
            }
            start = i + 1
        }
        i = i + 1
    }

    if out.len() == 0 {
        return parse_err("empty_scope_string")
    }

    return ScopeParseResult {
        ok: true,
        scopes: out,
        err: "",
        duplicate_count: dup_count,
    }
}

// Parses a scope string using `policy_default()`.
pub fn parse_scopes_default(raw: str) -> ScopeParseResult
    uses []
{
    return parse_scopes(raw, policy_default())
}

// ── Hierarchical & wildcard matching ──────────────────────────────────────────

// Returns true if a single `granted` scope satisfies a single `required` scope
// under `policy`:
// 1. Both tokens must pass RFC 6749 validation (`max_token_len`).
// 2. Exact match: `granted == required`.
// 3. Global wildcard (when `allow_admin_wildcard`): `granted == "*"` or
//    `granted == "admin"` satisfies any valid `required` scope.
// 4. Prefix wildcard (when `allow_prefix_wildcard`): `granted` ending with `:*`
//    (non-empty prefix before `:*`) satisfies `required` when `required` starts
//    with `<prefix>:` and has at least one character after the colon.
pub fn scope_matches_with_policy(
    granted: str,
    required: str,
    policy: ScopePolicy,
) -> bool
    uses []
{
    if !is_valid_scope_token(granted, policy.max_token_len) {
        return false
    }
    if !is_valid_scope_token(required, policy.max_token_len) {
        return false
    }
    if str_eq(granted, required) {
        return true
    }
    if policy.allow_admin_wildcard {
        if str_eq(granted, "*") || str_eq(granted, "admin") {
            return true
        }
    }
    if policy.allow_prefix_wildcard {
        let g_len = str_len(granted)
        if g_len > 2 && str_ends_with(granted, ":*") {
            let prefix_with_colon = str_slice(granted, 0, g_len - 1)
            if str_len(required) > str_len(prefix_with_colon)
                && str_starts_with(required, prefix_with_colon)
            {
                return true
            }
        }
    }
    return false
}

// Checks whether `granted` satisfies `required` under `policy_default()`.
pub fn scope_matches(granted: str, required: str) -> bool
    uses []
{
    return scope_matches_with_policy(granted, required, policy_default())
}

// ── Authorization checks (fail-closed) ────────────────────────────────────────

fn validate_scope_vec(scopes: vec[str], policy: ScopePolicy) -> ScopeDecision
    uses []
{
    if policy.max_tokens < 1 {
        return decision_deny("invalid_max_tokens")
    }
    if policy.max_token_len < 1 {
        return decision_deny("invalid_max_token_len")
    }
    if scopes.len() > policy.max_tokens {
        return decision_deny("too_many_scopes")
    }
    let mut i = 0
    while i < scopes.len() {
        let vr = validate_scope_token(scopes[i], policy.max_token_len)
        if !vr.allowed {
            return vr
        }
        i = i + 1
    }
    return decision_allow(scopes.len())
}

fn granted_satisfies(
    granted: vec[str],
    required_scope: str,
    policy: ScopePolicy,
) -> bool
    uses []
{
    let mut j = 0
    while j < granted.len() {
        if scope_matches_with_policy(granted[j], required_scope, policy) {
            return true
        }
        j = j + 1
    }
    return false
}

// Verifies that `granted` satisfies EVERY scope in `required`.
// Fails closed if `required` is empty (`empty_required_scopes`), `granted` is
// empty (`missing_required_scope`), or any token fails RFC 6749 validation or
// policy limits.
pub fn authorize_all_scopes(
    granted: vec[str],
    required: vec[str],
    policy: ScopePolicy,
) -> ScopeDecision
    uses []
{
    let gv = validate_scope_vec(granted, policy)
    if !gv.allowed {
        return gv
    }
    let rv = validate_scope_vec(required, policy)
    if !rv.allowed {
        return rv
    }
    let req = dedup_scopes(required)
    if req.len() == 0 {
        return decision_deny("empty_required_scopes")
    }
    let mut matched: i64 = 0
    let mut i = 0
    while i < req.len() {
        if !granted_satisfies(granted, req[i], policy) {
            return decision_deny("missing_required_scope")
        }
        matched = matched + 1
        i = i + 1
    }
    return decision_allow(matched)
}

// Verifies that `granted` satisfies AT LEAST ONE scope in `required`.
// Fails closed if `required` is empty (`empty_required_scopes`), `granted` is
// empty (`missing_required_scope`), or any token fails RFC 6749 validation or
// policy limits.
pub fn authorize_any_scope(
    granted: vec[str],
    required: vec[str],
    policy: ScopePolicy,
) -> ScopeDecision
    uses []
{
    let gv = validate_scope_vec(granted, policy)
    if !gv.allowed {
        return gv
    }
    let rv = validate_scope_vec(required, policy)
    if !rv.allowed {
        return rv
    }
    let req = dedup_scopes(required)
    if req.len() == 0 {
        return decision_deny("empty_required_scopes")
    }
    let mut matched: i64 = 0
    let mut i = 0
    while i < req.len() {
        if granted_satisfies(granted, req[i], policy) {
            matched = matched + 1
        }
        i = i + 1
    }
    if matched == 0 {
        return decision_deny("missing_required_scope")
    }
    return decision_allow(matched)
}

// Returns true iff `granted` satisfies every scope in `required` under
// `policy_default()`. Fails closed on empty `required`.
pub fn has_all_scopes(granted: vec[str], required: vec[str]) -> bool
    uses []
{
    return authorize_all_scopes(granted, required, policy_default()).allowed
}

// Returns true iff `granted` satisfies at least one scope in `required` under
// `policy_default()`. Fails closed on empty `required`.
pub fn has_any_scope(granted: vec[str], required: vec[str]) -> bool
    uses []
{
    return authorize_any_scope(granted, required, policy_default()).allowed
}

// Parses both space-delimited OAuth scope strings under `policy_default()` and
// returns true iff `granted_raw` satisfies every scope in `required_raw`.
pub fn has_all_scopes_str(granted_raw: str, required_raw: str) -> bool
    uses []
{
    let pol = policy_default()
    let g = parse_scopes(granted_raw, pol)
    if !g.ok {
        return false
    }
    let r = parse_scopes(required_raw, pol)
    if !r.ok {
        return false
    }
    return authorize_all_scopes(g.scopes, r.scopes, pol).allowed
}

// Parses both space-delimited OAuth scope strings under `policy_default()` and
// returns true iff `granted_raw` satisfies at least one scope in `required_raw`.
pub fn has_any_scope_str(granted_raw: str, required_raw: str) -> bool
    uses []
{
    let pol = policy_default()
    let g = parse_scopes(granted_raw, pol)
    if !g.ok {
        return false
    }
    let r = parse_scopes(required_raw, pol)
    if !r.ok {
        return false
    }
    return authorize_any_scope(g.scopes, r.scopes, pol).allowed
}
