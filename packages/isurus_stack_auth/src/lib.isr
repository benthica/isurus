mod isurus_stack_auth

// Zero-capability (`allow = []`) Zero-Trust Auth & Security Policy Library.
//
// Features:
//   - Typed `AuthClaims`, `PolicyDecision`, and `TenantContext` with `#[derive(Json)]`
//   - Multi-tenant RBAC/ABAC policy evaluator (default-deny, tenant isolation,
//     admin/editor/viewer role hierarchy) with formal `pre`/`post` contracts
//   - Constant-time string/token equality check (backed by built-in `ct_eq`)
//   - SSRF private-IP, loopback, link-local, metadata, and obfuscated URL blocker
//   - Brute-force exponential backoff & lockout calculator with `pre`/`post` contracts
//   - Built-in unit tests runnable with `isurus test`

// ---------------------------------------------------------------------------
// Typed Zero-Trust Auth & Policy Models
// ---------------------------------------------------------------------------

#[derive(Json)]
pub struct AuthClaims {
    sub: str,
    tenant_id: str,
    role: str,
    iss: str,
    aud: str,
    exp: i64,
    nbf: i64,
    iat: i64,
    token_version: i64,
    clearance_level: i64,
    mfa_verified: bool,
    scopes: vec[str],
}

#[derive(Json)]
pub struct PolicyDecision {
    allowed: bool,
    reason: str,
    status_code: i64,
    role_rank: i64,
    tenant_matched: bool,
}

#[derive(Json)]
pub struct TenantContext {
    actor_tenant: str,
    resource_tenant: str,
    actor_role: str,
    required_role: str,
    actor_clearance: i64,
    required_clearance: i64,
    mfa_verified: bool,
    require_mfa: bool,
}

fn decision_allow(rank: i64) -> PolicyDecision
    uses []
{
    return PolicyDecision {
        allowed: true,
        reason: "allow",
        status_code: 200,
        role_rank: rank,
        tenant_matched: true,
    }
}

fn decision_deny(reason: str, status_code: i64, rank: i64, tenant_matched: bool) -> PolicyDecision
    uses []
{
    return PolicyDecision {
        allowed: false,
        reason: reason,
        status_code: status_code,
        role_rank: rank,
        tenant_matched: tenant_matched,
    }
}

// ---------------------------------------------------------------------------
// Pure #[no_heap] Contract-Verified Policy Helpers
// ---------------------------------------------------------------------------

// Maps a role name to a strict hierarchy rank:
//   admin -> 3, editor -> 2, viewer -> 1, anything else -> 0 (default-deny).
pub fn role_rank(role: str) -> i64
    uses []
{
    if str_eq(role, "admin") {
        return 3
    }
    if str_eq(role, "editor") {
        return 2
    }
    if str_eq(role, "viewer") {
        return 1
    }
    return 0
}

// Default-deny rank check: unknown roles (0) can never satisfy any requirement.
#[no_heap]
pub fn is_role_rank_sufficient(actor_rank: i64, required_rank: i64) -> bool
    pre actor_rank >= 0 && actor_rank <= 3
    pre required_rank >= 0 && required_rank <= 3
    post (ok) => ok == (actor_rank > 0 && required_rank > 0 && actor_rank >= required_rank)
{
    return actor_rank > 0 && required_rank > 0 && actor_rank >= required_rank
}

// Checks whether a token timestamp window [nbf - leeway, exp + leeway] covers `now`.
#[no_heap]
pub fn is_token_time_valid(now: i64, nbf: i64, exp: i64, leeway: i64) -> bool
    pre now >= 0
    pre nbf >= 0
    pre exp >= 0
    pre leeway >= 0 && leeway <= 300
    post (ok) => (!ok || exp > 0)
{
    if exp <= 0 {
        return false
    }
    if now > exp + leeway {
        return false
    }
    if nbf > 0 && now + leeway < nbf {
        return false
    }
    return true
}

// Returns true if `s` contains CR or LF characters.
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// Validates tenant identifier format: length 2..=64, no CRLF, no whitespace,
// only lowercase ASCII letters, digits, hyphens, and underscores.
pub fn is_valid_tenant_id(tenant_id: str) -> bool
    uses []
{
    let n = str_len(tenant_id)
    if n < 2 || n > 64 {
        return false
    }
    if has_crlf(tenant_id) {
        return false
    }
    if !str_eq(str_trim(tenant_id), tenant_id) {
        return false
    }
    let allowed = "abcdefghijklmnopqrstuvwxyz0123456789-_"
    let mut i: i64 = 0
    while i < n {
        let ch = str_slice(tenant_id, i, i + 1)
        if !str_contains(allowed, ch) {
            return false
        }
        if i == 0 && (str_eq(ch, "-") || str_eq(ch, "_")) {
            return false
        }
        i = i + 1
    }
    return true
}

pub fn has_scope(scopes: vec[str], required_scope: str) -> bool
    uses []
{
    if str_len(required_scope) == 0 {
        return false
    }
    let mut i: i64 = 0
    let count = scopes.len()
    while i < count {
        if str_eq(scopes[i], required_scope) {
            return true
        }
        i = i + 1
    }
    return false
}

// ---------------------------------------------------------------------------
// Multi-Tenant RBAC/ABAC Policy Evaluator (Default-Deny)
// ---------------------------------------------------------------------------

pub fn evaluate_policy(ctx: TenantContext) -> PolicyDecision
    uses []
{
    let a_rank = role_rank(ctx.actor_role)
    let r_rank = role_rank(ctx.required_role)

    if !is_valid_tenant_id(ctx.actor_tenant) || !is_valid_tenant_id(ctx.resource_tenant) {
        return decision_deny("invalid_tenant_id", 400, a_rank, false)
    }

    if !ct_eq(ctx.actor_tenant, ctx.resource_tenant) {
        return decision_deny("cross_tenant_denied", 403, a_rank, false)
    }

    if a_rank == 0 {
        return decision_deny("unknown_actor_role", 403, 0, true)
    }
    if r_rank == 0 {
        return decision_deny("unknown_required_role", 403, a_rank, true)
    }
    if !is_role_rank_sufficient(a_rank, r_rank) {
        return decision_deny("insufficient_role", 403, a_rank, true)
    }

    if ctx.actor_clearance < ctx.required_clearance {
        return decision_deny("insufficient_clearance", 403, a_rank, true)
    }

    if ctx.require_mfa && !ctx.mfa_verified {
        return decision_deny("mfa_required", 403, a_rank, true)
    }

    return decision_allow(a_rank)
}

pub fn evaluate_claims_access(
    claims: AuthClaims,
    resource_tenant: str,
    required_role: str,
    required_scope: str,
    expected_iss: str,
    expected_aud: str,
    required_clearance: i64,
    require_mfa: bool,
    now: i64,
    leeway: i64,
) -> PolicyDecision
    uses []
{
    let a_rank = role_rank(claims.role)
    if str_len(claims.sub) == 0 || has_crlf(claims.sub) {
        return decision_deny("missing_subject", 401, a_rank, false)
    }
    if str_len(expected_iss) == 0 || !ct_eq(claims.iss, expected_iss) {
        return decision_deny("invalid_issuer", 401, a_rank, false)
    }
    if str_len(expected_aud) == 0 || !ct_eq(claims.aud, expected_aud) {
        return decision_deny("invalid_audience", 401, a_rank, false)
    }
    if now < 0 || claims.exp <= 0 || claims.nbf < 0 || leeway < 0 || leeway > 300 {
        return decision_deny("invalid_token_time", 401, a_rank, false)
    }
    if !is_token_time_valid(now, claims.nbf, claims.exp, leeway) {
        return decision_deny("token_time_rejected", 401, a_rank, false)
    }

    let ctx = TenantContext {
        actor_tenant: claims.tenant_id,
        resource_tenant: resource_tenant,
        actor_role: claims.role,
        required_role: required_role,
        actor_clearance: claims.clearance_level,
        required_clearance: required_clearance,
        mfa_verified: claims.mfa_verified,
        require_mfa: require_mfa,
    }
    let decision = evaluate_policy(ctx)
    if !decision.allowed {
        return decision
    }

    if str_len(required_scope) > 0 && !has_scope(claims.scopes, required_scope) {
        return decision_deny("missing_scope", 403, a_rank, true)
    }

    return decision
}

// ---------------------------------------------------------------------------
// Constant-Time Token/String Equality
// ---------------------------------------------------------------------------

// Compares two secrets in constant time using the Isurus runtime primitive
// `ct_eq`. Fails closed when `expected` is empty.
pub fn constant_time_eq(expected: str, provided: str) -> bool
    uses []
{
    if str_len(expected) == 0 {
        return false
    }
    return ct_eq(expected, provided)
}

// ---------------------------------------------------------------------------
// SSRF Private-IP / Loopback URL Blocker
// ---------------------------------------------------------------------------

fn ascii_lower_char(ch: str) -> str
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

fn ascii_to_lower(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut out = ""
    let mut i: i64 = 0
    while i < n {
        out = str_concat(out, ascii_lower_char(str_slice(s, i, i + 1)))
        i = i + 1
    }
    return out
}

fn str_ends_with(s: str, suffix: str) -> bool
    uses []
{
    let sn = str_len(s)
    let xn = str_len(suffix)
    if xn > sn {
        return false
    }
    return str_eq(str_slice(s, sn - xn, sn), suffix)
}

fn parse_dec_octet(s: str) -> i64
    uses []
{
    let n = str_len(s)
    if n == 0 || n > 3 {
        return -1
    }
    // Reject leading-zero octal ambiguity (e.g. "0177", "08").
    if n > 1 && str_starts_with(s, "0") {
        return -1
    }
    let digits = "0123456789"
    let mut val: i64 = 0
    let mut i: i64 = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if !str_contains(digits, ch) {
            return -1
        }
        let mut d: i64 = 0
        if str_eq(ch, "1") { d = 1 }
        if str_eq(ch, "2") { d = 2 }
        if str_eq(ch, "3") { d = 3 }
        if str_eq(ch, "4") { d = 4 }
        if str_eq(ch, "5") { d = 5 }
        if str_eq(ch, "6") { d = 6 }
        if str_eq(ch, "7") { d = 7 }
        if str_eq(ch, "8") { d = 8 }
        if str_eq(ch, "9") { d = 9 }
        val = val * 10 + d
        i = i + 1
    }
    if val > 255 {
        return -1
    }
    return val
}

fn is_all_digits(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return false
    }
    let digits = "0123456789"
    let mut i: i64 = 0
    while i < n {
        if !str_contains(digits, str_slice(s, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

fn is_blocked_ipv4(host: str) -> bool
    uses []
{
    let parts = str_split(host, ".")
    let count = parts.len()
    if count == 0 {
        return true
    }
    // Single-label decimal or hex IPv4 (e.g. 2130706433, 0x7f000001).
    if count == 1 {
        if is_all_digits(host) || str_starts_with(host, "0x") {
            return true
        }
        return false
    }
    // Check if host looks like a numeric/shorthand IPv4 literal (e.g. 127.1 or 0177.0.0.1).
    let mut all_numeric_or_hex = true
    let mut p: i64 = 0
    while p < count {
        let seg = parts[p]
        if str_len(seg) == 0 {
            return true
        }
        if !is_all_digits(seg) && !str_starts_with(seg, "0x") {
            all_numeric_or_hex = false
        }
        p = p + 1
    }
    if all_numeric_or_hex && count != 4 {
        return true
    }
    if count != 4 || !all_numeric_or_hex {
        return false
    }

    let o0 = parse_dec_octet(parts[0])
    let o1 = parse_dec_octet(parts[1])
    let o2 = parse_dec_octet(parts[2])
    let o3 = parse_dec_octet(parts[3])
    if o0 < 0 || o1 < 0 || o2 < 0 || o3 < 0 {
        // Reject malformed/octal/hex dotted IPv4 literals.
        return true
    }
    // 0.0.0.0/8 (unspecified / "this network")
    if o0 == 0 { return true }
    // 10.0.0.0/8 (RFC 1918 private)
    if o0 == 10 { return true }
    // 100.64.0.0/10 (CGNAT)
    if o0 == 100 && o1 >= 64 && o1 <= 127 { return true }
    // 127.0.0.0/8 (loopback)
    if o0 == 127 { return true }
    // 169.254.0.0/16 (link-local & cloud metadata)
    if o0 == 169 && o1 == 254 { return true }
    // 172.16.0.0/12 (RFC 1918 private)
    if o0 == 172 && o1 >= 16 && o1 <= 31 { return true }
    // 192.168.0.0/16 (RFC 1918 private)
    if o0 == 192 && o1 == 168 { return true }
    return false
}

fn is_blocked_ipv6(host: str) -> bool
    uses []
{
    let h = ascii_to_lower(host)
    if str_eq(h, "::1") || str_eq(h, "::") || str_eq(h, "0:0:0:0:0:0:0:1") || str_eq(h, "0:0:0:0:0:0:0:0") {
        return true
    }
    // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1)
    if str_starts_with(h, "::ffff:") {
        return true
    }
    // Unique local addresses (fc00::/7) and link-local (fe80::/10)
    if str_starts_with(h, "fc") || str_starts_with(h, "fd") || str_starts_with(h, "fe80:") {
        return true
    }
    return false
}

// Returns true if `raw_url` must be blocked under zero-trust outbound SSRF policy.
pub fn is_ssrf_blocked_url(raw_url: str) -> bool
    uses []
{
    let trimmed = str_trim(raw_url)
    let n = str_len(trimmed)
    if n == 0 || n > 2048 {
        return true
    }
    if has_crlf(trimmed) {
        return true
    }
    let lower = ascii_to_lower(trimmed)
    if str_contains(lower, "%0d") || str_contains(lower, "%0a") || str_contains(lower, "%00") {
        return true
    }

    let mut rest = ""
    if str_starts_with(lower, "https://") {
        rest = str_slice(lower, 8, n)
    } else if str_starts_with(lower, "http://") {
        rest = str_slice(lower, 7, n)
    } else {
        return true
    }

    // Extract authority segment up to '/', '?', or '#'.
    let rn = str_len(rest)
    let mut auth_end = rn
    let mut i: i64 = 0
    while i < rn {
        let ch = str_slice(rest, i, i + 1)
        if str_eq(ch, "/") || str_eq(ch, "?") || str_eq(ch, "#") {
            auth_end = i
            i = rn
        } else {
            i = i + 1
        }
    }
    if auth_end <= 0 {
        return true
    }
    let authority = str_slice(rest, 0, auth_end)

    // Reject userinfo (@ / %40) and backslash parser-differential bypasses.
    if str_contains(authority, "@") || str_contains(authority, "%40") || str_contains(authority, "\\") {
        return true
    }

    let an = str_len(authority)
    let mut host = ""
    if str_starts_with(authority, "[") {
        // Bracketed IPv6 literal.
        let mut close_idx: i64 = -1
        let mut j: i64 = 1
        while j < an {
            if str_eq(str_slice(authority, j, j + 1), "]") {
                close_idx = j
                j = an
            } else {
                j = j + 1
            }
        }
        if close_idx <= 1 {
            return true
        }
        host = str_slice(authority, 1, close_idx)
        return is_blocked_ipv6(host)
    } else {
        // Strip optional ":port".
        let mut colon_idx: i64 = an
        let mut j: i64 = 0
        while j < an {
            if str_eq(str_slice(authority, j, j + 1), ":") {
                colon_idx = j
                j = an
            } else {
                j = j + 1
            }
        }
        host = str_slice(authority, 0, colon_idx)
    }

    if str_len(host) == 0 {
        return true
    }
    if str_ends_with(host, ".") {
        host = str_slice(host, 0, str_len(host) - 1)
    }

    // Block loopback and internal/metadata hostnames.
    if str_eq(host, "localhost")
        || str_ends_with(host, ".localhost")
        || str_ends_with(host, ".local")
        || str_ends_with(host, ".internal")
        || str_eq(host, "metadata.google.internal")
        || str_eq(host, "metadata")
    {
        return true
    }

    if is_blocked_ipv4(host) {
        return true
    }

    return false
}

// ---------------------------------------------------------------------------
// Brute-Force Exponential Backoff & Lockout Calculator
// ---------------------------------------------------------------------------

// Computes capped exponential backoff delay in seconds:
//   0 attempts -> 0s
//   1 attempt  -> min(base_delay_secs, max_delay_secs)
//   k attempts -> min(base_delay_secs * 2^(k-1), max_delay_secs)
#[no_heap]
pub fn backoff_delay_secs(failed_attempts: i64, base_delay_secs: i64, max_delay_secs: i64) -> i64
    pre failed_attempts >= 0 && failed_attempts <= 100
    pre base_delay_secs >= 1 && base_delay_secs <= 3600
    pre max_delay_secs >= base_delay_secs && max_delay_secs <= 86400
    post (delay) => delay >= 0 && delay <= max_delay_secs
{
    if failed_attempts == 0 {
        return 0
    }
    let mut delay = base_delay_secs
    let mut step: i64 = 1
    while step < failed_attempts && delay < max_delay_secs {
        if delay > max_delay_secs / 2 {
            delay = max_delay_secs
        } else {
            delay = delay * 2
        }
        step = step + 1
    }
    if delay > max_delay_secs {
        return max_delay_secs
    }
    return delay
}

#[no_heap]
pub fn is_locked_out(failed_attempts: i64, max_attempts: i64) -> bool
    pre failed_attempts >= 0 && failed_attempts <= 1000
    pre max_attempts >= 1 && max_attempts <= 1000
    post (locked) => locked == (failed_attempts >= max_attempts)
{
    return failed_attempts >= max_attempts
}

#[no_heap]
pub fn lockout_remaining_secs(
    failed_attempts: i64,
    max_attempts: i64,
    base_delay_secs: i64,
    max_delay_secs: i64,
    secs_since_last_failure: i64,
) -> i64
    pre failed_attempts >= 0 && failed_attempts <= 100
    pre max_attempts >= 1 && max_attempts <= 100
    pre base_delay_secs >= 1 && base_delay_secs <= 3600
    pre max_delay_secs >= base_delay_secs && max_delay_secs <= 86400
    pre secs_since_last_failure >= 0
    post (rem) => rem >= 0 && rem <= max_delay_secs
{
    if failed_attempts < max_attempts {
        return 0
    }
    let delay = backoff_delay_secs(failed_attempts, base_delay_secs, max_delay_secs)
    if secs_since_last_failure >= delay {
        return 0
    }
    return delay - secs_since_last_failure
}

// ---------------------------------------------------------------------------
// Built-In Unit Tests (`isurus test`)
// ---------------------------------------------------------------------------

pub fn test_json_serde_roundtrip() {
    let mut scopes: vec[str] = []
    scopes.push("orders:read")
    scopes.push("orders:write")

    let claims = AuthClaims {
        sub: "usr-42",
        tenant_id: "acme-prod",
        role: "editor",
        iss: "https://auth.example.com",
        aud: "api.example.com",
        exp: 2000,
        nbf: 1000,
        iat: 1000,
        token_version: 2,
        clearance_level: 3,
        mfa_verified: true,
        scopes: scopes,
    }
    let encoded_claims = AuthClaims_to_json(claims)
    assert(str_contains(encoded_claims, "\"sub\":\"usr-42\""))
    assert(str_contains(encoded_claims, "\"tenant_id\":\"acme-prod\""))
    match AuthClaims_from_json(encoded_claims) {
        Ok(decoded) => {
            assert_str_eq(decoded.sub, "usr-42")
            assert_str_eq(decoded.role, "editor")
            assert_eq(decoded.clearance_level, 3)
            assert(decoded.mfa_verified)
        }
        Err(_e) => assert(false),
    }

    let decision = decision_allow(2)
    let encoded_dec = PolicyDecision_to_json(decision)
    match PolicyDecision_from_json(encoded_dec) {
        Ok(decoded) => {
            assert(decoded.allowed)
            assert_eq(decoded.status_code, 200)
            assert_str_eq(decoded.reason, "allow")
        }
        Err(_e) => assert(false),
    }

    let ctx = TenantContext {
        actor_tenant: "acme-prod",
        resource_tenant: "acme-prod",
        actor_role: "admin",
        required_role: "editor",
        actor_clearance: 4,
        required_clearance: 2,
        mfa_verified: true,
        require_mfa: true,
    }
    let encoded_ctx = TenantContext_to_json(ctx)
    match TenantContext_from_json(encoded_ctx) {
        Ok(decoded) => {
            assert_str_eq(decoded.actor_tenant, "acme-prod")
            assert_str_eq(decoded.required_role, "editor")
            assert(decoded.require_mfa)
        }
        Err(_e) => assert(false),
    }
}

pub fn test_cross_tenant_denial() {
    let cross = TenantContext {
        actor_tenant: "tenant-alpha",
        resource_tenant: "tenant-beta",
        actor_role: "admin",
        required_role: "viewer",
        actor_clearance: 5,
        required_clearance: 1,
        mfa_verified: true,
        require_mfa: false,
    }
    let d1 = evaluate_policy(cross)
    assert(!d1.allowed)
    assert(!d1.tenant_matched)
    assert_eq(d1.status_code, 403)
    assert_str_eq(d1.reason, "cross_tenant_denied")

    let invalid = TenantContext {
        actor_tenant: "../etc",
        resource_tenant: "../etc",
        actor_role: "admin",
        required_role: "viewer",
        actor_clearance: 5,
        required_clearance: 1,
        mfa_verified: true,
        require_mfa: false,
    }
    let d2 = evaluate_policy(invalid)
    assert(!d2.allowed)
    assert_eq(d2.status_code, 400)
    assert_str_eq(d2.reason, "invalid_tenant_id")
}

pub fn test_rbac_role_hierarchy_and_abac() {
    // admin >= editor -> allow
    let d_admin = evaluate_policy(TenantContext {
        actor_tenant: "acme-01",
        resource_tenant: "acme-01",
        actor_role: "admin",
        required_role: "editor",
        actor_clearance: 3,
        required_clearance: 2,
        mfa_verified: true,
        require_mfa: true,
    })
    assert(d_admin.allowed)
    assert_eq(d_admin.role_rank, 3)

    // viewer < editor -> deny
    let d_viewer = evaluate_policy(TenantContext {
        actor_tenant: "acme-01",
        resource_tenant: "acme-01",
        actor_role: "viewer",
        required_role: "editor",
        actor_clearance: 5,
        required_clearance: 1,
        mfa_verified: true,
        require_mfa: false,
    })
    assert(!d_viewer.allowed)
    assert_str_eq(d_viewer.reason, "insufficient_role")

    // unknown role -> default-deny
    let d_unknown = evaluate_policy(TenantContext {
        actor_tenant: "acme-01",
        resource_tenant: "acme-01",
        actor_role: "superuser",
        required_role: "viewer",
        actor_clearance: 5,
        required_clearance: 1,
        mfa_verified: true,
        require_mfa: false,
    })
    assert(!d_unknown.allowed)
    assert_str_eq(d_unknown.reason, "unknown_actor_role")

    // ABAC clearance failure
    let d_clear = evaluate_policy(TenantContext {
        actor_tenant: "acme-01",
        resource_tenant: "acme-01",
        actor_role: "admin",
        required_role: "viewer",
        actor_clearance: 1,
        required_clearance: 3,
        mfa_verified: true,
        require_mfa: false,
    })
    assert(!d_clear.allowed)
    assert_str_eq(d_clear.reason, "insufficient_clearance")

    // ABAC MFA failure
    let d_mfa = evaluate_policy(TenantContext {
        actor_tenant: "acme-01",
        resource_tenant: "acme-01",
        actor_role: "editor",
        required_role: "editor",
        actor_clearance: 3,
        required_clearance: 2,
        mfa_verified: false,
        require_mfa: true,
    })
    assert(!d_mfa.allowed)
    assert_str_eq(d_mfa.reason, "mfa_required")

    // Full claims evaluation
    let mut scopes: vec[str] = []
    scopes.push("docs:read")
    scopes.push("docs:write")
    let claims = AuthClaims {
        sub: "alice",
        tenant_id: "acme-01",
        role: "editor",
        iss: "https://idp.acme.test",
        aud: "acme-api",
        exp: 2000,
        nbf: 1000,
        iat: 1000,
        token_version: 1,
        clearance_level: 2,
        mfa_verified: true,
        scopes: scopes,
    }
    let ok_dec = evaluate_claims_access(
        claims, "acme-01", "viewer", "docs:write", "https://idp.acme.test", "acme-api", 2, true, 1500, 30,
    )
    assert(ok_dec.allowed)

    let bad_scope = evaluate_claims_access(
        claims, "acme-01", "viewer", "admin:delete", "https://idp.acme.test", "acme-api", 2, true, 1500, 30,
    )
    assert(!bad_scope.allowed)
    assert_str_eq(bad_scope.reason, "missing_scope")

    let expired = evaluate_claims_access(
        claims, "acme-01", "viewer", "docs:read", "https://idp.acme.test", "acme-api", 2, true, 2500, 30,
    )
    assert(!expired.allowed)
    assert_eq(expired.status_code, 401)
}

pub fn test_constant_time_equality() {
    assert(constant_time_eq("tok_live_abc123", "tok_live_abc123"))
    assert(!constant_time_eq("tok_live_abc123", "tok_live_abc124"))
    assert(!constant_time_eq("tok_live_abc123", "tok_live_abc12"))
    assert(!constant_time_eq("tok_live_abc123", ""))
    assert(!constant_time_eq("", ""))
    assert(!constant_time_eq("", "anything"))
}

pub fn test_ssrf_url_blocker() {
    // Allowed public URLs
    assert(!is_ssrf_blocked_url("https://api.github.com/repos/benthica/isurus"))
    assert(!is_ssrf_blocked_url("http://93.184.216.34/index.html"))

    // Blocked loopback, private, link-local, metadata, and IPv6 addresses
    assert(is_ssrf_blocked_url("http://127.0.0.1:8080/admin"))
    assert(is_ssrf_blocked_url("http://localhost/secret"))
    assert(is_ssrf_blocked_url("https://sub.localhost/"))
    assert(is_ssrf_blocked_url("http://10.0.0.5/internal"))
    assert(is_ssrf_blocked_url("http://172.16.0.1/metrics"))
    assert(is_ssrf_blocked_url("http://192.168.1.1/router"))
    assert(is_ssrf_blocked_url("http://169.254.169.254/latest/meta-data/"))
    assert(is_ssrf_blocked_url("http://metadata.google.internal/computeMetadata/v1/"))
    assert(is_ssrf_blocked_url("http://0.0.0.0/"))
    assert(is_ssrf_blocked_url("http://[::1]:8080/"))
    assert(is_ssrf_blocked_url("http://[::ffff:127.0.0.1]/"))
    assert(is_ssrf_blocked_url("http://[fe80::1]/"))
    assert(is_ssrf_blocked_url("http://[fd00::1]/"))

    // Blocked schemes, obfuscated IPs, userinfo, backslash, CRLF
    assert(is_ssrf_blocked_url("file:///etc/passwd"))
    assert(is_ssrf_blocked_url("gopher://127.0.0.1:6379/"))
    assert(is_ssrf_blocked_url("http://2130706433/"))
    assert(is_ssrf_blocked_url("http://0x7f000001/"))
    assert(is_ssrf_blocked_url("http://0177.0.0.1/"))
    assert(is_ssrf_blocked_url("https://user:pass@api.example.com/"))
    assert(is_ssrf_blocked_url("https://api.example.com\\@127.0.0.1/"))
    assert(is_ssrf_blocked_url("https://api.example.com/\r\nX-Injected: 1"))
}

pub fn test_exponential_backoff_lockout() {
    assert_eq(backoff_delay_secs(0, 2, 60), 0)
    assert_eq(backoff_delay_secs(1, 2, 60), 2)
    assert_eq(backoff_delay_secs(2, 2, 60), 4)
    assert_eq(backoff_delay_secs(3, 2, 60), 8)
    assert_eq(backoff_delay_secs(4, 2, 60), 16)
    assert_eq(backoff_delay_secs(5, 2, 60), 32)
    assert_eq(backoff_delay_secs(6, 2, 60), 60)
    assert_eq(backoff_delay_secs(10, 2, 60), 60)

    assert(!is_locked_out(4, 5))
    assert(is_locked_out(5, 5))
    assert(is_locked_out(8, 5))

    assert_eq(lockout_remaining_secs(4, 5, 2, 60, 0), 0)
    assert_eq(lockout_remaining_secs(5, 5, 2, 60, 10), 22)
    assert_eq(lockout_remaining_secs(5, 5, 2, 60, 32), 0)
    assert_eq(lockout_remaining_secs(5, 5, 2, 60, 100), 0)
}
