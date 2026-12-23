mod tenant_isolation

// Zero-capability (`allow = []`) multi-tenant authorization and cross-tenant
// isolation guard. Enforces strict tenant ID formatting, exact actor/resource
// tenant matching (fail-closed `cross_tenant_denied`), role/scope checks,
// optional platform-admin break-glass with mandatory audit reason, and CRLF
// injection rejection.

// Request authorization context for a single tenant-scoped operation.
pub struct TenantContext {
    actor_tenant: str,
    resource_tenant: str,
    actor_role: str,
    actor_scopes: vec[str],
    platform_admin_break_glass: bool,
    audit_reason: str,
}

// Policy governing tenant ID bounds, role/scope requirements, and optional
// platform-admin break-glass access.
pub struct TenantPolicy {
    min_tenant_len: i64,
    max_tenant_len: i64,
    allowed_roles: vec[str],
    required_scopes: vec[str],
    allow_break_glass: bool,
    min_audit_reason_len: i64,
    max_audit_reason_len: i64,
}

// Result of a tenant isolation validation or authorization check.
pub struct IsolationDecision {
    allowed: bool,
    err: str,
    break_glass_used: bool,
    audit_reason: str,
}

fn decision_allow() -> IsolationDecision
    uses []
{
    return IsolationDecision {
        allowed: true,
        err: "",
        break_glass_used: false,
        audit_reason: "",
    }
}

fn decision_allow_break_glass(reason: str) -> IsolationDecision
    uses []
{
    return IsolationDecision {
        allowed: true,
        err: "",
        break_glass_used: true,
        audit_reason: reason,
    }
}

fn decision_deny(code: str) -> IsolationDecision
    uses []
{
    return IsolationDecision {
        allowed: false,
        err: code,
        break_glass_used: false,
        audit_reason: "",
    }
}

// ── Constructors ──────────────────────────────────────────────────────────────

// Creates a new TenantPolicy with explicit bounds for every check.
pub fn policy_new(
    min_tenant_len: i64,
    max_tenant_len: i64,
    allowed_roles: vec[str],
    required_scopes: vec[str],
    allow_break_glass: bool,
    min_audit_reason_len: i64,
    max_audit_reason_len: i64,
) -> TenantPolicy
    uses []
{
    return TenantPolicy {
        min_tenant_len: min_tenant_len,
        max_tenant_len: max_tenant_len,
        allowed_roles: allowed_roles,
        required_scopes: required_scopes,
        allow_break_glass: allow_break_glass,
        min_audit_reason_len: min_audit_reason_len,
        max_audit_reason_len: max_audit_reason_len,
    }
}

// Creates a strict default TenantPolicy (tenant ID length 2..=64,
// audit reason length 8..=256).
pub fn policy_strict(
    allowed_roles: vec[str],
    required_scopes: vec[str],
    allow_break_glass: bool,
) -> TenantPolicy
    uses []
{
    return policy_new(
        2,
        64,
        allowed_roles,
        required_scopes,
        allow_break_glass,
        8,
        256,
    )
}

// Returns an empty fail-closed TenantContext.
pub fn context_empty() -> TenantContext
    uses []
{
    return TenantContext {
        actor_tenant: "",
        resource_tenant: "",
        actor_role: "",
        actor_scopes: [],
        platform_admin_break_glass: false,
        audit_reason: "",
    }
}

// ── Character & injection guards ──────────────────────────────────────────────

// Returns true if `s` contains CR (`\r`) or LF (`\n`).
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

fn vec_has_crlf(items: vec[str]) -> bool
    uses []
{
    let mut i = 0
    while i < items.len() {
        if has_crlf(items[i]) {
            return true
        }
        i = i + 1
    }
    return false
}

fn is_ascii_digit(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("0123456789", ch)
}

fn is_ascii_lower(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("abcdefghijklmnopqrstuvwxyz", ch)
}

fn is_ascii_lower_or_digit(ch: str) -> bool
    uses []
{
    return is_ascii_lower(ch) || is_ascii_digit(ch)
}

fn is_tenant_body_char(ch: str) -> bool
    uses []
{
    return is_ascii_lower_or_digit(ch) || str_eq(ch, "_") || str_eq(ch, "-")
}

fn vec_contains_exact_non_empty(items: vec[str], target: str) -> bool
    uses []
{
    if str_len(target) == 0 || has_crlf(target) {
        return false
    }
    let mut i = 0
    while i < items.len() {
        let candidate = items[i]
        if str_len(candidate) > 0 && !has_crlf(candidate) && str_eq(candidate, target) {
            return true
        }
        i = i + 1
    }
    return false
}

// ── Tenant ID validation ──────────────────────────────────────────────────────

// Validates `tenant_id` against `^[a-z0-9][a-z0-9_-]*$`, inclusive length
// bounds `[min_len, max_len]`, and CRLF rejection.
pub fn validate_tenant_id(tenant_id: str, min_len: i64, max_len: i64) -> IsolationDecision
    uses []
{
    if has_crlf(tenant_id) {
        return decision_deny("crlf_detected")
    }
    if min_len < 1 || max_len < min_len {
        return decision_deny("invalid_tenant_bounds")
    }
    let n = str_len(tenant_id)
    if n == 0 {
        return decision_deny("empty_tenant_id")
    }
    if n < min_len {
        return decision_deny("tenant_id_too_short")
    }
    if n > max_len {
        return decision_deny("tenant_id_too_long")
    }
    if !is_ascii_lower_or_digit(str_slice(tenant_id, 0, 1)) {
        return decision_deny("invalid_tenant_id_format")
    }
    let mut i = 1
    while i < n {
        if !is_tenant_body_char(str_slice(tenant_id, i, i + 1)) {
            return decision_deny("invalid_tenant_id_format")
        }
        i = i + 1
    }
    return decision_allow()
}

// Validates both tenant IDs and requires exact actor == resource match.
// Fail-closed with `cross_tenant_denied` on mismatch.
pub fn validate_tenant_pair(
    actor_tenant: str,
    resource_tenant: str,
    min_len: i64,
    max_len: i64,
) -> IsolationDecision
    uses []
{
    let actor_res = validate_tenant_id(actor_tenant, min_len, max_len)
    if !actor_res.allowed {
        return actor_res
    }
    let resource_res = validate_tenant_id(resource_tenant, min_len, max_len)
    if !resource_res.allowed {
        return resource_res
    }
    if !str_eq(actor_tenant, resource_tenant) {
        return decision_deny("cross_tenant_denied")
    }
    return decision_allow()
}

// ── Role & scope authorization ────────────────────────────────────────────────

// Validates that `actor_role` exactly matches an entry in `allowed_roles` and
// that `actor_scopes` contains every entry in `required_scopes`.
pub fn validate_role_and_scopes(
    actor_role: str,
    actor_scopes: vec[str],
    allowed_roles: vec[str],
    required_scopes: vec[str],
) -> IsolationDecision
    uses []
{
    if has_crlf(actor_role)
        || vec_has_crlf(actor_scopes)
        || vec_has_crlf(allowed_roles)
        || vec_has_crlf(required_scopes)
    {
        return decision_deny("crlf_detected")
    }
    if allowed_roles.len() == 0 {
        return decision_deny("empty_allowed_roles")
    }
    if str_len(actor_role) == 0 {
        return decision_deny("missing_actor_role")
    }
    if !vec_contains_exact_non_empty(allowed_roles, actor_role) {
        return decision_deny("role_not_allowed")
    }
    let mut i = 0
    while i < required_scopes.len() {
        let req = required_scopes[i]
        if str_len(req) == 0 {
            return decision_deny("invalid_required_scope")
        }
        if !vec_contains_exact_non_empty(actor_scopes, req) {
            return decision_deny("missing_required_scope")
        }
        i = i + 1
    }
    return decision_allow()
}

// ── Platform-admin break-glass validation ─────────────────────────────────────

// Validates an explicit cross-tenant platform-admin break-glass request.
// Requires `allow_break_glass == true` and a CRLF-free, non-blank audit reason
// whose trimmed length falls within `[min_reason_len, max_reason_len]`.
pub fn validate_break_glass(
    audit_reason: str,
    allow_break_glass: bool,
    min_reason_len: i64,
    max_reason_len: i64,
) -> IsolationDecision
    uses []
{
    if has_crlf(audit_reason) {
        return decision_deny("crlf_detected")
    }
    if !allow_break_glass {
        return decision_deny("break_glass_disabled")
    }
    if min_reason_len < 1 || max_reason_len < min_reason_len {
        return decision_deny("invalid_audit_reason_bounds")
    }
    let trimmed = str_trim(audit_reason)
    let n = str_len(trimmed)
    if n == 0 {
        return decision_deny("break_glass_reason_required")
    }
    if n < min_reason_len {
        return decision_deny("break_glass_reason_too_short")
    }
    if n > max_reason_len {
        return decision_deny("break_glass_reason_too_long")
    }
    return decision_allow_break_glass(trimmed)
}

// ── Full authorization decision ───────────────────────────────────────────────

// Evaluates multi-tenant authorization in strict fail-closed order:
// 1. CRLF guard across all string and list fields
// 2. Strict format and length validation of actor and resource tenant IDs
// 3. Exact role allowlist and required scope verification
// 4. Exact actor-tenant == resource-tenant match; on mismatch, allows only
//    when `platform_admin_break_glass` is true, policy permits break-glass,
//    and a valid audit reason is provided; otherwise denies with
//    `cross_tenant_denied`.
pub fn authorize_tenant_access(ctx: TenantContext, policy: TenantPolicy) -> IsolationDecision
    uses []
{
    if has_crlf(ctx.actor_tenant)
        || has_crlf(ctx.resource_tenant)
        || has_crlf(ctx.actor_role)
        || has_crlf(ctx.audit_reason)
        || vec_has_crlf(ctx.actor_scopes)
        || vec_has_crlf(policy.allowed_roles)
        || vec_has_crlf(policy.required_scopes)
    {
        return decision_deny("crlf_detected")
    }
    let actor_res = validate_tenant_id(
        ctx.actor_tenant,
        policy.min_tenant_len,
        policy.max_tenant_len,
    )
    if !actor_res.allowed {
        return actor_res
    }
    let resource_res = validate_tenant_id(
        ctx.resource_tenant,
        policy.min_tenant_len,
        policy.max_tenant_len,
    )
    if !resource_res.allowed {
        return resource_res
    }
    let auth_res = validate_role_and_scopes(
        ctx.actor_role,
        ctx.actor_scopes,
        policy.allowed_roles,
        policy.required_scopes,
    )
    if !auth_res.allowed {
        return auth_res
    }
    if str_eq(ctx.actor_tenant, ctx.resource_tenant) {
        return decision_allow()
    }
    if ctx.platform_admin_break_glass {
        return validate_break_glass(
            ctx.audit_reason,
            policy.allow_break_glass,
            policy.min_audit_reason_len,
            policy.max_audit_reason_len,
        )
    }
    return decision_deny("cross_tenant_denied")
}

// Convenience predicate returning true iff `authorize_tenant_access` allows.
pub fn is_tenant_access_allowed(ctx: TenantContext, policy: TenantPolicy) -> bool
    uses []
{
    return authorize_tenant_access(ctx, policy).allowed
}
