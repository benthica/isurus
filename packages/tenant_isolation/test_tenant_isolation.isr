mod test_tenant_isolation

import lib

fn default_policy() -> TenantPolicy {
    let mut roles: vec[str] = []
    roles.push("admin")
    roles.push("editor")
    let mut scopes: vec[str] = []
    scopes.push("orders:read")
    scopes.push("orders:write")
    return policy_strict(roles, scopes, false)
}

fn break_glass_policy() -> TenantPolicy {
    let mut roles: vec[str] = []
    roles.push("platform_admin")
    let mut scopes: vec[str] = []
    scopes.push("tenants:override")
    return policy_strict(roles, scopes, true)
}

fn valid_ctx() -> TenantContext {
    let mut scopes: vec[str] = []
    scopes.push("orders:read")
    scopes.push("orders:write")
    return TenantContext {
        actor_tenant: "acme_prod-01",
        resource_tenant: "acme_prod-01",
        actor_role: "admin",
        actor_scopes: scopes,
        platform_admin_break_glass: false,
        audit_reason: "",
    }
}

pub fn test_happy_path_same_tenant_allowed() -> bool {
    let ctx = valid_ctx()
    let pol = default_policy()
    let res = authorize_tenant_access(ctx, pol)
    return res.allowed
        && str_eq(res.err, "")
        && !res.break_glass_used
        && str_eq(res.audit_reason, "")
        && is_tenant_access_allowed(ctx, pol)
}

pub fn test_tenant_id_format_and_bounds() -> bool {
    let r_ok = validate_tenant_id("a0_b-1", 2, 64)
    let r_num_start = validate_tenant_id("9tenant", 2, 64)
    let r_min_exact = validate_tenant_id("ab", 2, 64)
    let r_max_exact = validate_tenant_id("abcd", 2, 4)
    let r_empty = validate_tenant_id("", 2, 64)
    let r_short = validate_tenant_id("a", 2, 64)
    let r_long = validate_tenant_id("abcde", 2, 4)
    let r_dash_start = validate_tenant_id("-acme", 2, 64)
    let r_under_start = validate_tenant_id("_acme", 2, 64)
    let r_upper = validate_tenant_id("Acme", 2, 64)
    let r_space = validate_tenant_id("ac me", 2, 64)
    let r_dot = validate_tenant_id("acme.prod", 2, 64)
    let r_slash = validate_tenant_id("acme/prod", 2, 64)
    let r_bad_bounds = validate_tenant_id("acme", 10, 5)
    return r_ok.allowed
        && r_num_start.allowed
        && r_min_exact.allowed
        && r_max_exact.allowed
        && !r_empty.allowed && str_eq(r_empty.err, "empty_tenant_id")
        && !r_short.allowed && str_eq(r_short.err, "tenant_id_too_short")
        && !r_long.allowed && str_eq(r_long.err, "tenant_id_too_long")
        && !r_dash_start.allowed && str_eq(r_dash_start.err, "invalid_tenant_id_format")
        && !r_under_start.allowed && str_eq(r_under_start.err, "invalid_tenant_id_format")
        && !r_upper.allowed && str_eq(r_upper.err, "invalid_tenant_id_format")
        && !r_space.allowed && str_eq(r_space.err, "invalid_tenant_id_format")
        && !r_dot.allowed && str_eq(r_dot.err, "invalid_tenant_id_format")
        && !r_slash.allowed && str_eq(r_slash.err, "invalid_tenant_id_format")
        && !r_bad_bounds.allowed && str_eq(r_bad_bounds.err, "invalid_tenant_bounds")
}

pub fn test_cross_tenant_denied_fail_closed() -> bool {
    let pol = default_policy()
    let mut scopes: vec[str] = []
    scopes.push("orders:read")
    scopes.push("orders:write")
    let ctx_diff = TenantContext {
        actor_tenant: "tenant_a",
        resource_tenant: "tenant_b",
        actor_role: "admin",
        actor_scopes: scopes,
        platform_admin_break_glass: false,
        audit_reason: "",
    }
    let ctx_prefix = TenantContext {
        actor_tenant: "acme",
        resource_tenant: "acme-admin",
        actor_role: "admin",
        actor_scopes: scopes,
        platform_admin_break_glass: false,
        audit_reason: "",
    }
    let r_pair_ok = validate_tenant_pair("acme", "acme", 2, 64)
    let r_pair_diff = validate_tenant_pair("acme", "other", 2, 64)
    let r_diff = authorize_tenant_access(ctx_diff, pol)
    let r_prefix = authorize_tenant_access(ctx_prefix, pol)
    let r_empty = authorize_tenant_access(context_empty(), pol)
    return r_pair_ok.allowed
        && !r_pair_diff.allowed && str_eq(r_pair_diff.err, "cross_tenant_denied")
        && !r_diff.allowed && str_eq(r_diff.err, "cross_tenant_denied")
        && !r_prefix.allowed && str_eq(r_prefix.err, "cross_tenant_denied")
        && !r_empty.allowed && str_eq(r_empty.err, "empty_tenant_id")
}

pub fn test_role_and_scope_checks() -> bool {
    let pol = default_policy()
    let r_ok = validate_role_and_scopes(
        "editor",
        ["orders:read", "orders:write", "extra:scope"],
        pol.allowed_roles,
        pol.required_scopes,
    )
    let r_empty_roles = validate_role_and_scopes("admin", ["orders:read"], [], ["orders:read"])
    let r_missing_role = validate_role_and_scopes("", ["orders:read", "orders:write"], pol.allowed_roles, pol.required_scopes)
    let r_bad_role = validate_role_and_scopes("viewer", ["orders:read", "orders:write"], pol.allowed_roles, pol.required_scopes)
    let r_role_case = validate_role_and_scopes("Admin", ["orders:read", "orders:write"], pol.allowed_roles, pol.required_scopes)
    let r_missing_scope = validate_role_and_scopes("admin", ["orders:read"], pol.allowed_roles, pol.required_scopes)
    let r_empty_req_scope = validate_role_and_scopes("admin", ["orders:read"], pol.allowed_roles, [""])
    let r_no_req_scopes = validate_role_and_scopes("admin", [], pol.allowed_roles, [])
    return r_ok.allowed
        && !r_empty_roles.allowed && str_eq(r_empty_roles.err, "empty_allowed_roles")
        && !r_missing_role.allowed && str_eq(r_missing_role.err, "missing_actor_role")
        && !r_bad_role.allowed && str_eq(r_bad_role.err, "role_not_allowed")
        && !r_role_case.allowed && str_eq(r_role_case.err, "role_not_allowed")
        && !r_missing_scope.allowed && str_eq(r_missing_scope.err, "missing_required_scope")
        && !r_empty_req_scope.allowed && str_eq(r_empty_req_scope.err, "invalid_required_scope")
        && r_no_req_scopes.allowed
}

pub fn test_platform_admin_break_glass_and_audit_reason() -> bool {
    let pol_bg = break_glass_policy()
    let pol_no_bg = policy_strict(["platform_admin"], ["tenants:override"], false)
    let mut scopes: vec[str] = []
    scopes.push("tenants:override")

    let ctx_bg_ok = TenantContext {
        actor_tenant: "platform",
        resource_tenant: "customer_42",
        actor_role: "platform_admin",
        actor_scopes: scopes,
        platform_admin_break_glass: true,
        audit_reason: "  INC-2026-991 emergency repair  ",
    }
    let ctx_bg_empty = TenantContext {
        actor_tenant: "platform",
        resource_tenant: "customer_42",
        actor_role: "platform_admin",
        actor_scopes: scopes,
        platform_admin_break_glass: true,
        audit_reason: "   ",
    }
    let ctx_bg_short = TenantContext {
        actor_tenant: "platform",
        resource_tenant: "customer_42",
        actor_role: "platform_admin",
        actor_scopes: scopes,
        platform_admin_break_glass: true,
        audit_reason: "oops",
    }
    let ctx_bg_same = TenantContext {
        actor_tenant: "platform",
        resource_tenant: "platform",
        actor_role: "platform_admin",
        actor_scopes: scopes,
        platform_admin_break_glass: true,
        audit_reason: "",
    }
    let r_ok = authorize_tenant_access(ctx_bg_ok, pol_bg)
    let r_disabled = authorize_tenant_access(ctx_bg_ok, pol_no_bg)
    let r_empty = authorize_tenant_access(ctx_bg_empty, pol_bg)
    let r_short = authorize_tenant_access(ctx_bg_short, pol_bg)
    let r_same = authorize_tenant_access(ctx_bg_same, pol_bg)
    let r_long = validate_break_glass("abcdefghij", true, 2, 5)
    let r_bad_bounds = validate_break_glass("valid reason", true, 10, 5)
    return r_ok.allowed
        && r_ok.break_glass_used
        && str_eq(r_ok.audit_reason, "INC-2026-991 emergency repair")
        && !r_disabled.allowed && str_eq(r_disabled.err, "break_glass_disabled")
        && !r_empty.allowed && str_eq(r_empty.err, "break_glass_reason_required")
        && !r_short.allowed && str_eq(r_short.err, "break_glass_reason_too_short")
        && r_same.allowed && !r_same.break_glass_used
        && !r_long.allowed && str_eq(r_long.err, "break_glass_reason_too_long")
        && !r_bad_bounds.allowed && str_eq(r_bad_bounds.err, "invalid_audit_reason_bounds")
}

pub fn test_break_glass_cannot_bypass_role_or_scope() -> bool {
    let pol_bg = break_glass_policy()
    let ctx_bad_role = TenantContext {
        actor_tenant: "platform",
        resource_tenant: "customer_42",
        actor_role: "support",
        actor_scopes: ["tenants:override"],
        platform_admin_break_glass: true,
        audit_reason: "INC-2026-992 investigation",
    }
    let ctx_missing_scope = TenantContext {
        actor_tenant: "platform",
        resource_tenant: "customer_42",
        actor_role: "platform_admin",
        actor_scopes: [],
        platform_admin_break_glass: true,
        audit_reason: "INC-2026-993 investigation",
    }
    let r_bad_role = authorize_tenant_access(ctx_bad_role, pol_bg)
    let r_missing_scope = authorize_tenant_access(ctx_missing_scope, pol_bg)
    return !r_bad_role.allowed && str_eq(r_bad_role.err, "role_not_allowed")
        && !r_missing_scope.allowed && str_eq(r_missing_scope.err, "missing_required_scope")
}

pub fn test_crlf_rejected_everywhere() -> bool {
    let pol = default_policy()
    let r_id = validate_tenant_id("acme\r\n", 2, 64)
    let r_actor = authorize_tenant_access(
        TenantContext {
            actor_tenant: "acme\n",
            resource_tenant: "acme",
            actor_role: "admin",
            actor_scopes: ["orders:read", "orders:write"],
            platform_admin_break_glass: false,
            audit_reason: "",
        },
        pol,
    )
    let r_resource = authorize_tenant_access(
        TenantContext {
            actor_tenant: "acme",
            resource_tenant: "acme\r",
            actor_role: "admin",
            actor_scopes: ["orders:read", "orders:write"],
            platform_admin_break_glass: false,
            audit_reason: "",
        },
        pol,
    )
    let r_role = authorize_tenant_access(
        TenantContext {
            actor_tenant: "acme",
            resource_tenant: "acme",
            actor_role: "admin\r\n",
            actor_scopes: ["orders:read", "orders:write"],
            platform_admin_break_glass: false,
            audit_reason: "",
        },
        pol,
    )
    let r_scope = authorize_tenant_access(
        TenantContext {
            actor_tenant: "acme",
            resource_tenant: "acme",
            actor_role: "admin",
            actor_scopes: ["orders:read\nX-Inject: 1", "orders:write"],
            platform_admin_break_glass: false,
            audit_reason: "",
        },
        pol,
    )
    let r_reason = authorize_tenant_access(
        TenantContext {
            actor_tenant: "platform",
            resource_tenant: "customer_42",
            actor_role: "platform_admin",
            actor_scopes: ["tenants:override"],
            platform_admin_break_glass: true,
            audit_reason: "INC-2026\r\nforged log line",
        },
        break_glass_policy(),
    )
    return has_crlf("a\rb")
        && has_crlf("a\nb")
        && !has_crlf("abc")
        && !r_id.allowed && str_eq(r_id.err, "crlf_detected")
        && !r_actor.allowed && str_eq(r_actor.err, "crlf_detected")
        && !r_resource.allowed && str_eq(r_resource.err, "crlf_detected")
        && !r_role.allowed && str_eq(r_role.err, "crlf_detected")
        && !r_scope.allowed && str_eq(r_scope.err, "crlf_detected")
        && !r_reason.allowed && str_eq(r_reason.err, "crlf_detected")
}
