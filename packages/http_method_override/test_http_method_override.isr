mod test_http_method_override

import lib

pub fn test_post_override_allowlist() -> bool
    uses []
{
    let d_put = resolve_method_override_default("POST", "PUT")
    let d_patch = resolve_method_override_default("POST", "PATCH")
    let d_del = resolve_method_override_default("POST", "DELETE")
    let d_no_hdr = resolve_method_override_default("POST", "")

    return d_put.allowed && d_put.status == 200 && d_put.overridden
        && str_eq(d_put.effective_method, "PUT")
        && !d_put.safe && d_put.idempotent && d_put.csrf_required
        && d_patch.allowed && d_patch.status == 200 && d_patch.overridden
        && str_eq(d_patch.effective_method, "PATCH")
        && !d_patch.safe && !d_patch.idempotent && d_patch.csrf_required
        && d_del.allowed && d_del.status == 200 && d_del.overridden
        && str_eq(d_del.effective_method, "DELETE")
        && !d_del.safe && d_del.idempotent && d_del.csrf_required
        && d_no_hdr.allowed && !d_no_hdr.overridden
        && str_eq(d_no_hdr.effective_method, "POST")
        && !d_no_hdr.safe && !d_no_hdr.idempotent && d_no_hdr.csrf_required
}

pub fn test_never_escalate_from_get_head_or_non_post() -> bool
    uses []
{
    let d_get_put = resolve_method_override_default("GET", "PUT")
    let d_get_del = resolve_method_override_default("GET", "DELETE")
    let d_get_patch = resolve_method_override_default("GET", "PATCH")
    let d_head_del = resolve_method_override_default("HEAD", "DELETE")
    let d_opt_put = resolve_method_override_default("OPTIONS", "PUT")
    let d_put_del = resolve_method_override_default("PUT", "DELETE")
    let d_patch_del = resolve_method_override_default("PATCH", "DELETE")
    let d_del_put = resolve_method_override_default("DELETE", "PUT")

    return !d_get_put.allowed && d_get_put.status == 403 && str_eq(d_get_put.reason, "override_base_not_post")
        && !d_get_del.allowed && d_get_del.status == 403
        && !d_get_patch.allowed && d_get_patch.status == 403
        && !d_head_del.allowed && d_head_del.status == 403 && str_eq(d_head_del.reason, "override_base_not_post")
        && !d_opt_put.allowed && d_opt_put.status == 403
        && !d_put_del.allowed && d_put_del.status == 403
        && !d_patch_del.allowed && d_patch_del.status == 403
        && !d_del_put.allowed && d_del_put.status == 403
}

pub fn test_reject_disallowed_override_targets() -> bool
    uses []
{
    let d_post_get = resolve_method_override_default("POST", "GET")
    let d_post_head = resolve_method_override_default("POST", "HEAD")
    let d_post_opt = resolve_method_override_default("POST", "OPTIONS")
    let d_post_post = resolve_method_override_default("POST", "POST")

    let p_put_only = method_override_policy_new(true, true, false, false, false, false)
    let d_allow_put = resolve_method_override(p_put_only, "POST", "PUT")
    let d_deny_patch = resolve_method_override(p_put_only, "POST", "PATCH")
    let d_deny_del = resolve_method_override(p_put_only, "POST", "DELETE")

    let p_off = method_override_policy_disabled()
    let d_off = resolve_method_override(p_off, "POST", "PUT")
    let d_off_plain = resolve_method_override(p_off, "GET", "")

    return !d_post_get.allowed && d_post_get.status == 403 && str_eq(d_post_get.reason, "override_target_not_allowed")
        && !d_post_head.allowed && d_post_head.status == 403
        && !d_post_opt.allowed && d_post_opt.status == 403
        && !d_post_post.allowed && d_post_post.status == 403
        && d_allow_put.allowed && str_eq(d_allow_put.effective_method, "PUT")
        && !d_deny_patch.allowed && d_deny_patch.status == 403
        && !d_deny_del.allowed && d_deny_del.status == 403
        && !d_off.allowed && d_off.status == 403 && str_eq(d_off.reason, "override_disabled")
        && d_off_plain.allowed && str_eq(d_off_plain.effective_method, "GET")
}

pub fn test_reject_trace_connect_and_unknown_methods() -> bool
    uses []
{
    let d_base_trace = resolve_method_override_default("TRACE", "")
    let d_base_conn = resolve_method_override_default("CONNECT", "")
    let d_base_unk = resolve_method_override_default("FOOBAR", "")
    let d_base_prop = resolve_method_override_default("PROPFIND", "")

    let d_ovr_trace = resolve_method_override_default("POST", "TRACE")
    let d_ovr_conn = resolve_method_override_default("POST", "CONNECT")
    let d_ovr_unk = resolve_method_override_default("POST", "MERGE")

    return is_forbidden_method("TRACE")
        && is_forbidden_method("CONNECT")
        && !is_forbidden_method("GET")
        && !is_known_method("TRACE")
        && !is_known_method("CONNECT")
        && !is_known_method("FOOBAR")
        && !d_base_trace.allowed && d_base_trace.status == 405 && str_eq(d_base_trace.reason, "forbidden_method")
        && !d_base_conn.allowed && d_base_conn.status == 405 && str_eq(d_base_conn.reason, "forbidden_method")
        && !d_base_unk.allowed && d_base_unk.status == 405 && str_eq(d_base_unk.reason, "unknown_method")
        && !d_base_prop.allowed && d_base_prop.status == 405 && str_eq(d_base_prop.reason, "unknown_method")
        && !d_ovr_trace.allowed && d_ovr_trace.status == 405 && str_eq(d_ovr_trace.reason, "forbidden_override_method")
        && !d_ovr_conn.allowed && d_ovr_conn.status == 405 && str_eq(d_ovr_conn.reason, "forbidden_override_method")
        && !d_ovr_unk.allowed && d_ovr_unk.status == 405 && str_eq(d_ovr_unk.reason, "unknown_override_method")
}

pub fn test_crlf_and_control_character_rejection() -> bool
    uses []
{
    let d_base_crlf = resolve_method_override_default("POST\r\n", "PUT")
    let d_ovr_crlf = resolve_method_override_default("POST", "PUT\r\nX-Injected: 1")
    let d_ovr_lf = resolve_method_override_default("POST", "DELETE\n")
    let d_base_tab = resolve_method_override_default("POST\t", "")
    let d_ovr_tab = resolve_method_override_default("POST", "\tPUT")
    let d_ovr_space = resolve_method_override_default("POST", " PUT ")
    let d_ovr_lower = resolve_method_override_default("POST", "put")
    let d_base_empty = resolve_method_override_default("", "")
    let d_base_lower = resolve_method_override_default("get", "")

    return has_crlf("POST\r\n")
        && has_crlf("PUT\n")
        && !has_crlf("PUT")
        && has_control_or_non_ascii("PUT\t")
        && !has_control_or_non_ascii("PUT")
        && !d_base_crlf.allowed && d_base_crlf.status == 400 && str_eq(d_base_crlf.reason, "crlf_injection")
        && !d_ovr_crlf.allowed && d_ovr_crlf.status == 400 && str_eq(d_ovr_crlf.reason, "crlf_injection")
        && !d_ovr_lf.allowed && d_ovr_lf.status == 400 && str_eq(d_ovr_lf.reason, "crlf_injection")
        && !d_base_tab.allowed && d_base_tab.status == 400 && str_eq(d_base_tab.reason, "control_char")
        && !d_ovr_tab.allowed && d_ovr_tab.status == 400 && str_eq(d_ovr_tab.reason, "control_char")
        && !d_ovr_space.allowed && d_ovr_space.status == 400 && str_eq(d_ovr_space.reason, "invalid_override_method")
        && !d_ovr_lower.allowed && d_ovr_lower.status == 400 && str_eq(d_ovr_lower.reason, "invalid_override_method")
        && !d_base_empty.allowed && d_base_empty.status == 400 && str_eq(d_base_empty.reason, "invalid_method")
        && !d_base_lower.allowed && d_base_lower.status == 400 && str_eq(d_base_lower.reason, "invalid_method")
}

pub fn test_optional_lowercase_and_space_trim_policy() -> bool
    uses []
{
    let p_flex = method_override_policy_new(true, true, true, true, true, true)
    let d_lower = resolve_method_override(p_flex, "POST", "patch")
    let d_spaced = resolve_method_override(p_flex, "POST", "  delete  ")
    let d_only_spaces = resolve_method_override(p_flex, "POST", "   ")
    let d_tab_still_rejected = resolve_method_override(p_flex, "POST", "\tdelete")
    let d_base_lower_still_rejected = resolve_method_override(p_flex, "post", "put")

    return d_lower.allowed && d_lower.overridden && str_eq(d_lower.effective_method, "PATCH")
        && d_spaced.allowed && d_spaced.overridden && str_eq(d_spaced.effective_method, "DELETE")
        && !d_only_spaces.allowed && d_only_spaces.status == 400
        && !d_tab_still_rejected.allowed && d_tab_still_rejected.status == 400 && str_eq(d_tab_still_rejected.reason, "control_char")
        && !d_base_lower_still_rejected.allowed && d_base_lower_still_rejected.status == 400
}

pub fn test_safe_idempotent_and_csrf_classifiers() -> bool
    uses []
{
    return is_safe_method("GET")
        && is_safe_method("HEAD")
        && is_safe_method("OPTIONS")
        && !is_safe_method("POST")
        && !is_safe_method("PUT")
        && !is_safe_method("PATCH")
        && !is_safe_method("DELETE")
        && !is_safe_method("TRACE")
        && !is_safe_method("CONNECT")
        && !is_safe_method("get")
        && !is_safe_method("GET\r\n")
        && is_idempotent_method("GET")
        && is_idempotent_method("HEAD")
        && is_idempotent_method("OPTIONS")
        && is_idempotent_method("PUT")
        && is_idempotent_method("DELETE")
        && !is_idempotent_method("POST")
        && !is_idempotent_method("PATCH")
        && !is_idempotent_method("TRACE")
        && !is_idempotent_method("CONNECT")
        && !is_idempotent_method("UNKNOWN")
        && !requires_csrf_check("GET")
        && !requires_csrf_check("HEAD")
        && !requires_csrf_check("OPTIONS")
        && requires_csrf_check("POST")
        && requires_csrf_check("PUT")
        && requires_csrf_check("PATCH")
        && requires_csrf_check("DELETE")
        && requires_csrf_check("TRACE")
        && requires_csrf_check("CONNECT")
        && requires_csrf_check("get")
        && requires_csrf_check("UNKNOWN")
}
