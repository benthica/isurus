mod test_oauth_scope

import lib

pub fn test_parse_valid_and_dedup() -> bool
    uses []
{
    let res = parse_scopes_default("read:users  write:orders read:users admin read:users")
    let formatted = format_scopes(res.scopes)
    return res.ok
        && str_eq(res.err, "")
        && res.scopes.len() == 3
        && res.duplicate_count == 2
        && str_eq(res.scopes[0], "read:users")
        && str_eq(res.scopes[1], "write:orders")
        && str_eq(res.scopes[2], "admin")
        && str_eq(formatted, "read:users write:orders admin")
}

pub fn test_validate_rfc6749_token_rejections() -> bool
    uses []
{
    let r_ok = validate_scope_token("api:v1/orders.read-all_2", 64)
    let r_empty = validate_scope_token("", 64)
    let r_quote = validate_scope_token("read:\"users\"", 64)
    let r_backslash = validate_scope_token("read:\\users", 64)
    let r_crlf = validate_scope_token("read:users\r\nX-Inject: 1", 64)
    let r_cr = validate_scope_token("read\rusers", 64)
    let r_lf = validate_scope_token("read\nusers", 64)
    let r_tab = validate_scope_token("read\tusers", 64)
    let r_space = validate_scope_token("read users", 64)
    let r_non_ascii = validate_scope_token("read:ü", 64)
    let r_bad_len = validate_scope_token("read", 0)
    return r_ok.allowed
        && is_valid_scope_token("read:*", 64)
        && !r_empty.allowed && str_eq(r_empty.err, "empty_scope_token")
        && !r_quote.allowed && str_eq(r_quote.err, "quote_not_allowed")
        && !r_backslash.allowed && str_eq(r_backslash.err, "backslash_not_allowed")
        && !r_crlf.allowed && str_eq(r_crlf.err, "crlf_detected")
        && !r_cr.allowed && str_eq(r_cr.err, "crlf_detected")
        && !r_lf.allowed && str_eq(r_lf.err, "crlf_detected")
        && !r_tab.allowed && str_eq(r_tab.err, "control_char_detected")
        && !r_space.allowed && str_eq(r_space.err, "space_in_scope_token")
        && !r_non_ascii.allowed && str_eq(r_non_ascii.err, "invalid_scope_char")
        && !r_bad_len.allowed && str_eq(r_bad_len.err, "invalid_max_token_len")
}

pub fn test_parse_rejects_injection_and_empty() -> bool
    uses []
{
    let r_empty = parse_scopes_default("")
    let r_spaces = parse_scopes_default("   ")
    let r_quote = parse_scopes_default("read \"admin\"")
    let r_backslash = parse_scopes_default("read a\\b")
    let r_crlf = parse_scopes_default("read\r\nadmin")
    let r_tab = parse_scopes_default("read\twrite")
    return !r_empty.ok && str_eq(r_empty.err, "empty_scope_string")
        && !r_spaces.ok && str_eq(r_spaces.err, "empty_scope_string")
        && !r_quote.ok && str_eq(r_quote.err, "quote_not_allowed")
        && !r_backslash.ok && str_eq(r_backslash.err, "backslash_not_allowed")
        && !r_crlf.ok && str_eq(r_crlf.err, "crlf_detected")
        && !r_tab.ok && str_eq(r_tab.err, "control_char_detected")
}

pub fn test_max_token_count_and_length_bounds() -> bool
    uses []
{
    let pol = policy_new(3, 8, true, true)
    let r_ok = parse_scopes("a:1 b:2 c:3", pol)
    let r_too_many = parse_scopes("a:1 b:2 c:3 d:4", pol)
    let r_dup_counted = parse_scopes("a:1 b:2 a:1 a:1", pol)
    let r_tok_exact = parse_scopes("12345678", pol)
    let r_tok_long = parse_scopes("123456789", pol)
    let r_bad_max_tok = parse_scopes("a", policy_new(0, 8, true, true))
    let r_bad_max_len = parse_scopes("a", policy_new(3, 0, true, true))
    return r_ok.ok && r_ok.scopes.len() == 3
        && !r_too_many.ok && str_eq(r_too_many.err, "too_many_scopes")
        && !r_dup_counted.ok && str_eq(r_dup_counted.err, "too_many_scopes")
        && r_tok_exact.ok
        && !r_tok_long.ok && str_eq(r_tok_long.err, "scope_token_too_long")
        && !r_bad_max_tok.ok && str_eq(r_bad_max_tok.err, "invalid_max_tokens")
        && !r_bad_max_len.ok && str_eq(r_bad_max_len.err, "invalid_max_token_len")
}

pub fn test_exact_and_hierarchical_wildcard_matching() -> bool
    uses []
{
    let exact_pol = policy_exact_only(16, 64)
    return scope_matches("read:users", "read:users")
        && !scope_matches("read:users", "write:users")
        && scope_matches("admin", "orders:delete")
        && scope_matches("*", "billing:write")
        && scope_matches("read:*", "read:users")
        && scope_matches("read:*", "read:docs:all")
        && !scope_matches("read:*", "reader:users")
        && !scope_matches("read:*", "read")
        && !scope_matches("read:*", "read:")
        && !scope_matches("read:users", "read:*")
        && !scope_matches_with_policy("admin", "orders:delete", exact_pol)
        && !scope_matches_with_policy("read:*", "read:users", exact_pol)
        && scope_matches_with_policy("read:*", "read:*", exact_pol)
        && !scope_matches("read:users\n", "read:users")
        && !scope_matches("admin", "bad\"scope")
}

pub fn test_has_all_and_has_any_scopes() -> bool
    uses []
{
    let mut granted: vec[str] = []
    granted.push("read:*")
    granted.push("orders:write")

    let mut req_all_ok: vec[str] = []
    req_all_ok.push("read:users")
    req_all_ok.push("read:invoices")
    req_all_ok.push("orders:write")

    let mut req_all_miss: vec[str] = []
    req_all_miss.push("read:users")
    req_all_miss.push("orders:delete")

    let mut req_any_ok: vec[str] = []
    req_any_ok.push("billing:delete")
    req_any_ok.push("read:profile")

    let mut req_any_miss: vec[str] = []
    req_any_miss.push("billing:delete")
    req_any_miss.push("users:delete")

    let d_all = authorize_all_scopes(granted, req_all_ok, policy_default())
    let d_any = authorize_any_scope(granted, req_any_ok, policy_default())
    let d_miss = authorize_all_scopes(granted, req_all_miss, policy_default())
    let d_any_miss = authorize_any_scope(granted, req_any_miss, policy_default())

    return d_all.allowed && d_all.matched_count == 3
        && d_any.allowed && d_any.matched_count == 1
        && !d_miss.allowed && str_eq(d_miss.err, "missing_required_scope")
        && !d_any_miss.allowed && str_eq(d_any_miss.err, "missing_required_scope")
        && has_all_scopes(granted, req_all_ok)
        && !has_all_scopes(granted, req_all_miss)
        && has_any_scope(granted, req_any_ok)
        && !has_any_scope(granted, req_any_miss)
        && has_all_scopes(["admin"], req_any_miss)
}

pub fn test_fail_closed_empty_required_and_strings() -> bool
    uses []
{
    let d_all_empty = authorize_all_scopes(["admin"], [], policy_default())
    let d_any_empty = authorize_any_scope(["admin"], [], policy_default())
    return !d_all_empty.allowed
        && str_eq(d_all_empty.err, "empty_required_scopes")
        && !d_any_empty.allowed
        && str_eq(d_any_empty.err, "empty_required_scopes")
        && !has_all_scopes(["*"], [])
        && !has_any_scope(["*"], [])
        && !has_all_scopes([], ["read:users"])
        && !has_any_scope([], ["read:users"])
        && has_all_scopes_str("read:* orders:write", "read:users orders:write")
        && !has_all_scopes_str("read:*", "read:users orders:write")
        && has_any_scope_str("read:users", "billing:write read:users")
        && !has_any_scope_str("", "read:users")
        && !has_any_scope_str("admin", "")
        && !has_all_scopes_str("read:users\r\n", "read:users")
}

pub fn test_dedup_preserves_order() -> bool
    uses []
{
    let mut raw: vec[str] = []
    raw.push("b:read")
    raw.push("a:read")
    raw.push("b:read")
    raw.push("c:write")
    raw.push("a:read")
    let out = dedup_scopes(raw)
    return out.len() == 3
        && str_eq(out[0], "b:read")
        && str_eq(out[1], "a:read")
        && str_eq(out[2], "c:write")
}
