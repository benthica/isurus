mod test_http_redirect_guard

import lib

pub fn test_allows_single_slash_relative_paths() -> bool uses [] {
    let r1 = validate_redirect_target("/")
    let r2 = validate_redirect_target("/dashboard")
    let r3 = validate_redirect_target("/items?id=1")
    let r4 = validate_redirect_target("/account/settings?tab=security#2fa")
    let r5 = validate_redirect_target("/api/v1/export.csv")

    return r1.ok && r1.is_relative && str_eq(r1.target, "/") && str_eq(r1.host, "") && str_eq(r1.error, "")
        && r2.ok && r2.is_relative && str_eq(r2.target, "/dashboard")
        && r3.ok && r3.is_relative && str_eq(r3.target, "/items?id=1")
        && r4.ok && r4.is_relative
        && r5.ok && r5.is_relative
        && is_safe_redirect_target("/dashboard")
        && str_eq(sanitize_redirect_target("/items?id=1", "/home"), "/items?id=1")
}

pub fn test_rejects_protocol_relative_and_backslash_bypasses() -> bool uses [] {
    let p1 = validate_redirect_target("//evil.com")
    let p2 = validate_redirect_target("//evil.com/path")
    let p3 = validate_redirect_target("///evil.com")
    let p4 = validate_redirect_target("/%2fevil.com")
    let p5 = validate_redirect_target("/%2Fevil.com")
    let b1 = validate_redirect_target("/\\evil.com")
    let b2 = validate_redirect_target("\\/evil.com")
    let b3 = validate_redirect_target("\\\\evil.com")
    let b4 = validate_redirect_target("/%5cevil.com")
    let b5 = validate_redirect_target("%5cevil.com")

    return !p1.ok && str_eq(p1.error, "protocol_relative")
        && !p2.ok && str_eq(p2.error, "protocol_relative")
        && !p3.ok && str_eq(p3.error, "protocol_relative")
        && !p4.ok && str_eq(p4.error, "protocol_relative")
        && !p5.ok && str_eq(p5.error, "protocol_relative")
        && !b1.ok && str_eq(b1.error, "backslash_not_allowed")
        && !b2.ok && str_eq(b2.error, "backslash_not_allowed")
        && !b3.ok && str_eq(b3.error, "backslash_not_allowed")
        && !b4.ok && str_eq(b4.error, "backslash_not_allowed")
        && !b5.ok && str_eq(b5.error, "backslash_not_allowed")
        && str_eq(sanitize_redirect_target("//evil.com", "/home"), "/home")
}

pub fn test_rejects_dangerous_schemes_and_bare_hosts() -> bool uses [] {
    let s1 = validate_redirect_target("javascript:alert(1)")
    let s2 = validate_redirect_target("JaVaScRiPt:alert(1)")
    let s3 = validate_redirect_target("data:text/html,<script>alert(1)</script>")
    let s4 = validate_redirect_target("vbscript:msgbox(1)")
    let s5 = validate_redirect_target("file:///etc/passwd")
    let s6 = validate_redirect_target("http://example.com/path")
    let s7 = validate_redirect_target("https://example.com/path")
    let s8 = validate_redirect_target("evil.com/path")
    let s9 = validate_redirect_target(" //evil.com")
    let s10 = validate_redirect_target(" javascript:alert(1)")

    return !s1.ok && str_eq(s1.error, "disallowed_scheme")
        && !s2.ok && str_eq(s2.error, "disallowed_scheme")
        && !s3.ok && str_eq(s3.error, "disallowed_scheme")
        && !s4.ok && str_eq(s4.error, "disallowed_scheme")
        && !s5.ok && str_eq(s5.error, "disallowed_scheme")
        && !s6.ok && str_eq(s6.error, "disallowed_scheme")
        && !s7.ok && str_eq(s7.error, "disallowed_scheme")
        && !s8.ok && str_eq(s8.error, "invalid_target")
        && !s9.ok && str_eq(s9.error, "invalid_target")
        && !s10.ok && str_eq(s10.error, "invalid_target")
}

pub fn test_absolute_https_host_allowlist_and_userinfo() -> bool uses [] {
    let mut hosts: vec[str] = []
    hosts.push("app.example.com")
    hosts.push("docs.example.org.")
    let policy = redirect_policy_with_hosts(hosts)

    let ok1 = validate_redirect_target_with_policy("https://app.example.com/dashboard", policy)
    let ok2 = validate_redirect_target_with_policy("HTTPS://APP.EXAMPLE.COM:443/ok?a=1", policy)
    let ok3 = validate_redirect_target_with_policy("https://docs.example.org/guide", policy)
    let ok_rel = validate_redirect_target_with_policy("/local/path", policy)

    let bad_http = validate_redirect_target_with_policy("http://app.example.com/dashboard", policy)
    let bad_sub = validate_redirect_target_with_policy("https://evil.app.example.com/", policy)
    let bad_suffix = validate_redirect_target_with_policy("https://app.example.com.evil.com/", policy)
    let bad_user1 = validate_redirect_target_with_policy("https://app.example.com@evil.com/", policy)
    let bad_user2 = validate_redirect_target_with_policy("https://user:pass@app.example.com/", policy)
    let bad_user3 = validate_redirect_target_with_policy("https://app.example.com%40evil.com/", policy)
    let bad_port = validate_redirect_target_with_policy("https://app.example.com:8443/", policy)
    let bad_bs = validate_redirect_target_with_policy("https://app.example.com\\@evil.com/", policy)
    let bad_bs_enc = validate_redirect_target_with_policy("https://app.example.com%5c@evil.com/", policy)
    let bad_auth = validate_redirect_target_with_policy("https:/app.example.com/", policy)
    let bad_empty_host = validate_redirect_target_with_policy("https:///path", policy)

    return ok1.ok && !ok1.is_relative && str_eq(ok1.host, "app.example.com")
        && ok2.ok && !ok2.is_relative && str_eq(ok2.host, "app.example.com")
        && ok3.ok && !ok3.is_relative && str_eq(ok3.host, "docs.example.org")
        && ok_rel.ok && ok_rel.is_relative
        && is_safe_redirect_target_with_policy("https://app.example.com/ok", policy)
        && !bad_http.ok && str_eq(bad_http.error, "disallowed_scheme")
        && !bad_sub.ok && str_eq(bad_sub.error, "disallowed_host")
        && !bad_suffix.ok && str_eq(bad_suffix.error, "disallowed_host")
        && !bad_user1.ok && str_eq(bad_user1.error, "userinfo_not_allowed")
        && !bad_user2.ok && str_eq(bad_user2.error, "userinfo_not_allowed")
        && !bad_user3.ok && str_eq(bad_user3.error, "userinfo_not_allowed")
        && !bad_port.ok && str_eq(bad_port.error, "invalid_port")
        && !bad_bs.ok && str_eq(bad_bs.error, "backslash_not_allowed")
        && !bad_bs_enc.ok && str_eq(bad_bs_enc.error, "invalid_authority")
        && !bad_auth.ok && str_eq(bad_auth.error, "invalid_authority")
        && !bad_empty_host.ok && str_eq(bad_empty_host.error, "missing_host")
        && is_host_in_allowlist("APP.EXAMPLE.COM.", hosts)
        && !is_host_in_allowlist("evil.com", hosts)
}

pub fn test_length_cap_and_crlf_control_rejection() -> bool uses [] {
    let hosts: vec[str] = []
    let short_policy = redirect_policy_new(10, false, hosts)

    let empty = validate_redirect_target("")
    let too_long = validate_redirect_target_with_policy("/dashboard/settings", short_policy)
    let neg_cap = validate_redirect_target_with_policy("/a", redirect_policy_new(-5, false, hosts))
    let exact = validate_redirect_target_with_policy("/123456789", short_policy)

    let crlf1 = validate_redirect_target("/ok\r\nLocation: https://evil.com")
    let crlf2 = validate_redirect_target("/ok\nX-Injected: 1")
    let crlf3 = validate_redirect_target("/ok%0D%0ALocation:https://evil.com")
    let crlf4 = validate_redirect_target("/ok%0aX-Injected:1")
    let ctl1 = validate_redirect_target("/ok\tpath")
    let ctl2 = validate_redirect_target("/ok%00path")

    return !empty.ok && str_eq(empty.error, "empty_target")
        && !too_long.ok && str_eq(too_long.error, "target_too_long")
        && !neg_cap.ok && str_eq(neg_cap.error, "target_too_long")
        && exact.ok
        && !crlf1.ok && str_eq(crlf1.error, "crlf_injection")
        && !crlf2.ok && str_eq(crlf2.error, "crlf_injection")
        && !crlf3.ok && str_eq(crlf3.error, "crlf_injection")
        && !crlf4.ok && str_eq(crlf4.error, "crlf_injection")
        && !ctl1.ok && str_eq(ctl1.error, "control_char")
        && !ctl2.ok && str_eq(ctl2.error, "control_char")
}
