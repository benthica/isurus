mod test_http_security_headers

import lib

pub fn test_strict_api_preset() -> bool uses [] {
    let hs = strict_api_headers()
    let block = format_headers_crlf(hs)
    return hs.len() == 6
        && str_eq(hs[0].name, "Content-Security-Policy")
        && str_eq(hs[0].value, "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
        && str_eq(hs[1].name, "Strict-Transport-Security")
        && str_eq(hs[1].value, "max-age=31536000; includeSubDomains; preload")
        && str_eq(hs[2].name, "X-Content-Type-Options")
        && str_eq(hs[2].value, "nosniff")
        && str_eq(hs[3].name, "X-Frame-Options")
        && str_eq(hs[3].value, "DENY")
        && str_eq(hs[4].name, "Referrer-Policy")
        && str_eq(hs[4].value, "no-referrer")
        && str_eq(hs[5].name, "Permissions-Policy")
        && str_contains(hs[5].value, "camera=()")
        && block.ok
}

pub fn test_strict_web_preset() -> bool uses [] {
    let hs = strict_web_headers()
    let block = format_headers_crlf(hs)
    return hs.len() == 6
        && str_eq(hs[0].name, "Content-Security-Policy")
        && str_contains(hs[0].value, "default-src 'self'")
        && str_contains(hs[0].value, "object-src 'none'")
        && str_eq(hs[1].value, "max-age=31536000; includeSubDomains; preload")
        && str_eq(hs[2].value, "nosniff")
        && str_eq(hs[3].value, "DENY")
        && str_eq(hs[4].value, "strict-origin-when-cross-origin")
        && block.ok
}

pub fn test_hsts_builder_and_preload_rules() -> bool uses [] {
    let ok_basic = build_hsts_value(86400, false, false)
    let ok_sub = build_hsts_value(86400, true, false)
    let ok_preload = build_hsts_value(31536000, true, true)
    let bad_neg = build_hsts_value(-1, false, false)
    let bad_ovf = build_hsts_value(2147483648, false, false)
    let bad_preload_sub = build_hsts_value(31536000, false, true)
    let bad_preload_age = build_hsts_value(86400, true, true)
    let h_ok = hsts_header(63072000, true, true)
    let h_bad = hsts_header(100, true, true)
    return ok_basic.ok && str_eq(ok_basic.value, "max-age=86400")
        && ok_sub.ok && str_eq(ok_sub.value, "max-age=86400; includeSubDomains")
        && ok_preload.ok && str_eq(ok_preload.value, "max-age=31536000; includeSubDomains; preload")
        && !bad_neg.ok && str_eq(bad_neg.err, "negative_max_age")
        && !bad_ovf.ok && str_eq(bad_ovf.err, "overflow_max_age")
        && !bad_preload_sub.ok && str_eq(bad_preload_sub.err, "preload_requires_subdomains")
        && !bad_preload_age.ok && str_eq(bad_preload_age.err, "preload_max_age_too_low")
        && h_ok.ok && str_eq(h_ok.header.name, "Strict-Transport-Security")
        && !h_bad.ok && str_eq(h_bad.err, "preload_max_age_too_low")
}

pub fn test_hsts_validator() -> bool uses [] {
    let ok = validate_hsts_value("max-age=31536000; includeSubDomains; preload")
    let ok_case = validate_hsts_value("MAX-AGE=600; includesubdomains")
    let bad_missing = validate_hsts_value("includeSubDomains")
    let bad_dup = validate_hsts_value("max-age=10; max-age=20")
    let bad_unknown = validate_hsts_value("max-age=10; foo=bar")
    let bad_ovf = validate_hsts_value("max-age=99999999999999999999")
    let bad_crlf = validate_hsts_value("max-age=10\r\nX-Evil: 1")
    return ok.ok && str_eq(ok.value, "max-age=31536000; includeSubDomains; preload")
        && ok_case.ok && str_eq(ok_case.value, "max-age=600; includeSubDomains")
        && !bad_missing.ok && str_eq(bad_missing.err, "missing_max_age")
        && !bad_dup.ok && str_eq(bad_dup.err, "duplicate_max_age")
        && !bad_unknown.ok && str_eq(bad_unknown.err, "unknown_hsts_directive")
        && !bad_ovf.ok && str_eq(bad_ovf.err, "invalid_max_age")
        && !bad_crlf.ok && str_eq(bad_crlf.err, "crlf_injection")
}

pub fn test_csp_builder_and_validator() -> bool uses [] {
    let ok = validate_csp_value(csp_strict_api_value())
    let ok_trailing = validate_csp_value("default-src 'self';")
    let bad_empty = validate_csp_value("   ")
    let bad_mid_empty = validate_csp_value("default-src 'self'; ; base-uri 'none'")
    let bad_name = validate_csp_value("bad:name 'none'")
    let bad_crlf = validate_csp_value("default-src 'none'\r\nX-Evil: 1")
    let appended = csp_append_directive(csp_strict_api_value(), "Script-Src", "'self'")
    let bad_semi = csp_append_directive(csp_strict_api_value(), "img-src", "'self'; evil")
    let h = csp_header("default-src 'none'")
    return ok.ok
        && ok_trailing.ok
        && !bad_empty.ok && str_eq(bad_empty.err, "empty_csp")
        && !bad_mid_empty.ok && str_eq(bad_mid_empty.err, "empty_csp_directive")
        && !bad_name.ok && str_eq(bad_name.err, "invalid_csp_directive_name")
        && !bad_crlf.ok && str_eq(bad_crlf.err, "crlf_injection")
        && appended.ok && str_contains(appended.value, "; script-src 'self'")
        && !bad_semi.ok && str_eq(bad_semi.err, "invalid_csp_directive_value")
        && h.ok && str_eq(h.header.name, "Content-Security-Policy")
}

pub fn test_nosniff_and_frame_options() -> bool uses [] {
    let ns = x_content_type_options_nosniff()
    let ns_ok = validate_x_content_type_options("NoSniff")
    let ns_bad = validate_x_content_type_options("sniff")
    let ns_crlf = validate_x_content_type_options("nosniff\nX-Bad: 1")

    let fo_deny = validate_x_frame_options("deny")
    let fo_same = validate_x_frame_options("SameOrigin")
    let fo_bad = validate_x_frame_options("ALLOW-FROM https://evil.test")
    let fo_h = x_frame_options_header("SAMEORIGIN")
    return str_eq(ns.name, "X-Content-Type-Options")
        && str_eq(ns.value, "nosniff")
        && ns_ok.ok && str_eq(ns_ok.value, "nosniff")
        && !ns_bad.ok && str_eq(ns_bad.err, "invalid_x_content_type_options")
        && !ns_crlf.ok && str_eq(ns_crlf.err, "crlf_injection")
        && fo_deny.ok && str_eq(fo_deny.value, "DENY")
        && fo_same.ok && str_eq(fo_same.value, "SAMEORIGIN")
        && !fo_bad.ok && str_eq(fo_bad.err, "invalid_x_frame_options")
        && fo_h.ok && str_eq(fo_h.header.value, "SAMEORIGIN")
}

pub fn test_referrer_and_permissions_policy() -> bool uses [] {
    let rp_ok = validate_referrer_policy("Strict-Origin-When-Cross-Origin")
    let rp_no = validate_referrer_policy("no-referrer")
    let rp_bad = validate_referrer_policy("always-leak")
    let rp_h = referrer_policy_header("same-origin")

    let pp_ok = validate_permissions_policy(permissions_policy_strict_value())
    let pp_bad_empty = validate_permissions_policy("")
    let pp_bad_entry = validate_permissions_policy("camera")
    let pp_bad_comma = validate_permissions_policy("camera=(), , usb=()")
    let pp_bad_crlf = validate_permissions_policy("camera=()\r\nX-Evil: 1")
    let pp_h = permissions_policy_header("geolocation=(), camera=()")
    return rp_ok.ok && str_eq(rp_ok.value, "strict-origin-when-cross-origin")
        && rp_no.ok && str_eq(rp_no.value, "no-referrer")
        && !rp_bad.ok && str_eq(rp_bad.err, "invalid_referrer_policy")
        && rp_h.ok && str_eq(rp_h.header.value, "same-origin")
        && pp_ok.ok
        && !pp_bad_empty.ok && str_eq(pp_bad_empty.err, "empty_permissions_policy")
        && !pp_bad_entry.ok && str_eq(pp_bad_entry.err, "invalid_permissions_entry")
        && !pp_bad_comma.ok && str_eq(pp_bad_comma.err, "empty_permissions_entry")
        && !pp_bad_crlf.ok && str_eq(pp_bad_crlf.err, "crlf_injection")
        && pp_h.ok && str_eq(pp_h.header.name, "Permissions-Policy")
}

pub fn test_crlf_control_rejection_and_header_formatting() -> bool uses [] {
    let bad_tab = make_header("X-Test", "ok\tvalue")
    let bad_name = make_header("Bad Name", "ok")
    let bad_crlf = make_header("X-Test", "a\r\nb")
    let bad_lf = make_header("X-Test\nEvil", "a")
    let ok_h = make_header("X-Custom", "  safe  ")

    let mut good_list: vec[Header] = []
    good_list.push(x_content_type_options_nosniff())
    good_list.push(x_frame_options_deny())
    let crlf_block = format_headers_crlf(good_list)
    let lf_block = format_headers_lf(good_list)

    let mut bad_list: vec[Header] = []
    bad_list.push(x_content_type_options_nosniff())
    bad_list.push(Header { name: "X-Evil", value: "1\r\nSet-Cookie: pwn=1" })
    let bad_block = format_headers_crlf(bad_list)

    return !bad_tab.ok && str_eq(bad_tab.err, "control_char")
        && !bad_name.ok && str_eq(bad_name.err, "invalid_header_name")
        && !bad_crlf.ok && str_eq(bad_crlf.err, "crlf_injection")
        && !bad_lf.ok && str_eq(bad_lf.err, "crlf_injection")
        && ok_h.ok && str_eq(ok_h.header.value, "safe")
        && crlf_block.ok && str_eq(crlf_block.value, "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n")
        && lf_block.ok && str_eq(lf_block.value, "X-Content-Type-Options: nosniff\nX-Frame-Options: DENY\n")
        && !bad_block.ok && str_eq(bad_block.err, "crlf_injection")
}
