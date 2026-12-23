mod test_csp_headers

import lib

pub fn test_csp_strict_default_build() -> bool {
    let b = csp_strict_default()
    let res = csp_build(b)
    let expected = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'"
    return res.ok && str_eq(res.value, expected)
}

pub fn test_csp_rejects_crlf_and_semicolon_injection() -> bool {
    let r_crlf = csp_build(csp_add_directive(csp_new(), "script-src", "'self'\r\nX-Injected: 1"))
    let r_lf = csp_build(csp_add_directive(csp_new(), "script-src", "'self'\nX-Injected: 1"))
    let r_semi = csp_build(csp_add_directive(csp_new(), "script-src", "'self'; script-src 'unsafe-inline'"))
    let r_cr = csp_build(csp_add_directive(csp_new(), "script-src", "'self'\rbad"))
    let r_empty_val = csp_build(csp_add_directive(csp_new(), "script-src", "   "))
    return !r_crlf.ok && str_eq(r_crlf.err, "invalid_directive_value")
        && !r_lf.ok && str_eq(r_lf.err, "invalid_directive_value")
        && !r_semi.ok && str_eq(r_semi.err, "invalid_directive_value")
        && !r_cr.ok && str_eq(r_cr.err, "invalid_directive_value")
        && !r_empty_val.ok && str_eq(r_empty_val.err, "invalid_directive_value")
}

pub fn test_csp_rejects_invalid_and_duplicate_directive_names() -> bool {
    let r_empty = csp_build(csp_add_directive(csp_new(), "", "'none'"))
    let r_digit_start = csp_build(csp_add_directive(csp_new(), "1src", "'none'"))
    let r_space = csp_build(csp_add_directive(csp_new(), "script src", "'none'"))
    let b_dup = csp_add_directive(csp_add_directive(csp_new(), "default-src", "'none'"), "default-src", "'self'")
    let r_dup = csp_build(b_dup)
    let r_empty_policy = csp_build(csp_new())
    return !r_empty.ok && str_eq(r_empty.err, "invalid_directive_name")
        && !r_digit_start.ok && str_eq(r_digit_start.err, "invalid_directive_name")
        && !r_space.ok && str_eq(r_space.err, "invalid_directive_name")
        && !r_dup.ok && str_eq(r_dup.err, "duplicate_directive")
        && !r_empty_policy.ok && str_eq(r_empty_policy.err, "empty_policy")
}

pub fn test_csp_flag_and_headers() -> bool {
    let mut b = csp_add_directive(csp_new(), "default-src", "'self'")
    b = csp_add_flag(b, "upgrade-insecure-requests")
    let h_opt = csp_header(b)
    let ro_opt = csp_report_only_header(b)
    let mut ok_h = false
    match h_opt {
        Some(h) => {
            ok_h = str_eq(h.name, "Content-Security-Policy")
                && str_eq(h.value, "default-src 'self'; upgrade-insecure-requests")
        },
        None => { ok_h = false },
    }
    let mut ok_ro = false
    match ro_opt {
        Some(h) => {
            ok_ro = str_eq(h.name, "Content-Security-Policy-Report-Only")
                && str_eq(h.value, "default-src 'self'; upgrade-insecure-requests")
        },
        None => { ok_ro = false },
    }
    return ok_h && ok_ro
}

pub fn test_nonce_validation_hex_and_base64() -> bool {
    let valid_hex = is_valid_hex_nonce("0123456789abcdef0123456789ABCDEF")
    let valid_b64 = is_valid_base64_nonce("r4nd0mN0nc3Valu3+Ab/==")
    let valid_b64url = is_valid_base64_nonce("r4nd0mN0nc3Valu3-Ab_")
    let bad_short = is_valid_nonce("deadbeef")
    let bad_semi = is_valid_nonce("0123456789abcdef;evil")
    let bad_pad_mid = is_valid_base64_nonce("0123456789ab=cde")
    let bad_pad_3 = is_valid_base64_nonce("0123456789abc===")
    let bad_crlf = is_valid_nonce("0123456789abcdef\r\n")
    return valid_hex && valid_b64 && valid_b64url
        && !bad_short && !bad_semi && !bad_pad_mid && !bad_pad_3 && !bad_crlf
}

pub fn test_csp_with_nonces() -> bool {
    let mut b = csp_add_directive(csp_new(), "default-src", "'none'")
    b = csp_with_script_nonce(b, "a1b2c3d4e5f60718a1b2c3d4e5f60718")
    b = csp_with_style_nonce(b, "YWJjZGVmZ2hpamtsbW5v")
    let res = csp_build(b)
    let bad = csp_build(csp_with_script_nonce(csp_new(), "short"))
    return res.ok
        && str_contains(res.value, "script-src 'nonce-a1b2c3d4e5f60718a1b2c3d4e5f60718'")
        && str_contains(res.value, "style-src 'nonce-YWJjZGVmZ2hpamtsbW5v'")
        && !bad.ok && str_eq(bad.err, "invalid_nonce")
}

pub fn test_hsts_options_and_preload_rules() -> bool {
    let full = hsts_value(31536000, true, true)
    let basic = hsts_value(86400, false, false)
    let neg = hsts_value(-1, false, false)
    let bad_age = hsts_value(3600, true, true)
    let bad_sub = hsts_value(31536000, false, true)
    let h_opt = hsts_header(hsts_strict_options())
    let mut ok_h = false
    match h_opt {
        Some(h) => {
            ok_h = str_eq(h.name, "Strict-Transport-Security")
                && str_eq(h.value, "max-age=31536000; includeSubDomains; preload")
        },
        None => { ok_h = false },
    }
    return full.ok && str_eq(full.value, "max-age=31536000; includeSubDomains; preload")
        && basic.ok && str_eq(basic.value, "max-age=86400")
        && !neg.ok && str_eq(neg.err, "invalid_max_age")
        && !bad_age.ok && str_eq(bad_age.err, "preload_requires_min_max_age")
        && !bad_sub.ok && str_eq(bad_sub.err, "preload_requires_subdomains")
        && ok_h
}

pub fn test_standard_headers_and_validation() -> bool {
    let nosniff = x_content_type_options_nosniff()
    let deny = x_frame_options_deny()
    let same = x_frame_options_sameorigin()
    let bad_xfo = x_frame_options_header("ALLOW-FROM https://evil.example")
    let ref_ok = referrer_policy_header("strict-origin-when-cross-origin")
    let ref_bad = referrer_policy_header("no-referrer\r\nX-Bad: 1")
    let perm_bad = permissions_policy_header("camera=(); evil=1")

    let mut xfo_is_none = false
    match bad_xfo {
        Some(_) => { xfo_is_none = false },
        None => { xfo_is_none = true },
    }
    let mut ref_ok_valid = false
    match ref_ok {
        Some(h) => {
            ref_ok_valid = str_eq(h.name, "Referrer-Policy")
                && str_eq(h.value, "strict-origin-when-cross-origin")
        },
        None => { ref_ok_valid = false },
    }
    let mut ref_bad_none = false
    match ref_bad {
        Some(_) => { ref_bad_none = false },
        None => { ref_bad_none = true },
    }
    let mut perm_bad_none = false
    match perm_bad {
        Some(_) => { perm_bad_none = false },
        None => { perm_bad_none = true },
    }

    return str_eq(nosniff.name, "X-Content-Type-Options")
        && str_eq(nosniff.value, "nosniff")
        && str_eq(deny.name, "X-Frame-Options")
        && str_eq(deny.value, "DENY")
        && str_eq(same.value, "SAMEORIGIN")
        && xfo_is_none
        && ref_ok_valid
        && ref_bad_none
        && perm_bad_none
}

pub fn test_strict_api_headers_bundle_and_format() -> bool {
    let headers = strict_api_headers()
    if headers.len() != 6 {
        return false
    }
    let formatted = format_headers_crlf(headers)
    return str_contains(formatted, "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'\r\n")
        && str_contains(formatted, "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\r\n")
        && str_contains(formatted, "X-Content-Type-Options: nosniff\r\n")
        && str_contains(formatted, "Referrer-Policy: no-referrer\r\n")
        && str_contains(formatted, "X-Frame-Options: DENY\r\n")
        && str_contains(formatted, "Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()\r\n")
}
