mod test_csrf_policy

import lib

pub fn test_safe_method_exemptions() -> bool {
    let p = csrf_policy_default("https://app.example.com")
    let d_get = validate_csrf_request(p, "GET", "cross-site", "https://evil.example", "", "", "")
    let d_head = validate_csrf_request(p, "HEAD", "cross-site", "https://evil.example", "", "", "")
    let d_opt = validate_csrf_request(p, "OPTIONS", "cross-site", "https://evil.example", "", "", "")
    let d_lower = validate_csrf_request(p, "get", "same-origin", "https://app.example.com", "", "", "")
    let d_post = validate_csrf_request(p, "POST", "same-origin", "https://app.example.com", "", "", "")

    return is_safe_method("GET")
        && is_safe_method("HEAD")
        && is_safe_method("OPTIONS")
        && !is_safe_method("POST")
        && !is_safe_method("PUT")
        && !is_safe_method("DELETE")
        && !is_safe_method("get")
        && !is_safe_method("GET\r\n")
        && d_get.allowed && d_get.method_safe && str_eq(d_get.origin_source, "exempt") && !d_get.token_checked
        && d_head.allowed && d_head.method_safe
        && d_opt.allowed && d_opt.method_safe
        && !d_lower.allowed && d_lower.status == 403
        && !d_post.allowed && d_post.status == 403
}

pub fn test_sec_fetch_site_enforcement() -> bool {
    let tok = "abcdefghijklmnopqrstuvwxyz012345"
    let p = csrf_policy_default("https://app.example.com")
    let p_req = csrf_policy_new("https://app.example.com", 32, 256, true, true, true)

    let d_same_orig = validate_csrf_request(p, "POST", "same-origin", "https://app.example.com", "", tok, tok)
    let d_same_orig_ci = validate_csrf_request(p, "POST", "Same-Origin", "https://app.example.com", "", tok, tok)
    let d_cross = validate_csrf_request(p, "POST", "cross-site", "https://app.example.com", "", tok, tok)
    let d_same_site = validate_csrf_request(p, "POST", "same-site", "https://app.example.com", "", tok, tok)
    let d_none = validate_csrf_request(p, "POST", "none", "https://app.example.com", "", tok, tok)
    let d_unknown = validate_csrf_request(p, "POST", "other", "https://app.example.com", "", tok, tok)
    let d_missing_opt = validate_csrf_request(p, "POST", "", "https://app.example.com", "", tok, tok)
    let d_missing_req = validate_csrf_request(p_req, "POST", "", "https://app.example.com", "", tok, tok)

    return d_same_orig.allowed
        && d_same_orig_ci.allowed
        && !d_cross.allowed && d_cross.status == 403 && str_eq(d_cross.reason, "cross_site_request")
        && !d_same_site.allowed && str_eq(d_same_site.reason, "same_site_not_allowed")
        && !d_none.allowed && str_eq(d_none.reason, "sec_fetch_site_none")
        && !d_unknown.allowed && str_eq(d_unknown.reason, "invalid_sec_fetch_site")
        && d_missing_opt.allowed
        && !d_missing_req.allowed && str_eq(d_missing_req.reason, "missing_sec_fetch_site")
}

pub fn test_origin_and_referer_exact_scheme_host_port() -> bool {
    let tok = "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    let p = csrf_policy_default("https://app.example.com:8443")
    let p_no_ref = csrf_policy_new("https://app.example.com:8443", 32, 256, false, false, true)

    let ok_origin = validate_csrf_request(p, "POST", "same-origin", "https://app.example.com:8443", "", tok, tok)
    let ok_origin_ci = validate_csrf_request(p, "POST", "same-origin", "HTTPS://APP.EXAMPLE.COM:8443", "", tok, tok)
    let bad_scheme = validate_csrf_request(p, "POST", "same-origin", "http://app.example.com:8443", "", tok, tok)
    let bad_host = validate_csrf_request(p, "POST", "same-origin", "https://app.example.com.evil.com:8443", "", tok, tok)
    let bad_port = validate_csrf_request(p, "POST", "same-origin", "https://app.example.com:443", "", tok, tok)
    let missing_port = validate_csrf_request(p, "POST", "same-origin", "https://app.example.com", "", tok, tok)
    let ok_ref = validate_csrf_request(p, "PUT", "same-origin", "", "https://app.example.com:8443/settings?tab=1#top", tok, tok)
    let bad_ref = validate_csrf_request(p, "PUT", "same-origin", "", "https://evil.example.com:8443/settings", tok, tok)
    let no_ref_allowed = validate_csrf_request(p_no_ref, "POST", "same-origin", "", "https://app.example.com:8443/form", tok, tok)
    let missing_both = validate_csrf_request(p, "DELETE", "same-origin", "", "", tok, tok)

    return ok_origin.allowed && str_eq(ok_origin.origin_source, "origin")
        && ok_origin_ci.allowed
        && !bad_scheme.allowed && str_eq(bad_scheme.reason, "origin_mismatch")
        && !bad_host.allowed && str_eq(bad_host.reason, "origin_mismatch")
        && !bad_port.allowed && str_eq(bad_port.reason, "origin_mismatch")
        && !missing_port.allowed && str_eq(missing_port.reason, "origin_mismatch")
        && ok_ref.allowed && str_eq(ok_ref.origin_source, "referer")
        && !bad_ref.allowed && str_eq(bad_ref.reason, "referer_mismatch")
        && !no_ref_allowed.allowed && str_eq(no_ref_allowed.reason, "missing_origin")
        && !missing_both.allowed && str_eq(missing_both.reason, "missing_origin_and_referer")
}

pub fn test_origin_parsing_edge_cases() -> bool {
    return is_valid_origin("https://app.example.com")
        && is_valid_origin("http://localhost:8080")
        && is_valid_origin("https://[::1]:8443")
        && !is_valid_origin("")
        && !is_valid_origin("*")
        && !is_valid_origin("null")
        && !is_valid_origin("https://app.example.com/")
        && !is_valid_origin("https://app.example.com/path")
        && !is_valid_origin("https://user@app.example.com")
        && !is_valid_origin("https://app.example.com:0")
        && !is_valid_origin("https://app.example.com:70000")
        && !is_valid_origin("https://app.example.com:abc")
        && !is_valid_origin("ftp://app.example.com")
        && str_eq(extract_origin_from_referer("https://app.example.com/a/b?c=1"), "https://app.example.com")
        && str_eq(extract_origin_from_referer("https://app.example.com:8443?q=1"), "https://app.example.com:8443")
        && str_eq(extract_origin_from_referer("https://user@app.example.com/a"), "")
        && str_eq(extract_origin_from_referer("not-a-url"), "")
}

pub fn test_double_submit_token_ct_and_validation() -> bool {
    let tok_a = "0123456789abcdef_ABCDEF-012345.6~"
    let tok_b = "0123456789abcdef_ABCDEF-012345.6X"
    let short_tok = "too_short_token"
    let bad_char_tok = "0123456789abcdef!ABCDEF-012345678"

    let p = csrf_policy_default("https://app.example.com")
    let p_no_tok = csrf_policy_new("https://app.example.com", 32, 256, false, true, false)

    let ok = validate_csrf_request(p, "POST", "same-origin", "https://app.example.com", "", tok_a, tok_a)
    let mismatch = validate_csrf_request(p, "POST", "same-origin", "https://app.example.com", "", tok_a, tok_b)
    let bad_cookie = validate_csrf_request(p, "POST", "same-origin", "https://app.example.com", "", short_tok, tok_a)
    let bad_header = validate_csrf_request(p, "POST", "same-origin", "https://app.example.com", "", tok_a, bad_char_tok)
    let skip_tok = validate_csrf_request(p_no_tok, "POST", "same-origin", "https://app.example.com", "", "", "")

    return is_valid_csrf_token(tok_a, 32, 256)
        && !is_valid_csrf_token(short_tok, 32, 256)
        && !is_valid_csrf_token(bad_char_tok, 32, 256)
        && !is_valid_csrf_token("0123456789abcdef ABCDEF-012345678", 32, 256)
        && tokens_match_ct(tok_a, tok_a, 32, 256)
        && !tokens_match_ct(tok_a, tok_b, 32, 256)
        && !tokens_match_ct(short_tok, short_tok, 32, 256)
        && !tokens_match_ct(bad_char_tok, bad_char_tok, 32, 256)
        && ok.allowed && ok.token_checked
        && !mismatch.allowed && str_eq(mismatch.reason, "token_mismatch")
        && !bad_cookie.allowed && str_eq(bad_cookie.reason, "invalid_cookie_token")
        && !bad_header.allowed && str_eq(bad_header.reason, "invalid_header_token")
        && skip_tok.allowed && !skip_tok.token_checked
}

pub fn test_crlf_injection_and_invalid_policy() -> bool {
    let tok = "abcdefghijklmnopqrstuvwxyz012345"
    let p = csrf_policy_default("https://app.example.com")
    let p_crlf = csrf_policy_default("https://app.example.com\r\nX-Injected: 1")
    let p_bad_len = csrf_policy_new("https://app.example.com", 0, 64, false, true, true)
    let p_inverted = csrf_policy_new("https://app.example.com", 64, 32, false, true, true)

    let d_get_crlf = validate_csrf_request(p, "GET", "same-origin", "https://app.example.com\r\nEvil: 1", "", "", "")
    let d_method_crlf = validate_csrf_request(p, "POST\r\n", "same-origin", "https://app.example.com", "", tok, tok)
    let d_sfs_crlf = validate_csrf_request(p, "POST", "same-origin\nEvil: 1", "https://app.example.com", "", tok, tok)
    let d_ref_crlf = validate_csrf_request(p, "POST", "same-origin", "", "https://app.example.com/a\r\nB: 1", tok, tok)
    let d_tok_crlf = validate_csrf_request(p, "POST", "same-origin", "https://app.example.com", "", tok, "abcdefghijklmnopqrstuvwxyz01234\r\n")
    let d_bad_pol = validate_csrf_request(p_crlf, "POST", "same-origin", "https://app.example.com", "", tok, tok)

    return !is_policy_valid(p_crlf)
        && !is_policy_valid(p_bad_len)
        && !is_policy_valid(p_inverted)
        && !d_get_crlf.allowed && str_eq(d_get_crlf.reason, "crlf_injection")
        && !d_method_crlf.allowed && str_eq(d_method_crlf.reason, "crlf_injection")
        && !d_sfs_crlf.allowed && str_eq(d_sfs_crlf.reason, "crlf_injection")
        && !d_ref_crlf.allowed && str_eq(d_ref_crlf.reason, "crlf_injection")
        && !d_tok_crlf.allowed && str_eq(d_tok_crlf.reason, "crlf_injection")
        && !d_bad_pol.allowed && str_eq(d_bad_pol.reason, "invalid_policy")
}
