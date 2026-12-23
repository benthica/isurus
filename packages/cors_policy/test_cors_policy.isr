mod test_cors_policy

import lib

pub fn test_exact_origin_allowlist() -> bool {
    let p = cors_policy_new(
        "https://app.example.com,https://admin.example.com",
        "GET,POST,OPTIONS",
        "Content-Type,Authorization",
        true,
        600,
    )
    return origin_allowed(p, "https://app.example.com")
        && origin_allowed(p, "https://admin.example.com")
        && !origin_allowed(p, "https://evil.example.com")
        && !origin_allowed(p, "http://app.example.com")
        && !origin_allowed(p, "https://app.example.com.evil.com")
        && str_eq(match_allowed_origin(p, "https://app.example.com"), "https://app.example.com")
}

pub fn test_fail_closed_wildcard_with_credentials() -> bool {
    let p_cred = cors_policy_new("*", "GET,POST", "Content-Type", true, 300)
    let p_mixed = cors_policy_new("https://app.example.com,*", "GET", "", true, 0)
    let p_nocred = cors_policy_new("*", "GET", "", false, 0)
    let d = validate_preflight(p_cred, "https://app.example.com", "GET", "")
    let d_mixed = validate_preflight(p_mixed, "https://app.example.com", "GET", "")
    let d_nocred = validate_preflight(p_nocred, "https://app.example.com", "GET", "")

    return !is_policy_valid(p_cred)
        && !is_policy_valid(p_mixed)
        && !d.allowed
        && d.status == 403
        && str_eq(d.reason, "wildcard_with_credentials")
        && !d_mixed.allowed
        && str_eq(d_mixed.reason, "wildcard_with_credentials")
        && is_policy_valid(p_nocred)
        && d_nocred.allowed
        && str_eq(d_nocred.allow_origin, "*")
}

pub fn test_rejects_crlf_whitespace_and_trailing_slash() -> bool {
    let p = cors_policy_new(
        "https://app.example.com,https://bad.example.com/",
        "GET,POST",
        "Content-Type",
        false,
        0,
    )
    let p_crlf = cors_policy_new("https://app.example.com\r\nX-Injected: 1", "GET", "", false, 0)
    return !is_valid_origin("")
        && !is_valid_origin("*")
        && !is_valid_origin("https://app.example.com/")
        && !is_valid_origin(" https://app.example.com")
        && !is_valid_origin("https://app.example.com ")
        && !is_valid_origin("https://app.example.com\t")
        && !is_valid_origin("https://app.example.com\r\nEvil: true")
        && !is_valid_origin("https://app.example.com\nEvil: true")
        && !is_valid_origin("ftp://app.example.com")
        && !origin_allowed(p, "https://app.example.com/")
        && !origin_allowed(p, "https://bad.example.com/")
        && !origin_allowed(p, "https://bad.example.com")
        && !is_policy_valid(p_crlf)
        && !origin_allowed(p_crlf, "https://app.example.com")
}

pub fn test_method_and_header_allowlist() -> bool {
    let p = cors_policy_new(
        "https://app.example.com",
        "GET,POST,DELETE",
        "Content-Type,Authorization,X-Request-Id",
        true,
        600,
    )
    return method_allowed(p, "GET")
        && method_allowed(p, "POST")
        && method_allowed(p, "DELETE")
        && !method_allowed(p, "PUT")
        && !method_allowed(p, "get")
        && !method_allowed(p, "GET\r\n")
        && header_allowed(p, "content-type")
        && header_allowed(p, "AUTHORIZATION")
        && header_allowed(p, "x-request-id")
        && !header_allowed(p, "X-Evil")
        && !header_allowed(p, "Content-Type\r\n")
        && all_request_headers_allowed(p, "")
        && all_request_headers_allowed(p, "authorization, content-type")
        && !all_request_headers_allowed(p, "authorization, X-Evil")
        && !all_request_headers_allowed(p, "authorization\r\nX-Injected: 1")
}

pub fn test_preflight_allow_decision() -> bool {
    let p = cors_policy_new(
        "https://app.example.com",
        "GET,POST,OPTIONS",
        "Content-Type,Authorization",
        true,
        600,
    )
    let d = validate_preflight(p, "https://app.example.com", "POST", "Authorization, Content-Type")
    return d.allowed
        && d.status == 204
        && str_eq(d.allow_origin, "https://app.example.com")
        && d.allow_credentials
        && str_eq(d.allow_methods, "GET,POST,OPTIONS")
        && str_eq(d.allow_headers, "Content-Type,Authorization")
        && str_eq(d.vary, "Origin")
        && d.max_age_secs == 600
        && str_eq(d.reason, "")
}

pub fn test_preflight_deny_decisions() -> bool {
    let p = cors_policy_new(
        "https://app.example.com",
        "GET,POST",
        "Content-Type",
        true,
        600,
    )
    let d_origin = validate_preflight(p, "https://evil.example.com", "GET", "")
    let d_slash = validate_preflight(p, "https://app.example.com/", "GET", "")
    let d_method = validate_preflight(p, "https://app.example.com", "DELETE", "")
    let d_header = validate_preflight(p, "https://app.example.com", "POST", "X-Custom")
    let d_crlf = validate_preflight(p, "https://app.example.com", "POST", "Content-Type\r\nBad: 1")

    return !d_origin.allowed && d_origin.status == 403 && str_eq(d_origin.reason, "origin_not_allowed")
        && !d_slash.allowed && d_slash.status == 403 && str_eq(d_slash.reason, "invalid_origin")
        && !d_method.allowed && d_method.status == 403 && str_eq(d_method.reason, "method_not_allowed")
        && !d_header.allowed && d_header.status == 403 && str_eq(d_header.reason, "header_not_allowed")
        && !d_crlf.allowed && d_crlf.status == 403 && str_eq(d_crlf.reason, "invalid_header")
        && str_eq(d_origin.vary, "Origin")
}

pub fn test_validate_actual_request() -> bool {
    let p = cors_policy_new(
        "https://app.example.com",
        "GET,POST",
        "Content-Type",
        false,
        600,
    )
    let ok = validate_request(p, "https://app.example.com", "GET")
    let denied = validate_request(p, "https://evil.example.com", "GET")
    let headers = format_response_headers(ok)
    return ok.allowed
        && ok.status == 200
        && str_eq(ok.allow_origin, "https://app.example.com")
        && str_eq(ok.vary, "Origin")
        && !str_contains(headers, "Access-Control-Allow-Credentials")
        && str_contains(headers, "Vary: Origin\r\n")
        && !denied.allowed
        && denied.status == 403
}

pub fn test_response_header_formatting_and_vary() -> bool {
    let p = cors_policy_new(
        "https://app.example.com",
        "GET,POST",
        "Content-Type,Authorization",
        true,
        600,
    )
    let allow_d = validate_preflight(p, "https://app.example.com", "POST", "Authorization")
    let deny_d = validate_preflight(p, "https://evil.example.com", "POST", "Authorization")

    let allow_headers = format_response_headers(allow_d)
    let deny_headers = format_response_headers(deny_d)
    let allow_resp = format_preflight_response(allow_d)
    let deny_resp = format_preflight_response(deny_d)

    return str_contains(allow_headers, "Access-Control-Allow-Origin: https://app.example.com\r\n")
        && str_contains(allow_headers, "Access-Control-Allow-Credentials: true\r\n")
        && str_contains(allow_headers, "Access-Control-Allow-Methods: GET,POST\r\n")
        && str_contains(allow_headers, "Access-Control-Allow-Headers: Content-Type,Authorization\r\n")
        && str_contains(allow_headers, "Access-Control-Max-Age: 600\r\n")
        && str_contains(allow_headers, "Vary: Origin\r\n")
        && str_eq(deny_headers, "Vary: Origin\r\n")
        && !str_contains(deny_headers, "Access-Control-Allow-Origin")
        && str_starts_with(allow_resp, "HTTP/1.1 204 No Content\r\n")
        && str_starts_with(deny_resp, "HTTP/1.1 403 Forbidden\r\n")
        && str_contains(deny_resp, "Vary: Origin\r\n")
}
