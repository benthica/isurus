mod test_http_client

import lib

pub fn test_has_crlf() -> bool {
    return !has_crlf("")
        && !has_crlf("api.example.com")
        && !has_crlf("/v1/users?active=true")
        && has_crlf("bad\rhost")
        && has_crlf("bad\nhost")
        && has_crlf("bad\r\nX-Evil: 1")
}

pub fn test_build_get_request_with_and_without_token() -> bool {
    let mut ok = true
    match build_get_request("api.example.com", "/v1/health", "") {
        Ok(req) => {
            if !str_eq(req, "GET /v1/health HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n") {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }
    match build_get_request("api.example.com", "/v1/me", "tok_123") {
        Ok(req) => {
            let expected = "GET /v1/me HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer tok_123\r\nConnection: close\r\n\r\n"
            if !str_eq(req, expected) {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }
    // Empty path defaults to "/".
    match build_get_request("api.example.com", "", "") {
        Ok(req) => {
            if !str_starts_with(req, "GET / HTTP/1.1\r\n") {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }
    return ok
}

pub fn test_build_post_json_request_content_length_and_auth() -> bool {
    let mut ok = true
    let body = "{\"event\":\"paid\",\"amount\":42}"
    // Length of {"event":"paid","amount":42} is 28 bytes.
    match build_post_json_request("hooks.example.com", "/webhook", body, "secret-xyz") {
        Ok(req) => {
            let expected = "POST /webhook HTTP/1.1\r\nHost: hooks.example.com\r\nAuthorization: Bearer secret-xyz\r\nContent-Type: application/json\r\nContent-Length: 28\r\nConnection: close\r\n\r\n{\"event\":\"paid\",\"amount\":42}"
            if !str_eq(req, expected) {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }
    // Empty JSON body has Content-Length: 0 and omits Authorization when token is empty.
    match build_post_json_request("hooks.example.com", "/ping", "", "") {
        Ok(req) => {
            if !str_contains(req, "Content-Type: application/json\r\n")
                || !str_contains(req, "Content-Length: 0\r\n")
                || str_contains(req, "Authorization:") {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }
    // Body containing newline is allowed and counted accurately in Content-Length.
    let multiline = "{\n\"a\":1\n}"
    match build_post_json_request("hooks.example.com", "/multi", multiline, "") {
        Ok(req) => {
            if !str_contains(req, "Content-Length: 9\r\n")
                || !str_ends_with(req, multiline) {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }
    return ok
}

pub fn test_crlf_injection_and_empty_host_rejected() -> bool {
    let mut ok = true
    match build_get_request("", "/ok", "") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_get_request("evil.com\r\nX-Injected: 1", "/ok", "") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_get_request("ok.com", "/ok\r\nX-Injected: 1", "") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_get_request("ok.com", "/ok", "tok\nX-Injected: 1") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_post_json_request("", "/ok", "{}", "") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_post_json_request("evil.com\rX", "/ok", "{}", "") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_post_json_request("ok.com", "/ok\nX", "{}", "") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_post_json_request("ok.com", "/ok", "{}", "tok\r\nInjected: yes") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}

pub fn test_parse_status_code_valid_and_malformed() -> bool {
    let mut ok = true
    match parse_status_code("HTTP/1.1 200 OK\r\n\r\nhello") {
        Some(code) => { if code != 200 { ok = false } }
        None => { ok = false }
    }
    match parse_status_code("HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n") {
        Some(code) => { if code != 404 { ok = false } }
        None => { ok = false }
    }
    match parse_status_code("HTTP/1.1 503 Service Unavailable\r\n\r\n") {
        Some(code) => { if code != 503 { ok = false } }
        None => { ok = false }
    }
    // Malformed cases must return None.
    match parse_status_code("") {
        Some(_) => { ok = false }
        None => {}
    }
    match parse_status_code("NOTHTTP/1.1 200 OK\r\n\r\n") {
        Some(_) => { ok = false }
        None => {}
    }
    match parse_status_code("HTTP/1.1 20 OK\r\n\r\n") {
        Some(_) => { ok = false }
        None => {}
    }
    match parse_status_code("HTTP/1.1 2000 OK\r\n\r\n") {
        Some(_) => { ok = false }
        None => {}
    }
    match parse_status_code("HTTP/1.1 20A OK\r\n\r\n") {
        Some(_) => { ok = false }
        None => {}
    }
    match parse_status_code("HTTP/1.1") {
        Some(_) => { ok = false }
        None => {}
    }
    return ok
}

pub fn test_parse_response_body_and_full_response() -> bool {
    let raw = "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nX-Req-Id: req-9\r\n\r\n{\"id\":9}\r\n\r\ntrailing"
    let body = parse_response_body(raw)
    let mut ok = str_eq(body, "{\"id\":9}\r\n\r\ntrailing")
    if !str_eq(parse_response_body("no separator here"), "") {
        ok = false
    }
    match parse_response(raw) {
        Some(resp) => {
            if resp.status_code != 201
                || !str_eq(resp.body, "{\"id\":9}\r\n\r\ntrailing")
                || !str_eq(resp.raw, raw) {
                ok = false
            }
        }
        None => { ok = false }
    }
    match parse_response("GARBAGE\r\n\r\nbody") {
        Some(_) => { ok = false }
        None => {}
    }
    return ok
}

pub fn test_parse_response_header_case_insensitive() -> bool {
    let raw = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nX-RateLimit-Remaining:   17  \r\n\r\nX-Body-Fake: nope"
    let mut ok = true
    match parse_response_header(raw, "content-type") {
        Some(v) => { if !str_eq(v, "application/json; charset=utf-8") { ok = false } }
        None => { ok = false }
    }
    match parse_response_header(raw, "X-RATELIMIT-REMAINING") {
        Some(v) => { if !str_eq(v, "17") { ok = false } }
        None => { ok = false }
    }
    // Header inside body must not match.
    match parse_response_header(raw, "x-body-fake") {
        Some(_) => { ok = false }
        None => {}
    }
    match parse_response_header(raw, "Missing-Header") {
        Some(_) => { ok = false }
        None => {}
    }
    match parse_response_header(raw, "") {
        Some(_) => { ok = false }
        None => {}
    }
    match parse_response_header("HTTP/1.1 200 OK", "Content-Type") {
        Some(_) => { ok = false }
        None => {}
    }
    return ok
}
