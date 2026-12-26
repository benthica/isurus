mod test_http_router
import lib

pub fn test_parse_request_and_text_json_responses() -> bool {
    let raw = "GET /users/42?tab=profile HTTP/1.1\r\nHost: localhost\r\n\r\n"
    let req = parse_request(raw)
    let txt = encode_response(response_text(200, "hello"))
    let js = encode_response(response_json(201, "{\"ok\":true}"))
    return str_eq(req.method, "GET") && str_eq(req.path, "/users/42") && str_contains(txt, "200 OK") && str_contains(txt, "text/plain; charset=utf-8") && str_contains(txt, "hello") && str_contains(js, "201 Created") && str_contains(js, "application/json") && str_contains(js, "{\"ok\":true}")
}

pub fn test_response_json_error_escapes_fields() -> bool {
    let resp = response_json_error(400, "bad_input", "missing \"id\" field")
    return resp.status == 400 && str_eq(resp.content_type, "application/json") && str_contains(resp.body, "\"error\":\"bad_input\"") && str_contains(resp.body, "\"message\":\"missing \\\"id\\\" field\"") && str_contains(resp.body, "\"status\":400")
}

pub fn test_cors_and_security_headers() -> bool {
    let cors = cors_headers("https://example.com", "GET, POST", "Content-Type")
    let sec = security_headers()
    let combined = str_concat(cors, sec)
    let resp = response_json(200, "first\r\n\r\nsecond")
    let wire = encode_response_with_headers(resp, combined)
    let parts = str_split(wire, "\r\n\r\n")
    return str_contains(cors, "Access-Control-Allow-Origin: https://example.com\r\n") && str_contains(cors, "Access-Control-Allow-Methods: GET, POST\r\n") && str_contains(cors, "Access-Control-Allow-Headers: Content-Type\r\n") && str_contains(sec, "X-Content-Type-Options: nosniff\r\n") && str_contains(sec, "X-Frame-Options: DENY\r\n") && str_contains(sec, "Referrer-Policy: no-referrer\r\n") && parts.len() == 3 && str_contains(parts[0], "Access-Control-Allow-Origin: https://example.com") && str_contains(parts[0], "X-Content-Type-Options: nosniff") && str_eq(parts[1], "first") && str_eq(parts[2], "second")
}

pub fn test_encode_response_with_headers_edge_cases() -> bool {
    let resp = response_text(200, "ok")
    let plain = encode_response(resp)
    let same = encode_response_with_headers(resp, "")
    let no_crlf = encode_response_with_headers(resp, "X-Custom: 1")
    return str_eq(plain, same) && str_contains(no_crlf, "X-Custom: 1\r\n\r\nok")
}

pub fn test_route_dispatch_and_middleware() -> bool {
    let get_user = fn(req: HttpRequest) -> HttpResponse {
        match http_route_param("/users/:id", req.path, "id") {
            Some(id) => return response_text(200, str_concat("user=", id)),
            None => return response_json_error(400, "missing_id", "missing id"),
        }
    }
    let mw = fn(req: HttpRequest, next: fn(HttpRequest) -> HttpResponse) -> HttpResponse {
        let inner = next(req)
        return response_text(inner.status, str_concat("mw:", inner.body))
    }
    let routes = [Route { method: "GET", pattern: "/users/:id", handler: get_user }]
    let ok_req = parse_request("GET /users/7 HTTP/1.1\r\nHost: localhost\r\n\r\n")
    let nf_req = parse_request("GET /missing HTTP/1.1\r\nHost: localhost\r\n\r\n")
    let ma_req = parse_request("POST /users/7 HTTP/1.1\r\nHost: localhost\r\n\r\n")
    let ok_resp = route_dispatch(routes, ok_req)
    let nf_resp = route_dispatch(routes, nf_req)
    let ma_resp = route_dispatch(routes, ma_req)
    let wrapped = apply_middleware(mw, get_user, ok_req)
    return ok_resp.status == 200 && str_eq(ok_resp.body, "user=7") && nf_resp.status == 404 && ma_resp.status == 405 && wrapped.status == 200 && str_eq(wrapped.body, "mw:user=7")
}

pub fn test_websocket_helpers() -> bool {
    let ws_req = "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    let up = ws_handshake_or_bad_request(ws_req)
    let bad = ws_handshake_or_bad_request("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
    let frame = ws_encode_text_frame("ping")
    let mut echoed = false
    match ws_echo_text_frame(frame) {
        Some(out_frame) => {
            match ws_decode_frame(out_frame) {
                Some(msg) => echoed = str_eq(msg, "ping"),
                None => echoed = false,
            }
        }
        None => echoed = false,
    }
    return str_contains(up, "101 Switching Protocols") && str_contains(up, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") && str_contains(bad, "400 Bad Request") && echoed
}

pub fn test_normalize_and_match_static_param_wildcard() -> bool {
    let norm_ok = str_eq(normalize_route_path("/api/v1/users/?page=2#top"), "/api/v1/users") && str_eq(normalize_route_path("/"), "/") && str_eq(normalize_route_path("health"), "/health") && str_eq(normalize_route_path("/bad\r\npath"), "")
    let m_static = match_route_pattern("/health", "/health/")
    let m_static_miss = match_route_pattern("/health", "/health/extra")
    let m_param = match_route_pattern("/users/:id/posts/:post_id", "/users/42/posts/abc-9")
    let mut id_ok = false
    let mut post_ok = false
    match route_param_get(m_param.params, "id") {
        Some(v) => id_ok = str_eq(v, "42"),
        None => id_ok = false,
    }
    match route_param_get(m_param.params, "post_id") {
        Some(v) => post_ok = str_eq(v, "abc-9"),
        None => post_ok = false,
    }
    let m_wild = match_route_pattern("/static/*filepath", "/static/assets/app.js")
    let m_wild_empty = match_route_pattern("/static/*filepath", "/static")
    let m_wild_mid = match_route_pattern("/static/*mid/end", "/static/a/b/end")
    let m_crlf = match_route_pattern("/users/:id", "/users/42\r\nX-Inject: 1")
    return norm_ok && m_static.matched && !m_static_miss.matched && m_param.matched && id_ok && post_ok && m_wild.matched && str_eq(m_wild.wildcard, "assets/app.js") && m_wild_empty.matched && str_eq(m_wild_empty.wildcard, "") && !m_wild_mid.matched && !m_crlf.matched
}

pub fn test_route_match_dispatch_and_405_allow_header() -> bool {
    let specs = [route_spec_new("GET", "/users/:id", "get_user"), route_spec_new("DELETE", "/users/:id", "delete_user"), route_spec_new("GET", "/users/:id", "get_user_dup"), route_spec_new("GET", "/assets/*path", "serve_asset")]
    let ok_res = route_match_dispatch(specs, "GET", "/users/99")
    let mut ok_id = false
    match route_param_get(ok_res.params, "id") {
        Some(v) => ok_id = str_eq(v, "99"),
        None => ok_id = false,
    }
    let mna_res = route_match_dispatch(specs, "POST", "/users/99")
    let allow_val = build_allow_header(specs, "/users/99")
    let mna_wire = format_method_not_allowed_response(mna_res.allow_header)
    let wild_res = route_match_dispatch(specs, "GET", "/assets/css/main.css")
    let nf_res = route_match_dispatch(specs, "GET", "/unknown/route")
    return ok_res.status == 200 && str_eq(ok_res.handler_id, "get_user") && ok_id && mna_res.status == 405 && str_eq(mna_res.allow_header, "GET, DELETE") && str_eq(allow_val, "GET, DELETE") && str_contains(mna_wire, "405 Method Not Allowed") && str_contains(mna_wire, "Allow: GET, DELETE\r\n") && wild_res.status == 200 && str_eq(wild_res.handler_id, "serve_asset") && str_eq(wild_res.wildcard, "css/main.css") && nf_res.status == 404 && str_eq(nf_res.reason, "not_found")
}

pub fn test_middleware_policy_helpers() -> bool {
    let req_id_ok = is_valid_request_id("req-2026_01.a:b") && !is_valid_request_id("") && !is_valid_request_id("bad id") && !is_valid_request_id("bad\r\nid") && !is_valid_request_id("bad;id") && str_eq(sanitize_request_id("bad id", "fallback-1"), "fallback-1") && str_eq(sanitize_request_id("good-1", "fallback-1"), "good-1")
    let sec_pol = default_security_header_policy()
    let sec_hdrs = format_security_response_headers(sec_pol)
    let unsafe_pol = SecurityHeaderPolicy { hsts_max_age_secs: 0, frame_options: "DENY\r\nX-Evil: 1", referrer_policy: "same-origin", content_type_nosniff: true, csp: "" }
    let safe_hdrs = format_security_response_headers(unsafe_pol)
    let tp = timeout_policy_new(5000, 100, 30000)
    let t_default = clamp_timeout_budget_ms(0, tp)
    let t_neg = clamp_timeout_budget_ms(-10, tp)
    let t_low = clamp_timeout_budget_ms(50, tp)
    let t_mid = clamp_timeout_budget_ms(2500, tp)
    let t_high = clamp_timeout_budget_ms(99999, tp)
    return req_id_ok && str_contains(sec_hdrs, "X-Content-Type-Options: nosniff\r\n") && str_contains(sec_hdrs, "X-Frame-Options: DENY\r\n") && str_contains(sec_hdrs, "Referrer-Policy: no-referrer\r\n") && str_contains(sec_hdrs, "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n") && str_contains(sec_hdrs, "Content-Security-Policy: default-src 'none'\r\n") && !str_contains(safe_hdrs, "X-Evil") && !str_contains(safe_hdrs, "Strict-Transport-Security") && str_contains(safe_hdrs, "Referrer-Policy: same-origin\r\n") && t_default == 5000 && t_neg == 5000 && t_low == 100 && t_mid == 2500 && t_high == 30000
}
