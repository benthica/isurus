mod http_router

pub struct HttpRequest {
    method: str,
    path: str,
    raw: str,
}

pub struct HttpResponse {
    status: i64,
    content_type: str,
    body: str,
}

pub struct Route {
    method: str,
    pattern: str,
    handler: fn(HttpRequest) -> HttpResponse,
}

pub fn parse_request(raw: str) -> HttpRequest {
    let method = http_parse_method(raw)
    let path = http_parse_path(raw)
    return HttpRequest { method: method, path: path, raw: raw }
}

pub fn response_text(status: i64, body: str) -> HttpResponse {
    return HttpResponse { status: status, content_type: "text/plain; charset=utf-8", body: body }
}

pub fn response_json(status: i64, body: str) -> HttpResponse {
    return HttpResponse { status: status, content_type: "application/json", body: body }
}

pub fn encode_response(resp: HttpResponse) -> str {
    return http_format_response(resp.status, resp.content_type, resp.body)
}

pub fn response_json_error(status: i64, code: str, message: str) -> HttpResponse {
    let e_code = json_escape(code)
    let e_msg = json_escape(message)
    let s_code = i64_to_str(status)
    let p1 = str_concat("{\"error\":\"", e_code)
    let p2 = str_concat(p1, "\",\"message\":\"")
    let p3 = str_concat(p2, e_msg)
    let p4 = str_concat(p3, "\",\"status\":")
    let p5 = str_concat(p4, s_code)
    let body = str_concat(p5, "}")
    return response_json(status, body)
}

pub fn cors_headers(origin: str, methods: str, headers: str) -> str {
    let l1 = str_concat(str_concat("Access-Control-Allow-Origin: ", origin), "\r\n")
    let l2 = str_concat(str_concat("Access-Control-Allow-Methods: ", methods), "\r\n")
    let l3 = str_concat(str_concat("Access-Control-Allow-Headers: ", headers), "\r\n")
    return str_concat(str_concat(l1, l2), l3)
}

pub fn security_headers() -> str {
    let l1 = "X-Content-Type-Options: nosniff\r\n"
    let l2 = "X-Frame-Options: DENY\r\n"
    let l3 = "Referrer-Policy: no-referrer\r\n"
    return str_concat(str_concat(l1, l2), l3)
}

pub fn encode_response_with_headers(resp: HttpResponse, extra_headers: str) -> str {
    let base = encode_response(resp)
    if str_len(extra_headers) == 0 {
        return base
    }
    let mut normalized = extra_headers
    if !str_ends_with(normalized, "\r\n") {
        normalized = str_concat(normalized, "\r\n")
    }
    let sep = "\r\n\r\n"
    let parts = str_split(base, sep)
    if parts.len() < 2 {
        return base
    }
    let mut body = parts[1]
    let mut i = 2
    while i < parts.len() {
        body = str_concat(str_concat(body, sep), parts[i])
        i = i + 1
    }
    let head_with_extra = str_concat(str_concat(parts[0], "\r\n"), normalized)
    return str_concat(str_concat(head_with_extra, "\r\n"), body)
}

pub fn apply_middleware(mw: fn(HttpRequest, fn(HttpRequest) -> HttpResponse) -> HttpResponse, next: fn(HttpRequest) -> HttpResponse, req: HttpRequest) -> HttpResponse {
    return mw(req, next)
}

pub fn route_dispatch(routes: vec[Route], req: HttpRequest) -> HttpResponse {
    let mut path_matched = false
    let mut i = 0
    while i < routes.len() {
        let r = routes[i]
        if http_route_match(r.pattern, req.path) {
            path_matched = true
            if str_eq(r.method, req.method) {
                let h = r.handler
                return h(req)
            }
        }
        i = i + 1
    }
    if path_matched {
        return response_text(405, "Method Not Allowed")
    }
    return response_text(404, "Not Found")
}

pub fn ws_handshake_or_bad_request(raw_req: str) -> str {
    match ws_upgrade_response(raw_req) {
        Some(resp) => return resp,
        None => return encode_response(response_text(400, "Invalid WebSocket Upgrade")),
    }
}

pub fn ws_echo_text_frame(frame_hex: str) -> opt[str] {
    match ws_decode_frame(frame_hex) {
        Some(msg) => return Some(ws_encode_text_frame(msg)),
        None => return None,
    }
}

pub fn reactor_tarpit_start(fd: i64, max_duration_ms: i64, drip_interval_ms: i64, max_bytes: i64) -> i64
    uses [Deception.Tarpit]
{
    return tarpit_new(fd, max_duration_ms, drip_interval_ms, max_bytes)
}

pub fn reactor_tarpit_step(handle: i64) -> i64
    uses [Deception.Tarpit]
{
    return tarpit_tick(handle)
}

pub fn reactor_tarpit_stop(handle: i64)
    uses [Deception.Tarpit]
{
    tarpit_close(handle)
}

// --- Pure (uses []) production route matcher & middleware policy helpers ---
pub struct RouteParam {
    name: str,
    value: str,
}

pub struct RouteSpec {
    method: str,
    pattern: str,
    handler_id: str,
}

pub struct RouteMatch {
    matched: bool,
    handler_id: str,
    params: vec[RouteParam],
    wildcard: str,
}

pub struct RouteDispatchResult {
    status: i64,
    handler_id: str,
    allow_header: str,
    params: vec[RouteParam],
    wildcard: str,
    reason: str,
}

pub struct SecurityHeaderPolicy {
    hsts_max_age_secs: i64,
    frame_options: str,
    referrer_policy: str,
    content_type_nosniff: bool,
    csp: str,
}

pub struct TimeoutPolicy {
    default_ms: i64,
    min_ms: i64,
    max_ms: i64,
}

fn hr_has_crlf(s: str) -> bool {
    return str_contains(s, "\r") || str_contains(s, "\n")
}

fn hr_is_ascii_alnum(ch: str) -> bool {
    return str_contains("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", ch)
}

// Strips query string and fragment, ensures leading "/", and strips trailing "/"
// except for the root path "/". Returns "" on empty or CRLF-containing input.
pub fn normalize_route_path(path: str) -> str {
    if str_len(path) == 0 || hr_has_crlf(path) {
        return ""
    }
    let q_parts = str_split(path, "?")
    let no_query = q_parts[0]
    let f_parts = str_split(no_query, "#")
    let mut clean = f_parts[0]
    if str_len(clean) == 0 {
        return "/"
    }
    if !str_starts_with(clean, "/") {
        clean = str_concat("/", clean)
    }
    while str_len(clean) > 1 && str_ends_with(clean, "/") {
        clean = str_slice(clean, 0, str_len(clean) - 1)
    }
    return clean
}

// Splits a normalized path into non-empty segments ("/" yields an empty vec).
pub fn split_path_segments(path: str) -> vec[str] {
    let mut segs: vec[str] = []
    let clean = normalize_route_path(path)
    if str_len(clean) == 0 || str_eq(clean, "/") {
        return segs
    }
    let raw_segs = str_split(clean, "/")
    let mut i = 0
    while i < raw_segs.len() {
        let seg = raw_segs[i]
        if str_len(seg) > 0 {
            segs.push(seg)
        }
        i = i + 1
    }
    return segs
}

fn hr_no_match() -> RouteMatch {
    let empty: vec[RouteParam] = []
    return RouteMatch { matched: false, handler_id: "", params: empty, wildcard: "" }
}

// Pure route pattern matcher supporting:
// - static segments (exact match)
// - :param single-segment extraction
// - *wildcard tail capture (must be the final segment of the pattern)
pub fn match_route_pattern(pattern: str, path: str) -> RouteMatch {
    if str_len(pattern) == 0 || str_len(path) == 0 {
        return hr_no_match()
    }
    if hr_has_crlf(pattern) || hr_has_crlf(path) {
        return hr_no_match()
    }
    let pat_segs = split_path_segments(pattern)
    let path_segs = split_path_segments(path)
    let mut params: vec[RouteParam] = []
    let mut wildcard = ""
    let mut i = 0
    while i < pat_segs.len() {
        let p = pat_segs[i]
        if str_starts_with(p, "*") {
            if i != pat_segs.len() - 1 {
                return hr_no_match()
            }
            let mut tail = ""
            let mut j = i
            while j < path_segs.len() {
                if str_len(tail) > 0 {
                    tail = str_concat(tail, "/")
                }
                tail = str_concat(tail, path_segs[j])
                j = j + 1
            }
            wildcard = tail
            if str_len(p) > 1 {
                let wname = str_slice(p, 1, str_len(p))
                params.push(RouteParam { name: wname, value: tail })
            }
            return RouteMatch { matched: true, handler_id: "", params: params, wildcard: wildcard }
        }
        if i >= path_segs.len() {
            return hr_no_match()
        }
        let s = path_segs[i]
        if str_starts_with(p, ":") {
            if str_len(p) <= 1 || str_len(s) == 0 {
                return hr_no_match()
            }
            let pname = str_slice(p, 1, str_len(p))
            params.push(RouteParam { name: pname, value: s })
        } else if !str_eq(p, s) {
            return hr_no_match()
        }
        i = i + 1
    }
    if path_segs.len() != pat_segs.len() {
        return hr_no_match()
    }
    return RouteMatch { matched: true, handler_id: "", params: params, wildcard: wildcard }
}

pub fn route_param_get(params: vec[RouteParam], name: str) -> opt[str] {
    let mut i = 0
    while i < params.len() {
        if str_eq(params[i].name, name) {
            return Some(params[i].value)
        }
        i = i + 1
    }
    return None
}

pub fn route_spec_new(method: str, pattern: str, handler_id: str) -> RouteSpec {
    return RouteSpec { method: method, pattern: pattern, handler_id: handler_id }
}

fn hr_method_seen(methods: vec[str], target: str) -> bool {
    let mut i = 0
    while i < methods.len() {
        if str_eq(methods[i], target) {
            return true
        }
        i = i + 1
    }
    return false
}

fn hr_join_methods(methods: vec[str]) -> str {
    let mut out = ""
    let mut i = 0
    while i < methods.len() {
        if i > 0 {
            out = str_concat(out, ", ")
        }
        out = str_concat(out, methods[i])
        i = i + 1
    }
    return out
}

// Computes the deduplicated comma-separated Allow header value for a path.
pub fn build_allow_header(specs: vec[RouteSpec], path: str) -> str {
    let mut allowed: vec[str] = []
    let mut i = 0
    while i < specs.len() {
        let s = specs[i]
        let m = match_route_pattern(s.pattern, path)
        if m.matched && !hr_method_seen(allowed, s.method) && !hr_has_crlf(s.method) {
            allowed.push(s.method)
        }
        i = i + 1
    }
    return hr_join_methods(allowed)
}

// Pure method+path dispatch returning:
// - 200 with handler_id, params, and wildcard when method and pattern match
// - 405 with deduplicated Allow header when pattern matches but method does not
// - 404 when no pattern matches
pub fn route_match_dispatch(specs: vec[RouteSpec], method: str, path: str) -> RouteDispatchResult {
    let mut allowed: vec[str] = []
    let mut i = 0
    while i < specs.len() {
        let s = specs[i]
        let m = match_route_pattern(s.pattern, path)
        if m.matched {
            if !hr_method_seen(allowed, s.method) && !hr_has_crlf(s.method) {
                allowed.push(s.method)
            }
            if str_eq(s.method, method) {
                return RouteDispatchResult { status: 200, handler_id: s.handler_id, allow_header: "", params: m.params, wildcard: m.wildcard, reason: "ok" }
            }
        }
        i = i + 1
    }
    let empty: vec[RouteParam] = []
    if allowed.len() > 0 {
        return RouteDispatchResult { status: 405, handler_id: "", allow_header: hr_join_methods(allowed), params: empty, wildcard: "", reason: "method_not_allowed" }
    }
    return RouteDispatchResult { status: 404, handler_id: "", allow_header: "", params: empty, wildcard: "", reason: "not_found" }
}

pub fn format_method_not_allowed_response(allow_header: str) -> str {
    let resp = response_text(405, "Method Not Allowed")
    if str_len(allow_header) == 0 || hr_has_crlf(allow_header) {
        return encode_response(resp)
    }
    let line = str_concat(str_concat("Allow: ", allow_header), "\r\n")
    return encode_response_with_headers(resp, line)
}

// Validates a request ID header value (1..=128 chars, ASCII [A-Za-z0-9._:-]).
pub fn is_valid_request_id(req_id: str) -> bool {
    let n = str_len(req_id)
    if n == 0 || n > 128 {
        return false
    }
    if hr_has_crlf(req_id) {
        return false
    }
    let mut i = 0
    while i < n {
        let ch = str_slice(req_id, i, i + 1)
        let ok = hr_is_ascii_alnum(ch) || str_eq(ch, "-") || str_eq(ch, "_") || str_eq(ch, ".") || str_eq(ch, ":")
        if !ok {
            return false
        }
        i = i + 1
    }
    return true
}

pub fn sanitize_request_id(candidate: str, fallback: str) -> str {
    if is_valid_request_id(candidate) {
        return candidate
    }
    if is_valid_request_id(fallback) {
        return fallback
    }
    return ""
}

pub fn default_security_header_policy() -> SecurityHeaderPolicy {
    return SecurityHeaderPolicy { hsts_max_age_secs: 31536000, frame_options: "DENY", referrer_policy: "no-referrer", content_type_nosniff: true, csp: "default-src 'none'" }
}

pub fn format_security_response_headers(policy: SecurityHeaderPolicy) -> str {
    let mut out = ""
    if policy.content_type_nosniff {
        out = str_concat(out, "X-Content-Type-Options: nosniff\r\n")
    }
    if str_len(policy.frame_options) > 0 && !hr_has_crlf(policy.frame_options) {
        out = str_concat(out, str_concat(str_concat("X-Frame-Options: ", policy.frame_options), "\r\n"))
    }
    if str_len(policy.referrer_policy) > 0 && !hr_has_crlf(policy.referrer_policy) {
        out = str_concat(out, str_concat(str_concat("Referrer-Policy: ", policy.referrer_policy), "\r\n"))
    }
    if policy.hsts_max_age_secs > 0 {
        out = str_concat(out, str_concat(str_concat("Strict-Transport-Security: max-age=", i64_to_str(policy.hsts_max_age_secs)), "; includeSubDomains\r\n"))
    }
    if str_len(policy.csp) > 0 && !hr_has_crlf(policy.csp) {
        out = str_concat(out, str_concat(str_concat("Content-Security-Policy: ", policy.csp), "\r\n"))
    }
    return out
}

pub fn timeout_policy_new(default_ms: i64, min_ms: i64, max_ms: i64) -> TimeoutPolicy {
    let mut lo = min_ms
    if lo < 1 {
        lo = 1
    }
    let mut hi = max_ms
    if hi < lo {
        hi = lo
    }
    let mut def = default_ms
    if def < lo {
        def = lo
    }
    if def > hi {
        def = hi
    }
    return TimeoutPolicy { default_ms: def, min_ms: lo, max_ms: hi }
}

pub fn clamp_timeout_budget_ms(requested_ms: i64, policy: TimeoutPolicy) -> i64 {
    let mut lo = policy.min_ms
    if lo < 1 {
        lo = 1
    }
    let mut hi = policy.max_ms
    if hi < lo {
        hi = lo
    }
    if requested_ms <= 0 {
        let mut def = policy.default_ms
        if def < lo {
            def = lo
        }
        if def > hi {
            def = hi
        }
        return def
    }
    if requested_ms < lo {
        return lo
    }
    if requested_ms > hi {
        return hi
    }
    return requested_ms
}
