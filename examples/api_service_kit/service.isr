mod service
import http_router
import http_guard
import obs_log
import openapi
import env_config

pub struct ServiceSettings {
    service_name: str,
    api_token: str,
    max_requests: i64,
    window_ms: i64,
}

pub struct ServiceState {
    config: ServiceSettings,
    rate_window: RateWindow,
    requests_total: i64,
}

pub struct DispatchResult {
    status: i64,
    response: str,
    log_line: str,
    state: ServiceState,
}

pub fn is_valid_port(port: i64) -> bool
    pre  port >= 0
    post (ok) => ok == port >= 1024 && port <= 65535
{
    return port >= 1024 && port <= 65535
}

pub fn service_state_new(service_name: str, api_token: str, max_requests: i64, window_ms: i64) -> ServiceState {
    let cfg = ServiceSettings { service_name: service_name, api_token: api_token, max_requests: max_requests, window_ms: window_ms }
    return ServiceState { config: cfg, rate_window: rate_window_new(max_requests, window_ms), requests_total: 0 }
}

pub fn service_state_from_config(cfg: ServiceConfig, service_name: str, max_requests: i64, window_ms: i64) -> ServiceState {
    return service_state_new(service_name, cfg.api_token, max_requests, window_ms)
}

pub fn is_unsafe_path(path: str) -> bool {
    if !str_starts_with(path, "/") {
        return true
    }
    if str_contains(path, "..") {
        return true
    }
    if str_contains(path, "\\") {
        return true
    }
    if str_contains(path, "%2e") || str_contains(path, "%2E") {
        return true
    }
    if str_contains(path, "%2f") || str_contains(path, "%2F") {
        return true
    }
    if str_contains(path, "%5c") || str_contains(path, "%5C") {
        return true
    }
    if str_contains(path, "%00") {
        return true
    }
    return false
}

pub fn extract_header_value(raw_req: str, header_prefix: str) -> str {
    let lines = str_split(raw_req, "\r\n")
    let prefix_len = str_len(header_prefix)
    let mut i = 1
    while i < lines.len() {
        let line = lines[i]
        if str_len(line) == 0 {
            return ""
        }
        if str_starts_with(line, header_prefix) {
            return str_trim(str_slice(line, prefix_len, str_len(line)))
        }
        i = i + 1
    }
    return ""
}

fn json_str(value: str) -> str {
    let esc = json_escape(value)
    return str_concat(str_concat("\"", esc), "\"")
}

fn json_field_raw(key: str, raw_value: str) -> str {
    let k = json_str(key)
    return str_concat(str_concat(k, ":"), raw_value)
}

fn json_field_str(key: str, value: str) -> str {
    return json_field_raw(key, json_str(value))
}

fn json_field_i64(key: str, value: i64) -> str {
    return json_field_raw(key, i64_to_str(value))
}

fn join_json_fields(fields: vec[str]) -> str {
    let mut out = "{"
    let mut i = 0
    while i < fields.len() {
        if i > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, fields[i])
        i = i + 1
    }
    return str_concat(out, "}")
}

pub fn prom_metrics_body(service: str, requests_total: i64) -> str {
    let help_type = prom_help_type("http_requests_total", "Total HTTP requests handled", "counter")
    let labels = prom_label("service", service)
    let sample = prom_counter_line("http_requests_total", labels, requests_total)
    return str_concat(str_concat(help_type, "\n"), str_concat(sample, "\n"))
}

pub fn openapi_json(service: str) -> str {
    let escaped_title = openapi_escape_json(service)
    let p1 = str_concat("{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"", escaped_title)
    let p2 = "\",\"version\":\"1.0.0\"},\"paths\":{"
    let p3 = "\"/health\":{\"get\":{\"summary\":\"Health check\",\"responses\":{\"200\":{\"description\":\"OK\"}}}},"
    let p4 = "\"/metrics\":{\"get\":{\"summary\":\"Prometheus metrics\",\"responses\":{\"200\":{\"description\":\"OK\"}}}},"
    let p5 = "\"/openapi.json\":{\"get\":{\"summary\":\"OpenAPI 3.1 specification\",\"responses\":{\"200\":{\"description\":\"OK\"}}}},"
    let p6 = "\"/v1/items\":{\"get\":{\"summary\":\"List items\",\"security\":[{\"bearerAuth\":[]}],\"responses\":{\"200\":{\"description\":\"OK\"},\"401\":{\"description\":\"Unauthorized\"},\"429\":{\"description\":\"Too Many Requests\"}}}}"
    let p7 = "},\"components\":{\"securitySchemes\":{\"bearerAuth\":{\"type\":\"http\",\"scheme\":\"bearer\"}}}}"
    return str_concat(str_concat(str_concat(p1, p2), str_concat(p3, p4)), str_concat(str_concat(p5, p6), p7))
}

pub fn json_error(status: i64, code: str, message: str) -> str {
    let fields = [json_field_str("error", code), json_field_str("message", message), json_field_i64("status", status)]
    return join_json_fields(fields)
}

fn finish_dispatch(state: ServiceState, method: str, path: str, status: i64, content_type: str, body: str, next_window: RateWindow, now_ms: i64) -> DispatchResult {
    let next_count = state.requests_total + 1
    let next_state = ServiceState { config: state.config, rate_window: next_window, requests_total: next_count }
    let resp = HttpResponse { status: status, content_type: content_type, body: body }
    let wire = encode_response_with_headers(resp, security_headers())
    let log_line = log_http_request(now_ms, state.config.service_name, method, path, status, 0)
    return DispatchResult { status: status, response: wire, log_line: log_line, state: next_state }
}

pub fn handle_request(raw_req: str, state: ServiceState, now_ms: i64) -> DispatchResult {
    let req = parse_request(raw_req)
    let method = req.method
    let path = req.path
    let json_ct = "application/json; charset=utf-8"
    let is_get = str_eq(method, "GET")
    if is_unsafe_path(path) {
        let body = json_error(400, "invalid_path", "invalid or unsafe path")
        return finish_dispatch(state, method, path, 400, json_ct, body, state.rate_window, now_ms)
    }
    if http_route_match("/health", path) {
        if !is_get {
            let body = json_error(405, "method_not_allowed", "only GET is allowed")
            return finish_dispatch(state, method, path, 405, json_ct, body, state.rate_window, now_ms)
        }
        let body = join_json_fields([json_field_str("status", "ok"), json_field_str("service", state.config.service_name)])
        return finish_dispatch(state, method, path, 200, json_ct, body, state.rate_window, now_ms)
    }
    if http_route_match("/metrics", path) {
        if !is_get {
            let body = json_error(405, "method_not_allowed", "only GET is allowed")
            return finish_dispatch(state, method, path, 405, json_ct, body, state.rate_window, now_ms)
        }
        let body = prom_metrics_body(state.config.service_name, state.requests_total + 1)
        let prom_ct = "text/plain; version=0.0.4; charset=utf-8"
        return finish_dispatch(state, method, path, 200, prom_ct, body, state.rate_window, now_ms)
    }
    if http_route_match("/openapi.json", path) {
        if !is_get {
            let body = json_error(405, "method_not_allowed", "only GET is allowed")
            return finish_dispatch(state, method, path, 405, json_ct, body, state.rate_window, now_ms)
        }
        let body = openapi_json(state.config.service_name)
        return finish_dispatch(state, method, path, 200, json_ct, body, state.rate_window, now_ms)
    }
    if http_route_match("/v1/items", path) || http_route_match("/v1/items/:id", path) {
        if !is_get {
            let body = json_error(405, "method_not_allowed", "only GET is allowed")
            return finish_dispatch(state, method, path, 405, json_ct, body, state.rate_window, now_ms)
        }
        let auth_hdr = extract_header_value(raw_req, "Authorization:")
        let authed = match extract_bearer_token(auth_hdr) { Some(tok) => token_matches(state.config.api_token, tok), None => false }
        if !authed {
            let body = json_error(401, "unauthorized", "missing or invalid bearer token")
            return finish_dispatch(state, method, path, 401, json_ct, body, state.rate_window, now_ms)
        }
        let decision = rate_window_allow(state.rate_window, now_ms)
        if !decision.allowed {
            let body = json_error(429, "rate_limited", "rate limit exceeded")
            return finish_dispatch(state, method, path, 429, json_ct, body, decision.window, now_ms)
        }
        if http_route_match("/v1/items/:id", path) {
            match http_route_param("/v1/items/:id", path, "id") {
                Some(item_id) => {
                    let body = join_json_fields([json_field_str("status", "ok"), json_field_str("id", item_id)])
                    return finish_dispatch(state, method, path, 200, json_ct, body, decision.window, now_ms)
                }
                None => {
                    let body = json_error(404, "not_found", "item id missing")
                    return finish_dispatch(state, method, path, 404, json_ct, body, decision.window, now_ms)
                }
            }
        }
        let body = "{\"status\":\"ok\",\"items\":[{\"id\":\"1\",\"name\":\"alpha\"},{\"id\":\"2\",\"name\":\"beta\"}]}"
        return finish_dispatch(state, method, path, 200, json_ct, body, decision.window, now_ms)
    }
    let body = json_error(404, "not_found", "route not found")
    return finish_dispatch(state, method, path, 404, json_ct, body, state.rate_window, now_ms)
}

pub fn serve_once(port: i64, timeout_ms: i64, state: ServiceState, now_ms: i64) -> res[DispatchResult, str]
    uses [Net.Listen]
{
    if !is_valid_port(port) {
        return Err("port must be in 1024..=65535")
    }
    let listen_fd = tcp_listen_addr("127.0.0.1", port)
    if listen_fd < 0 {
        return Err("failed to bind 127.0.0.1")
    }
    let cli_fd = tcp_accept_timeout(listen_fd, timeout_ms)
    if cli_fd < 0 {
        tcp_close(listen_fd)
        return Err("accept timed out or failed")
    }
    let rc_to = http_set_sock_timeouts(cli_fd, timeout_ms, timeout_ms)
    if rc_to < 0 {
        tcp_close(cli_fd)
        tcp_close(listen_fd)
        return Err("failed to set socket timeouts")
    }
    let raw_req = reactor_recv_nb(cli_fd, 4096)
    let res_disp = handle_request(raw_req, state, now_ms)
    let written = tcp_write_all_timeout(cli_fd, res_disp.response, timeout_ms)
    tcp_close(cli_fd)
    tcp_close(listen_fd)
    match written {
        Ok(n) => {
            if n < 0 {
                return Err("write failed")
            }
            return Ok(res_disp)
        }
        Err(e) => return Err(e),
    }
    return Err("write failed")
}

pub fn main() -> i64
    uses [IO]
{
    let s0 = match validate_config("127.0.0.1", "8080", "postgres://api:secret@localhost:5432/api_service_kit", "dev-secret-token", "info") { Ok(cfg) => service_state_from_config(cfg, "api-service-kit", 2, 1000), Err(_) => service_state_new("api-service-kit", "dev-secret-token", 2, 1000) }
    let r1 = handle_request("GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n", s0, 1000)
    print(r1.log_line)
    let r2 = handle_request("GET /v1/items HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer dev-secret-token\r\n\r\n", r1.state, 1010)
    print(r2.log_line)
    let r3 = handle_request("GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n", r2.state, 1020)
    print(r3.log_line)
    return 0
}
