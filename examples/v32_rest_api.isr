mod v32_rest_api

#[no_heap]
pub fn is_valid_port(port: i64) -> bool
    pre port >= 0
    post (ok) => ok == (port >= 1024 && port <= 65535)
{
    return port >= 1024 && port <= 65535
}

#[no_heap]
pub fn is_error_status(status: i64) -> bool
    pre status >= 100 && status <= 599
    post (is_err) => is_err == (status >= 400)
{
    return status >= 400
}

#[no_heap]
pub fn status_for_route(route_id: i64) -> i64
    pre route_id >= 0 && route_id <= 5
    post (code) => code >= 200 && code <= 599
{
    if route_id == 1 {
        return 200
    }
    if route_id == 2 {
        return 200
    }
    if route_id == 3 {
        return 200
    }
    if route_id == 4 {
        return 400
    }
    if route_id == 5 {
        return 405
    }
    return 404
}

pub fn json_ok(service: str, message: str) -> str {
    let p1 = str_concat("{\"status\":\"ok\",\"service\":\"", json_escape(service))
    let p2 = str_concat(p1, "\",\"message\":\"")
    let p3 = str_concat(p2, json_escape(message))
    return str_concat(p3, "\"}")
}

pub fn json_item(item_id: str) -> str {
    let p1 = str_concat("{\"status\":\"ok\",\"id\":\"", json_escape(item_id))
    return str_concat(p1, "\"}")
}

pub fn json_error(code: i64, reason: str) -> str {
    let p1 = str_format_i64("{\"status\":\"error\",\"code\":", code, ",\"error\":\"")
    let p2 = str_concat(p1, json_escape(reason))
    return str_concat(p2, "\"}")
}

pub fn http_json(status: i64, body: str) -> str {
    return http_format_response(status, "application/json; charset=utf-8", body)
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

pub fn classify_route(method: str, path: str) -> i64 {
    if is_unsafe_path(path) {
        return 4
    }
    let is_get = str_eq(method, "GET")
    if http_route_match("/health", path) {
        if is_get {
            return 1
        }
        return 5
    }
    if http_route_match("/api/v1/info", path) {
        if is_get {
            return 2
        }
        return 5
    }
    if http_route_match("/api/v1/items/:id", path) {
        if is_get {
            return 3
        }
        return 5
    }
    return 0
}

pub fn dispatch_request(raw_req: str) -> str {
    let method = http_parse_method(raw_req)
    let path = http_parse_path(raw_req)
    let route_id = classify_route(method, path)
    let status = status_for_route(route_id)

    if route_id == 1 {
        return http_json(status, json_ok("isurus-rest-api", "healthy"))
    }
    if route_id == 2 {
        return http_json(status, json_ok("isurus-rest-api", "v32 starter"))
    }
    if route_id == 3 {
        match http_route_param("/api/v1/items/:id", path, "id") {
            Some(id) => return http_json(status, json_item(id)),
            None => return http_json(404, json_error(404, "item id missing")),
        }
    }
    if route_id == 4 {
        return http_json(status, json_error(status, "invalid or unsafe path"))
    }
    if route_id == 5 {
        return http_json(status, json_error(status, "method not allowed"))
    }
    return http_json(status, json_error(status, "route not found"))
}

pub fn serve_once(port: i64, timeout_ms: i64) -> res[str, str]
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
    let resp = dispatch_request(raw_req)
    let written = tcp_write_all_timeout(cli_fd, resp, timeout_ms)
    tcp_close(cli_fd)
    tcp_close(listen_fd)
    match written {
        Ok(n) => {
            if n < 0 {
                return Err("write failed")
            }
            return Ok(http_parse_path(raw_req))
        }
        Err(e) => return Err(e),
    }
    return Err("write failed")
}

pub fn main() -> i64
    uses [IO, Net.Listen]
{
    let r_health = dispatch_request("GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
    let r_item = dispatch_request("GET /api/v1/items/42 HTTP/1.1\r\nHost: localhost\r\n\r\n")
    let r_bad = dispatch_request("GET /api/v1/../etc/passwd HTTP/1.1\r\nHost: localhost\r\n\r\n")
    let r_404 = dispatch_request("GET /does-not-exist HTTP/1.1\r\nHost: localhost\r\n\r\n")
    let r_405 = dispatch_request("POST /health HTTP/1.1\r\nHost: localhost\r\n\r\n")

    assert(str_starts_with(r_health, "HTTP/1.1 200 OK"))
    assert(str_starts_with(r_item, "HTTP/1.1 200 OK"))
    assert(str_contains(r_item, "\"id\":\"42\""))
    assert(str_starts_with(r_bad, "HTTP/1.1 400 Bad Request"))
    assert(str_starts_with(r_404, "HTTP/1.1 404 Not Found"))
    assert(str_starts_with(r_405, "HTTP/1.1 405 Method Not Allowed"))
    assert(is_error_status(404))
    assert(!is_error_status(200))

    let fd = tcp_listen_addr("127.0.0.1", 0)
    if fd >= 0 {
        let bound_port = tcp_listen_port(fd)
        tcp_close(fd)
        print(str_format_i64("v32_rest_api: loopback bind ok on ephemeral port ", bound_port, ""))
    } else {
        print("v32_rest_api: loopback bind skipped")
    }
    print("v32_rest_api: route self-checks passed")
    return 0
}
