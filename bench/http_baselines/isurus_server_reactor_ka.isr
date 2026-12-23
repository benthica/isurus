mod isurus_server_reactor_ka

#[no_heap]
pub fn is_valid_port(port: i64) -> bool
    pre port >= 0
    post (ok) => ok == (port >= 1024 && port <= 65535)
{
    return port >= 1024 && port <= 65535
}

#[no_heap]
pub fn status_for_route(route_id: i64) -> i64
    pre route_id >= 0 && route_id <= 4
    post (code) => code >= 200 && code <= 599
{
    if route_id == 1 {
        return 200
    }
    if route_id == 2 {
        return 200
    }
    if route_id == 3 {
        return 400
    }
    if route_id == 4 {
        return 405
    }
    return 404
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
    if str_contains(path, "%00") {
        return true
    }
    return false
}

pub fn classify_route(method: str, path: str) -> i64 {
    if is_unsafe_path(path) {
        return 3
    }
    let is_get = str_eq(method, "GET")
    if http_route_match("/health", path) {
        if is_get {
            return 1
        }
        return 4
    }
    if http_route_match("/json", path) {
        if is_get {
            return 2
        }
        return 4
    }
    return 0
}

pub fn wants_close(raw_req: str) -> bool {
    match http_parse_header(raw_req, "Connection") {
        Some(v) => {
            if str_contains(v, "close") || str_contains(v, "CLOSE") || str_contains(v, "Close") {
                return true
            }
            return false
        }
        None => {
            return false
        }
    }
}

pub fn dispatch_request(raw_req: str) -> str {
    let method = http_parse_method(raw_req)
    let path = http_parse_path(raw_req)
    let route_id = classify_route(method, path)
    let status = status_for_route(route_id)
    let keep_alive = !wants_close(raw_req)

    if route_id == 1 {
        return http_format_response_ka(status, "OK", "application/json", "{\"status\":\"ok\"}", keep_alive)
    }
    if route_id == 2 {
        return http_format_response_ka(status, "OK", "application/json", "{\"status\":\"ok\",\"msg\":\"hello\"}", keep_alive)
    }
    if route_id == 3 {
        return http_format_response_ka(status, "Bad Request", "application/json", "{\"status\":\"error\",\"error\":\"bad request\"}", keep_alive)
    }
    if route_id == 4 {
        return http_format_response_ka(status, "Method Not Allowed", "application/json", "{\"status\":\"error\",\"error\":\"method not allowed\"}", keep_alive)
    }
    return http_format_response_ka(status, "Not Found", "application/json", "{\"status\":\"error\",\"error\":\"not found\"}", keep_alive)
}

pub fn serve_reactor(port: i64, poll_timeout_ms: i64) -> res[i64, str]
    uses [IO, Net.Listen]
{
    if !is_valid_port(port) {
        return Err("port must be in 1024..=65535")
    }
    let listen_fd = tcp_listen_addr("127.0.0.1", port)
    if listen_fd < 0 {
        return Err("failed to bind 127.0.0.1")
    }
    let rc_nb = reactor_set_nonblock(listen_fd)
    if rc_nb < 0 {
        tcp_close(listen_fd)
        return Err("failed to set listen socket non-blocking")
    }
    let rx = reactor_new()
    if rx < 0 {
        tcp_close(listen_fd)
        return Err("reactor_new failed")
    }
    // ISURUS_IO_READ = 1 (EPOLLIN on Linux / EVFILT_READ on kqueue)
    let rc_add = reactor_add(rx, listen_fd, 1)
    if rc_add < 0 {
        reactor_close(rx)
        tcp_close(listen_fd)
        return Err("reactor_add listen_fd failed")
    }

    print(str_format_i64("isurus_server_reactor_ka: listening on http://127.0.0.1:", port, ""))
    signal_trap_int()

    let resp_health_ka = http_format_response_ka(200, "OK", "application/json", "{\"status\":\"ok\"}", true)
    let resp_json_ka = http_format_response_ka(200, "OK", "application/json", "{\"status\":\"ok\",\"msg\":\"hello\"}", true)
    let resp_400_ka = http_format_response_ka(400, "Bad Request", "application/json", "{\"status\":\"error\",\"error\":\"bad request\"}", true)
    let resp_404_ka = http_format_response_ka(404, "Not Found", "application/json", "{\"status\":\"error\",\"error\":\"not found\"}", true)
    let resp_405_ka = http_format_response_ka(405, "Method Not Allowed", "application/json", "{\"status\":\"error\",\"error\":\"method not allowed\"}", true)

    let resp_health_cl = http_format_response_ka(200, "OK", "application/json", "{\"status\":\"ok\"}", false)
    let resp_json_cl = http_format_response_ka(200, "OK", "application/json", "{\"status\":\"ok\",\"msg\":\"hello\"}", false)
    let resp_400_cl = http_format_response_ka(400, "Bad Request", "application/json", "{\"status\":\"error\",\"error\":\"bad request\"}", false)
    let resp_404_cl = http_format_response_ka(404, "Not Found", "application/json", "{\"status\":\"error\",\"error\":\"not found\"}", false)
    let resp_405_cl = http_format_response_ka(405, "Method Not Allowed", "application/json", "{\"status\":\"error\",\"error\":\"method not allowed\"}", false)

    let mut served: i64 = 0
    while !signal_interrupted() {
        let ready_fd = reactor_poll(rx, poll_timeout_ms)
        if ready_fd == listen_fd {
            // Drain all pending connections and register each with the epoll reactor
            let mut accepting: bool = true
            while accepting {
                let cli_fd = reactor_accept_nb(listen_fd)
                if cli_fd > 0 {
                    let rc_cli = reactor_add(rx, cli_fd, 1)
                    if rc_cli < 0 {
                        tcp_close(cli_fd)
                    }
                } else {
                    accepting = false
                }
            }
        } else {
            if ready_fd > 0 {
                let mark = arena_mark()
                let raw_req = reactor_recv_nb(ready_fd, 4096)
                if str_eq(raw_req, "") {
                    // EOF or client closed idle keep-alive connection
                    let _d = reactor_del(rx, ready_fd)
                    tcp_close(ready_fd)
                } else {
                    let method = http_parse_method(raw_req)
                    let path = http_parse_path(raw_req)
                    let route_id = classify_route(method, path)
                    let close_conn = wants_close(raw_req)
                    let mut resp = resp_404_ka
                    if close_conn {
                        resp = resp_404_cl
                        if route_id == 1 {
                            resp = resp_health_cl
                        } else {
                            if route_id == 2 {
                                resp = resp_json_cl
                            } else {
                                if route_id == 3 {
                                    resp = resp_400_cl
                                } else {
                                    if route_id == 4 {
                                        resp = resp_405_cl
                                    }
                                }
                            }
                        }
                    } else {
                        if route_id == 1 {
                            resp = resp_health_ka
                        } else {
                            if route_id == 2 {
                                resp = resp_json_ka
                            } else {
                                if route_id == 3 {
                                    resp = resp_400_ka
                                } else {
                                    if route_id == 4 {
                                        resp = resp_405_ka
                                    }
                                }
                            }
                        }
                    }
                    let sent = reactor_send_nb(ready_fd, resp)
                    if sent > 0 {
                        served = served + 1
                    }
                    if close_conn || sent < 0 {
                        let _d = reactor_del(rx, ready_fd)
                        tcp_close(ready_fd)
                    }
                }
                arena_reset(mark)
            }
        }
    }

    reactor_close(rx)
    tcp_close(listen_fd)
    return Ok(served)
}

pub fn main() -> i64
    uses [IO, Net.Listen]
{
    let r_health = dispatch_request("GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
    let r_json = dispatch_request("GET /json HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
    let r_json_close = dispatch_request("GET /json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    let r_404 = dispatch_request("GET /missing HTTP/1.1\r\nHost: localhost\r\n\r\n")
    let r_405 = dispatch_request("POST /json HTTP/1.1\r\nHost: localhost\r\n\r\n")

    assert(str_starts_with(r_health, "HTTP/1.1 200 OK"))
    assert(str_contains(r_health, "Connection: keep-alive"))
    assert(str_contains(r_health, "{\"status\":\"ok\"}"))
    assert(str_starts_with(r_json, "HTTP/1.1 200 OK"))
    assert(str_contains(r_json, "Connection: keep-alive"))
    assert(str_contains(r_json, "{\"status\":\"ok\",\"msg\":\"hello\"}"))
    assert(str_contains(r_json_close, "Connection: close"))
    assert(str_starts_with(r_404, "HTTP/1.1 404 Not Found"))
    assert(str_starts_with(r_405, "HTTP/1.1 405 Method Not Allowed"))

    match serve_reactor(18280, 500) {
        Ok(n) => {
            print(str_format_i64("isurus_server_reactor_ka: served ", n, " requests"))
            return 0
        }
        Err(e) => {
            print(e)
            return 1
        }
    }
    return 0
}
