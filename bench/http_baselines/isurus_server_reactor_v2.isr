mod isurus_server_reactor_v2

// Reactor event flags (matches runtime/isurus_rt.h)
// ISURUS_IO_READ  = 1
// ISURUS_IO_WRITE = 2
// ISURUS_IO_ERR   = 4
// ISURUS_IO_HUP   = 8
//
// Recv status codes (matches runtime/isurus_rt.h)
// ISURUS_RECV_OK     =  1
// ISURUS_RECV_EAGAIN =  0
// ISURUS_RECV_EOF    = -1
// ISURUS_RECV_ERR    = -2

#[no_heap]
pub fn is_valid_port(port: i64) -> bool
    pre port >= 0
    post (ok) => ok == (port >= 1024 && port <= 65535)
{
    return port >= 1024 && port <= 65535
}

#[no_heap]
pub fn has_event_flag(mask: i64, bit: i64) -> bool
    pre mask >= 0 && bit > 0
{
    let shifted = mask / bit
    let half = shifted / 2
    return (shifted - (half * 2)) == 1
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

// Partial-write offset retry loop over reactor_send_nb_off.
// Returns: total bytes sent (> 0 or == total) on completion, 0 if stalled on EAGAIN limit, -1 on error.
pub fn send_all_nb(fd: i64, resp: str) -> i64
    uses [Net.Listen]
{
    let total = str_len(resp)
    if total == 0 {
        return 0
    }
    let mut off: i64 = 0
    let mut eagain_tries: i64 = 0
    while off < total {
        let n = reactor_send_nb_off(fd, resp, off)
        if n > 0 {
            off = off + n
            eagain_tries = 0
        } else {
            if n == 0 {
                // EAGAIN / EWOULDBLOCK on non-blocking socket: bounded retry
                eagain_tries = eagain_tries + 1
                if eagain_tries >= 64 {
                    return 0
                }
            } else {
                // Socket error (-1)
                return -1
            }
        }
    }
    return off
}

pub fn serve_reactor_v2(port: i64, poll_timeout_ms: i64) -> res[i64, str]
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

    print(str_format_i64("isurus_server_reactor_v2: listening on http://127.0.0.1:", port, ""))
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
    let mut eagain_count: i64 = 0
    let mut eof_count: i64 = 0
    let mut err_count: i64 = 0
    let mut hup_ev_count: i64 = 0
    let mut err_ev_count: i64 = 0

    while !signal_interrupted() {
        let ready_fd = reactor_poll_events(rx, poll_timeout_ms)
        let ev_mask = reactor_last_events()

        if ready_fd == listen_fd {
            // Drain all pending connections and register each with the reactor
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
                let ev_err = ev_mask >= 0 && has_event_flag(ev_mask, 4)
                let ev_hup = ev_mask >= 0 && has_event_flag(ev_mask, 8)
                let ev_read = ev_mask >= 0 && has_event_flag(ev_mask, 1)

                if ev_err {
                    // ISURUS_IO_ERR: fatal socket error on polled descriptor
                    err_ev_count = err_ev_count + 1
                    let _d = reactor_del(rx, ready_fd)
                    tcp_close(ready_fd)
                } else {
                    if ev_hup && !ev_read {
                        // ISURUS_IO_HUP without pending read data: peer hung up cleanly
                        hup_ev_count = hup_ev_count + 1
                        let _d = reactor_del(rx, ready_fd)
                        tcp_close(ready_fd)
                    } else {
                        let mark = arena_mark()
                        let raw_req = reactor_recv_nb_status(ready_fd, 4096)
                        let recv_st = reactor_recv_last_status()

                        if recv_st == 0 {
                            // ISURUS_RECV_EAGAIN: spurious wake or empty read buffer — keep alive
                            eagain_count = eagain_count + 1
                        } else {
                            if recv_st == -1 {
                                // ISURUS_RECV_EOF: peer closed connection cleanly
                                eof_count = eof_count + 1
                                let _d = reactor_del(rx, ready_fd)
                                tcp_close(ready_fd)
                            } else {
                                if recv_st <= -2 {
                                    // ISURUS_RECV_ERR: recv error on client socket
                                    err_count = err_count + 1
                                    let _d = reactor_del(rx, ready_fd)
                                    tcp_close(ready_fd)
                                } else {
                                    // ISURUS_RECV_OK (1): process request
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

                                    let sent = send_all_nb(ready_fd, resp)
                                    if sent > 0 {
                                        served = served + 1
                                    }
                                    if close_conn || sent <= 0 {
                                        let _d = reactor_del(rx, ready_fd)
                                        tcp_close(ready_fd)
                                    }
                                }
                            }
                        }
                        arena_reset(mark)
                    }
                }
            }
        }
    }

    print(str_format_i64("isurus_server_reactor_v2: eagain=", eagain_count, ""))
    print(str_format_i64("isurus_server_reactor_v2: eof=", eof_count, ""))
    print(str_format_i64("isurus_server_reactor_v2: recv_err=", err_count, ""))
    print(str_format_i64("isurus_server_reactor_v2: hup_ev=", hup_ev_count, ""))
    print(str_format_i64("isurus_server_reactor_v2: err_ev=", err_ev_count, ""))

    reactor_close(rx)
    tcp_close(listen_fd)
    return Ok(served)
}

pub fn main() -> i64
    uses [IO, Net.Listen]
{
    assert(has_event_flag(1, 1))
    assert(!has_event_flag(1, 4))
    assert(has_event_flag(9, 1))
    assert(has_event_flag(9, 8))
    assert(!has_event_flag(9, 2))
    assert(!has_event_flag(9, 4))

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

    match serve_reactor_v2(18380, 500) {
        Ok(n) => {
            print(str_format_i64("isurus_server_reactor_v2: served ", n, " requests"))
            return 0
        }
        Err(e) => {
            print(e)
            return 1
        }
    }
    return 0
}
