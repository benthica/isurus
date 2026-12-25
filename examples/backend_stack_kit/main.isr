mod main

import http_router
import http_guard
import db_pool
import env_config

pub struct BackendState {
    config: ServiceConfig,
    pool: PoolState,
    rate_window: RateWindow,
    requests_total: i64,
}

pub struct BackendDispatch {
    status: i64,
    response: str,
    state: BackendState,
}

pub fn backend_init(
    host: str,
    port_raw: str,
    database_url: str,
    api_token: str,
    log_level: str,
    pool_min: i64,
    pool_max: i64,
    rate_max: i64,
    rate_window_ms: i64,
) -> res[BackendState, str] {
    match validate_config(host, port_raw, database_url, api_token, log_level) {
        Ok(cfg) => {
            let pool = pool_new(pool_min, pool_max)
            let rw = rate_window_new(rate_max, rate_window_ms)
            return Ok(BackendState {
                config: cfg,
                pool: pool,
                rate_window: rw,
                requests_total: 0,
            })
        }
        Err(msg) => {
            return Err(msg)
        }
    }
}

fn header_value(raw_req: str, name: str) -> str {
    match http_parse_header(raw_req, name) {
        Some(v) => return v,
        None => return "",
    }
}

fn raw_body_after_headers(raw_req: str) -> str {
    let parts = str_split(raw_req, "\r\n\r\n")
    if parts.len() < 2 {
        return ""
    }
    let mut out = parts[1]
    let mut i = 2
    while i < parts.len() {
        out = str_concat(str_concat(out, "\r\n\r\n"), parts[i])
        i = i + 1
    }
    return out
}

fn finish_json(state: BackendState, pool: PoolState, rw: RateWindow, status: i64, body: str) -> BackendDispatch {
    let next = BackendState {
        config: state.config,
        pool: pool,
        rate_window: rw,
        requests_total: state.requests_total + 1,
    }
    let resp = response_json(status, body)
    let wire = encode_response_with_headers(resp, security_headers())
    return BackendDispatch {
        status: status,
        response: wire,
        state: next,
    }
}

fn finish_err(state: BackendState, pool: PoolState, rw: RateWindow, status: i64, code: str, msg: str) -> BackendDispatch {
    let next = BackendState {
        config: state.config,
        pool: pool,
        rate_window: rw,
        requests_total: state.requests_total + 1,
    }
    let resp = response_json_error(status, code, msg)
    let wire = encode_response_with_headers(resp, security_headers())
    return BackendDispatch {
        status: status,
        response: wire,
        state: next,
    }
}

pub fn handle_http_request(raw_req: str, state: BackendState, now_ms: i64) -> BackendDispatch {
    if h2_is_preface(raw_req) {
        return finish_err(state, state.pool, state.rate_window, 426, "h2c_unsupported", "HTTP/2 cleartext preface rejected on HTTP/1.1 listener")
    }

    let req = parse_request(raw_req)
    let method = req.method
    let path = req.path

    if http_route_match("/health", path) {
        if !str_eq(method, "GET") {
            return finish_err(state, state.pool, state.rate_window, 405, "method_not_allowed", "only GET is allowed")
        }
        if !pool_is_healthy(state.pool) {
            return finish_err(state, state.pool, state.rate_window, 503, "pool_unhealthy", "database pool is unhealthy or closed")
        }
        let body = str_concat(
            str_concat("{\"status\":\"ok\",\"pool_idle\":", i64_to_str(state.pool.idle)),
            str_concat(",\"pool_leased\":", str_concat(i64_to_str(state.pool.leased), "}"))
        )
        return finish_json(state, state.pool, state.rate_window, 200, body)
    }

    if http_route_match("/v1/pool/stats", path) || http_route_match("/v1/query", path) {
        let auth_hdr = header_value(raw_req, "Authorization")
        let authed = match extract_bearer_token(auth_hdr) {
            Some(tok) => token_matches(state.config.api_token, tok),
            None => false,
        }
        if !authed {
            return finish_err(state, state.pool, state.rate_window, 401, "unauthorized", "missing or invalid bearer token")
        }

        let decision = rate_window_allow(state.rate_window, now_ms)
        if !decision.allowed {
            return finish_err(state, state.pool, decision.window, 429, "rate_limited", "rate limit exceeded")
        }

        if http_route_match("/v1/pool/stats", path) {
            if !str_eq(method, "GET") {
                return finish_err(state, state.pool, decision.window, 405, "method_not_allowed", "only GET is allowed")
            }
            let total = pool_total(state.pool)
            let body = str_concat(
                str_concat("{\"idle\":", i64_to_str(state.pool.idle)),
                str_concat(",\"leased\":", str_concat(i64_to_str(state.pool.leased), str_concat(",\"total\":", str_concat(i64_to_str(total), "}"))))
            )
            return finish_json(state, state.pool, decision.window, 200, body)
        }

        if !str_eq(method, "POST") {
            return finish_err(state, state.pool, decision.window, 405, "method_not_allowed", "only POST is allowed")
        }

        let ct = header_value(raw_req, "Content-Type")
        if !is_valid_content_type_json(ct) {
            return finish_err(state, state.pool, decision.window, 400, "invalid_content_type", "expected application/json")
        }

        let te = header_value(raw_req, "Transfer-Encoding")
        let mut payload = raw_body_after_headers(raw_req)
        if str_eq(str_trim(te), "chunked") {
            match http_decode_chunked(payload) {
                Ok(decoded) => {
                    payload = decoded
                }
                Err(e) => {
                    return finish_err(state, state.pool, decision.window, 400, "bad_chunked_body", e)
                }
            }
        }

        let acq = pool_acquire(state.pool)
        if !acq.ok {
            return finish_err(state, acq.pool, decision.window, 503, "pool_exhausted", acq.err)
        }
        let rel = pool_release(acq.pool)
        let body = str_concat(
            str_concat("{\"status\":\"ok\",\"bytes\":", i64_to_str(str_len(payload))),
            str_concat(",\"pool_idle\":", str_concat(i64_to_str(rel.pool.idle), "}"))
        )
        return finish_json(state, rel.pool, decision.window, 200, body)
    }

    return finish_err(state, state.pool, state.rate_window, 404, "not_found", "route not found")
}

pub fn serve_reactor_once(port: i64, timeout_ms: i64, state: BackendState, now_ms: i64) -> res[BackendDispatch, str]
    uses [Net.Listen]
{
    if port < 1024 || port > 65535 {
        return Err("port must be in 1024..=65535")
    }
    let listen_fd = tcp_listen_addr("127.0.0.1", port)
    if listen_fd < 0 {
        return Err("failed to bind 127.0.0.1")
    }
    let _nb = reactor_set_nonblock(listen_fd)
    let rx = reactor_new()
    if rx < 0 {
        tcp_close(listen_fd)
        return Err("reactor_new failed")
    }
    if reactor_add(rx, listen_fd, 1) != 0 {
        reactor_close(rx)
        tcp_close(listen_fd)
        return Err("reactor_add failed")
    }
    let ev_fd = reactor_poll_events(rx, timeout_ms)
    if ev_fd <= 0 {
        reactor_close(rx)
        tcp_close(listen_fd)
        return Err("accept timed out")
    }
    let cli_fd = reactor_accept_nb(listen_fd)
    if cli_fd <= 0 {
        reactor_close(rx)
        tcp_close(listen_fd)
        return Err("reactor_accept_nb failed")
    }
    let _add_cli = reactor_add(rx, cli_fd, 1)
    let _poll_r = reactor_poll_events(rx, timeout_ms)
    let raw_req = reactor_recv_nb_status(cli_fd, 16384)
    let st = reactor_recv_last_status()
    if st < 0 {
        reactor_close(rx)
        tcp_close(cli_fd)
        tcp_close(listen_fd)
        return Err("reactor_recv_nb_status failed")
    }
    let disp = handle_http_request(raw_req, state, now_ms)
    let _mod_w = reactor_mod(rx, cli_fd, 2)
    let _poll_w = reactor_poll_events(rx, timeout_ms)
    let _ev = reactor_last_events()
    let _sent = reactor_send_nb_off(cli_fd, disp.response, 0)
    let _del = reactor_del(rx, cli_fd)
    reactor_close(rx)
    tcp_close(cli_fd)
    tcp_close(listen_fd)
    return Ok(disp)
}

pub fn main() -> i64
    uses [IO]
{
    match backend_init(
        "127.0.0.1",
        "8443",
        "postgres://svc:supersecret@db.internal:5432/appdb",
        "prod-token-123",
        "info",
        2,
        8,
        100,
        60000,
    ) {
        Ok(s0) => {
            print(config_summary_redacted(s0.config))
            let r1 = handle_http_request("GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n", s0, 1000)
            print(i64_to_str(r1.status))
            let r2 = handle_http_request(
                "POST /v1/query HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer prod-token-123\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n{\"sql\":\"SELECT1\"}\r\n0\r\n\r\n",
                r1.state,
                1010,
            )
            print(i64_to_str(r2.status))
            return 0
        }
        Err(err) => {
            print(err)
            return 1
        }
    }
}

pub fn test_config_and_pool_init() {
    match backend_init("127.0.0.1", "8443", "postgres://u:pw@localhost:5432/db", "tok-1", "INFO", 2, 6, 10, 1000) {
        Ok(s) => {
            assert(s.config.port == 8443)
            assert(str_eq(s.config.log_level, "info"))
            assert(pool_is_valid(s.pool))
            assert(pool_is_healthy(s.pool))
            assert(s.pool.idle == 2)
            assert(s.pool.max_size == 6)
        }
        Err(_) => assert(false),
    }
}

pub fn test_health_and_auth_guard() {
    match backend_init("127.0.0.1", "8443", "postgres://u:pw@localhost:5432/db", "secret-tok", "info", 1, 4, 5, 1000) {
        Ok(s0) => {
            let r_health = handle_http_request("GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n", s0, 100)
            assert(r_health.status == 200)
            assert(str_contains(r_health.response, "\"status\":\"ok\""))

            let r_unauth = handle_http_request("GET /v1/pool/stats HTTP/1.1\r\nHost: localhost\r\n\r\n", r_health.state, 110)
            assert(r_unauth.status == 401)

            let r_stats = handle_http_request("GET /v1/pool/stats HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\n\r\n", r_unauth.state, 120)
            assert(r_stats.status == 200)
            assert(str_contains(r_stats.response, "\"idle\":1"))
        }
        Err(_) => assert(false),
    }
}

pub fn test_pooled_query_and_chunked_decode() {
    match backend_init("127.0.0.1", "8443", "postgres://u:pw@localhost:5432/db", "secret-tok", "info", 2, 4, 5, 1000) {
        Ok(s0) => {
            let req_ok = "POST /v1/query HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
            let r_ok = handle_http_request(req_ok, s0, 200)
            assert(r_ok.status == 200)
            assert(str_contains(r_ok.response, "\"bytes\":11"))
            assert(r_ok.state.pool.leased == 0)

            let req_bad = "POST /v1/query HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\nbad\r\n0\r\n\r\n"
            let r_bad = handle_http_request(req_bad, r_ok.state, 210)
            assert(r_bad.status == 400)
            assert(str_contains(r_bad.response, "bad_chunked_body"))
        }
        Err(_) => assert(false),
    }
}

pub fn test_h2_preface_and_frame_type() {
    match backend_init("127.0.0.1", "8443", "postgres://u:pw@localhost:5432/db", "secret-tok", "info", 1, 2, 5, 1000) {
        Ok(s0) => {
            let r_h2 = handle_http_request("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", s0, 300)
            assert(r_h2.status == 426)
            assert(h2_is_preface("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
            assert(!h2_is_preface("GET / HTTP/1.1\r\n\r\n"))
            // SETTINGS ACK: length=0 (000000), type=4 (04), flags=1 (01), stream=0 (00000000)
            assert(h2_frame_type("000000040100000000") == 4)
            // HEADERS: length=12 (00000c), type=1 (01), flags=5 (05), stream=1 (00000001)
            assert(h2_frame_type("00000c010500000001") == 1)
            // Oversized frame (> 16384 = 0x004001) rejected (-1)
            assert(h2_frame_type("004001000000000001") == -1)
        }
        Err(_) => assert(false),
    }
}

pub fn test_rate_limit_and_pool_exhaustion() {
    match backend_init("127.0.0.1", "8443", "postgres://u:pw@localhost:5432/db", "secret-tok", "info", 1, 2, 1, 1000) {
        Ok(s0) => {
            let r1 = handle_http_request("GET /v1/pool/stats HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\n\r\n", s0, 500)
            assert(r1.status == 200)
            let r2 = handle_http_request("GET /v1/pool/stats HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\n\r\n", r1.state, 510)
            assert(r2.status == 429)

            let drained = pool_drain(r2.state.pool)
            assert(pool_is_closed(drained))
            let acq = pool_acquire(drained)
            assert(!acq.ok)
            assert(str_eq(acq.err, "pool_closed"))
        }
        Err(_) => assert(false),
    }
}
