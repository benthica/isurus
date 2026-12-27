mod router
import lifecycle
import db
import observability
import auth_ratelimit
import veil_bridge

// Production HTTP/1.1 router with security headers, RFC 9457 Problem+JSON errors,
// drain gate, per-IP rate limiter, JWT/OIDC auth middleware, Veil ephemeral lease broker,
// SQL guard, and observability endpoints.

pub struct BackendState {
    service_name: str,
    lc: Lifecycle,
    pool: DbPool,
    auth: AuthPolicy,
    limiter: RateLimiter,
    veil: VeilBrokerState,
    req_seq: i64,
    total_5xx: i64,
    auth_denied: i64,
}

pub struct HttpRequest {
    method: str,
    path: str,
    body: str,
    auth_header: str,
    client_ip: str,
}

pub struct HttpResponse {
    status: i64,
    content_type: str,
    trace_id: str,
    retry_after_s: i64,
    body: str,
    access_log: str,
    state: BackendState,
}

pub fn new_backend_state_with_limits(
    service_name: str,
    max_in_flight: i64,
    max_db_conns: i64,
    rate_limit_per_ip: i64,
    now_s: i64,
) -> BackendState {
    let lc0: Lifecycle = mark_ready(new_lifecycle(max_in_flight))
    let p0: DbPool = new_db_pool("postgres", max_db_conns)
    let m1: MigrationResult = apply_migration(p0, "0001_init_items", "CREATE TABLE items (id BIGINT PRIMARY KEY, name TEXT NOT NULL)")
    let auth0: AuthPolicy = new_auth_policy("https://auth.benthica.internal", service_name, "db:read", secret("isurus-jwt-dev-signing-key-v1"))
    let rl0: RateLimiter = new_rate_limiter(60, rate_limit_per_ip, now_s)
    let veil0: VeilBrokerState = new_veil_broker(secret("isurus-veil-master-key-v1"))
    return BackendState {
        service_name: service_name,
        lc: lc0,
        pool: m1.pool,
        auth: auth0,
        limiter: rl0,
        veil: veil0,
        req_seq: 0,
        total_5xx: 0,
        auth_denied: 0,
    }
}

pub fn new_backend_state(service_name: str, max_in_flight: i64, max_db_conns: i64) -> BackendState {
    return new_backend_state_with_limits(service_name, max_in_flight, max_db_conns, 60, 0)
}

fn problem_json(status: i64, title: str, detail: str, trace_id: str) -> str {
    return str_concat(
        "{\"type\":\"about:blank\",\"title\":\"",
        str_concat(
            title,
            str_concat(
                "\",\"status\":",
                str_concat(
                    i64_to_str(status),
                    str_concat(
                        ",\"detail\":\"",
                        str_concat(detail, str_concat("\",\"trace_id\":\"", str_concat(trace_id, "\"}"))),
                    ),
                ),
            ),
        ),
    )
}

fn status_reason(status: i64) -> str {
    if status == 200 {
        return "OK"
    }
    if status == 400 {
        return "Bad Request"
    }
    if status == 401 {
        return "Unauthorized"
    }
    if status == 403 {
        return "Forbidden"
    }
    if status == 404 {
        return "Not Found"
    }
    if status == 429 {
        return "Too Many Requests"
    }
    if status == 503 {
        return "Service Unavailable"
    }
    return "Internal Server Error"
}

pub fn format_http_response(resp: HttpResponse) -> str {
    let head: str = str_concat(
        "HTTP/1.1 ",
        str_concat(i64_to_str(resp.status), str_concat(" ", str_concat(status_reason(resp.status), "\r\n"))),
    )
    let retry_hdr: str = if resp.retry_after_s > 0 {
        str_concat("Retry-After: ", str_concat(i64_to_str(resp.retry_after_s), "\r\n"))
    } else {
        ""
    }
    let hdrs: str = str_concat(
        str_concat("Content-Type: ", str_concat(resp.content_type, "\r\n")),
        str_concat(
            str_concat("Content-Length: ", str_concat(i64_to_str(str_len(resp.body)), "\r\n")),
            str_concat(
                str_concat("X-Trace-Id: ", str_concat(resp.trace_id, "\r\n")),
                str_concat(
                    retry_hdr,
                    "Strict-Transport-Security: max-age=63072000; includeSubDomains\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'none'\r\nConnection: close\r\n\r\n",
                ),
            ),
        ),
    )
    return str_concat(str_concat(head, hdrs), resp.body)
}

fn update_state(
    st: BackendState,
    lc: Lifecycle,
    pool: DbPool,
    limiter: RateLimiter,
    veil: VeilBrokerState,
    seq: i64,
    total_5xx: i64,
    auth_denied: i64,
) -> BackendState {
    return BackendState {
        service_name: st.service_name,
        lc: lc,
        pool: pool,
        auth: st.auth,
        limiter: limiter,
        veil: veil,
        req_seq: seq,
        total_5xx: total_5xx,
        auth_denied: auth_denied,
    }
}

pub fn handle_request(st: BackendState, req: HttpRequest, now_s: i64) -> HttpResponse {
    let seq: i64 = st.req_seq + 1
    let trace_id: str = make_trace_id(st.service_name, seq, now_s)

    // Operational liveness/readiness/metrics endpoints bypass auth & rate-limit
    if str_eq(req.method, "GET") && str_eq(req.path, "/healthz") {
        let body: str = render_healthz_json(st.service_name, st.lc)
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 200, 1, "healthz")
        let next_st: BackendState = update_state(st, st.lc, st.pool, st.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
        return HttpResponse { status: 200, content_type: "application/json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
    }

    if str_eq(req.method, "GET") && str_eq(req.path, "/readyz") {
        let ready: bool = is_ready(st.lc) && st.pool.healthy
        let code: i64 = if ready { 200 } else { 503 }
        let body: str = render_readyz_json(st.service_name, st.lc, st.pool)
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, code, 1, "readyz")
        let next_5xx: i64 = if code >= 500 { st.total_5xx + 1 } else { st.total_5xx }
        let next_st: BackendState = update_state(st, st.lc, st.pool, st.limiter, st.veil, seq, next_5xx, st.auth_denied)
        return HttpResponse { status: code, content_type: "application/json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
    }

    if str_eq(req.method, "GET") && str_eq(req.path, "/metrics") {
        let body: str = render_prometheus_metrics(st.lc, st.pool, st.total_5xx, st.auth_denied, st.limiter.total_limited, st.veil.leases_verified, st.veil.canary_alerts)
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 200, 1, "metrics")
        let next_st: BackendState = update_state(st, st.lc, st.pool, st.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
        return HttpResponse { status: 200, content_type: "text/plain; version=0.0.4", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
    }

    // 1. Per-IP Rate Limiter gate
    let rl: RateLimitResult = check_rate_limit(st.limiter, req.client_ip, now_s)
    if !rl.allowed {
        let body: str = problem_json(429, "Too Many Requests", "rate_limit_exceeded", trace_id)
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 429, 1, "rate_limit_exceeded")
        let next_st: BackendState = update_state(st, st.lc, st.pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
        return HttpResponse { status: 429, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: rl.retry_after_s, body: body, access_log: log, state: next_st }
    }

    // 2. Lifecycle admission gate (503 during drain, 429 on overload)
    let admit: AdmitResult = begin_request(st.lc)
    if !admit.accepted {
        let body: str = problem_json(admit.status_code, status_reason(admit.status_code), admit.reason, trace_id)
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, admit.status_code, 1, admit.reason)
        let next_5xx: i64 = if admit.status_code >= 500 { st.total_5xx + 1 } else { st.total_5xx }
        let next_st: BackendState = update_state(st, admit.lifecycle, st.pool, rl.limiter, st.veil, seq, next_5xx, st.auth_denied)
        return HttpResponse { status: admit.status_code, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
    }

    // 3. JWT/OIDC + Veil Ephemeral Lease protected route: POST /api/v1/secure/query
    if str_eq(req.method, "POST") && str_eq(req.path, "/api/v1/secure/query") {
        let auth_dec: AuthDecision = verify_bearer_header(st.auth, req.auth_header, now_s)
        if !auth_dec.ok {
            let done_lc: Lifecycle = finish_request(admit.lifecycle)
            let body: str = problem_json(auth_dec.status_code, status_reason(auth_dec.status_code), auth_dec.reason, trace_id)
            let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, auth_dec.status_code, 1, auth_dec.reason)
            let next_st: BackendState = update_state(st, done_lc, st.pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied + 1)
            return HttpResponse { status: auth_dec.status_code, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
        }
        if !sql_is_safe_parameterized(req.body) {
            let done_lc: Lifecycle = finish_request(admit.lifecycle)
            let body: str = problem_json(400, "Bad Request", "rejected_unsafe_sql_query", trace_id)
            let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 400, 2, req.body)
            let next_st: BackendState = update_state(st, done_lc, st.pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
            return HttpResponse { status: 400, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
        }
        // Mint & consume single-use Veil ephemeral DB lease for this request (zero .env)
        let nonce_hex: str = str_slice(crypto_bytes_to_hex(crypto_blake2b(str_concat(trace_id, i64_to_str(seq)))), 0, 24)
        let lease: SecretLease = issue_ephemeral_lease(
            st.veil,
            str_concat("lease-", i64_to_str(seq)),
            "prod_pg_db",
            nonce_hex,
            now_s + 60,
            secret("postgres://ephemeral_svc@db.internal:5432/app?sslmode=require"),
        )
        let lease_res: LeaseVerifyOutcome = consume_ephemeral_lease(st.veil, lease, now_s)
        if !lease_res.accepted {
            let done_lc: Lifecycle = finish_request(admit.lifecycle)
            let body: str = problem_json(403, "Forbidden", lease_res.reason, trace_id)
            let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 403, 2, lease_res.reason)
            let next_st: BackendState = update_state(st, done_lc, st.pool, rl.limiter, lease_res.broker, seq, st.total_5xx, st.auth_denied + 1)
            return HttpResponse { status: 403, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
        }
        let chk: CheckoutResult = checkout_conn(st.pool)
        if !chk.ok {
            let done_lc: Lifecycle = finish_request(admit.lifecycle)
            let body: str = problem_json(503, "Service Unavailable", chk.error, trace_id)
            let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 503, 2, chk.error)
            let next_st: BackendState = update_state(st, done_lc, chk.pool, rl.limiter, lease_res.broker, seq, st.total_5xx + 1, st.auth_denied)
            return HttpResponse { status: 503, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
        }
        let rel_pool: DbPool = release_conn(chk.pool)
        let done_lc: Lifecycle = finish_request(admit.lifecycle)
        let body: str = str_concat(
            "{\"ok\":true,\"subject\":\"",
            str_concat(
                auth_dec.subject,
                str_concat(
                    "\",\"veil_lease_verified\":true,\"conn_id\":",
                    str_concat(i64_to_str(chk.conn_id), "}"),
                ),
            ),
        )
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 200, 3, "secure_query_ok")
        let next_st: BackendState = update_state(st, done_lc, rel_pool, rl.limiter, lease_res.broker, seq, st.total_5xx, st.auth_denied)
        return HttpResponse { status: 200, content_type: "application/json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
    }

    // 4. Parameterized DB-backed API route: POST /api/v1/query
    if str_eq(req.method, "POST") && str_eq(req.path, "/api/v1/query") {
        if !sql_is_safe_parameterized(req.body) {
            let done_lc: Lifecycle = finish_request(admit.lifecycle)
            let body: str = problem_json(400, "Bad Request", "rejected_unsafe_sql_query", trace_id)
            let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 400, 2, req.body)
            let next_st: BackendState = update_state(st, done_lc, st.pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
            return HttpResponse { status: 400, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
        }
        let chk: CheckoutResult = checkout_conn(st.pool)
        if !chk.ok {
            let done_lc: Lifecycle = finish_request(admit.lifecycle)
            let body: str = problem_json(503, "Service Unavailable", chk.error, trace_id)
            let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 503, 2, chk.error)
            let next_st: BackendState = update_state(st, done_lc, chk.pool, rl.limiter, st.veil, seq, st.total_5xx + 1, st.auth_denied)
            return HttpResponse { status: 503, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
        }
        let rel_pool: DbPool = release_conn(chk.pool)
        let done_lc: Lifecycle = finish_request(admit.lifecycle)
        let body: str = str_concat("{\"ok\":true,\"conn_id\":", str_concat(i64_to_str(chk.conn_id), str_concat(",\"schema_checksum\":\"", str_concat(rel_pool.schema_checksum, "\"}"))))
        let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 200, 3, "query_ok")
        let next_st: BackendState = update_state(st, done_lc, rel_pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
        return HttpResponse { status: 200, content_type: "application/json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
    }

    // Default 404 RFC 9457 Problem+JSON
    let done_lc: Lifecycle = finish_request(admit.lifecycle)
    let body: str = problem_json(404, "Not Found", "route_not_found", trace_id)
    let log: str = format_access_log_jsonl(st.service_name, trace_id, req.method, req.path, 404, 1, "not_found")
    let next_st: BackendState = update_state(st, done_lc, st.pool, rl.limiter, st.veil, seq, st.total_5xx, st.auth_denied)
    return HttpResponse { status: 404, content_type: "application/problem+json", trace_id: trace_id, retry_after_s: 0, body: body, access_log: log, state: next_st }
}
