mod main
import lifecycle
import db
import observability
import auth_ratelimit
import veil_bridge
import router
import server

fn parse_dec_or(s: str, fallback: i64) -> i64 {
    let n: i64 = str_len(s)
    if n == 0 {
        return fallback
    }
    let mut acc: i64 = 0
    let mut i: i64 = 0
    while i < n {
        let ch: str = str_slice(s, i, i + 1)
        let d: i64 = if str_eq(ch, "0") { 0 }
            else if str_eq(ch, "1") { 1 }
            else if str_eq(ch, "2") { 2 }
            else if str_eq(ch, "3") { 3 }
            else if str_eq(ch, "4") { 4 }
            else if str_eq(ch, "5") { 5 }
            else if str_eq(ch, "6") { 6 }
            else if str_eq(ch, "7") { 7 }
            else if str_eq(ch, "8") { 8 }
            else if str_eq(ch, "9") { 9 }
            else { -1 }
        if d < 0 {
            return fallback
        }
        acc = acc * 10 + d
        i = i + 1
    }
    return acc
}

pub fn main() -> i64 uses [IO, Clock, CLI, Net.Listen] {
    if cli_has_flag("mint-demo-token") {
        let now_s: i64 = clock_now_s()
        let st0: BackendState = new_backend_state("isurus-api", 16, 4)
        print(mint_bearer_token(st0.auth, "svc-demo", "db:read", now_s + 300))
        let live_rc: i64 = rc_live()
        assert(live_rc == 0)
        return 0
    }
    if cli_has_flag("serve") {
        let port: i64 = match cli_flag("port") {
            Some(pv) => parse_dec_or(pv, 8080),
            None => 8080,
        }
        let max_req: i64 = match cli_flag("max-requests") {
            Some(mv) => parse_dec_or(mv, 0),
            None => 0,
        }
        let rate_lim: i64 = match cli_flag("rate-limit") {
            Some(rv) => parse_dec_or(rv, 60),
            None => 60,
        }
        let rc: i64 = serve_http_loop("127.0.0.1", port, max_req, rate_lim)
        let live_rc: i64 = rc_live()
        assert(live_rc == 0)
        return rc
    }
    print("=== Isurus Backend Kit v0.2.0 ===")
    let now_s: i64 = clock_now_s()
    let st0: BackendState = new_backend_state_with_limits("isurus-api", 128, 16, 60, now_s)
    let tok: str = mint_bearer_token(st0.auth, "svc-demo", "db:read", now_s + 300)

    let r1: HttpResponse = handle_request(st0, HttpRequest { method: "GET", path: "/readyz", body: "", auth_header: "", client_ip: "127.0.0.1" }, now_s)
    print(r1.access_log)

    let r2: HttpResponse = handle_request(r1.state, HttpRequest { method: "POST", path: "/api/v1/secure/query", body: "SELECT id, name FROM items WHERE id = $1", auth_header: str_concat("Bearer ", tok), client_ip: "127.0.0.1" }, now_s)
    print(r2.access_log)

    let r3: HttpResponse = handle_request(r2.state, HttpRequest { method: "GET", path: "/metrics", body: "", auth_header: "", client_ip: "127.0.0.1" }, now_s)
    print(r3.body)

    let live_rc: i64 = rc_live()
    assert(live_rc == 0)
    return 0
}

@test
pub fn test_lifecycle_graceful_drain_and_overload() {
    let lc0: Lifecycle = new_lifecycle(1)
    let r_start: AdmitResult = begin_request(lc0)
    assert(!r_start.accepted)
    assert(r_start.status_code == 503)

    let lc1: Lifecycle = mark_ready(r_start.lifecycle)
    let r_ok: AdmitResult = begin_request(lc1)
    assert(r_ok.accepted)
    assert(r_ok.lifecycle.in_flight == 1)

    let r_over: AdmitResult = begin_request(r_ok.lifecycle)
    assert(!r_over.accepted)
    assert(r_over.status_code == 429)

    let lc_drain: Lifecycle = initiate_drain(r_over.lifecycle)
    assert(is_draining(lc_drain))
    let r_drain: AdmitResult = begin_request(lc_drain)
    assert(!r_drain.accepted)
    assert(r_drain.status_code == 503)

    let lc_done: Lifecycle = finish_request(r_drain.lifecycle)
    assert(is_stopped(lc_done))
    assert(lc_done.in_flight == 0)
}

@test
pub fn test_db_pool_sqli_guard_and_idempotent_migrations() {
    let p0: DbPool = new_db_pool("postgres", 1)
    let m1: MigrationResult = apply_migration(p0, "0001_init", "CREATE TABLE users (id BIGINT PRIMARY KEY)")
    assert(m1.applied)
    let m1_dup: MigrationResult = apply_migration(m1.pool, "0001_init", "CREATE TABLE users (id BIGINT PRIMARY KEY)")
    assert(!m1_dup.applied)
    assert(m1_dup.skipped)
    assert(m1_dup.pool.migration_count == 1)

    assert(sql_is_safe_parameterized("SELECT id FROM users WHERE id = $1"))
    assert(!sql_is_safe_parameterized("SELECT * FROM users; DROP TABLE users;--"))
    assert(!sql_is_safe_parameterized("SELECT * FROM users WHERE name = '' OR '1'='1"))

    let c1: CheckoutResult = checkout_conn(m1_dup.pool)
    assert(c1.ok)
    let c2: CheckoutResult = checkout_conn(c1.pool)
    assert(!c2.ok)
    assert(str_eq(c2.error, "db_pool_exhausted"))
    let p_rel: DbPool = release_conn(c2.pool)
    assert(p_rel.checked_out == 0)
}

@test
pub fn test_jwt_oidc_auth_and_per_ip_rate_limiter() {
    let pol: AuthPolicy = new_auth_policy("https://auth.benthica.internal", "isurus-api", "db:read", secret("unit-test-signing-key"))
    let tok_ok: str = mint_bearer_token(pol, "alice", "db:read db:write", 1700000500)
    let d_ok: AuthDecision = verify_bearer_header(pol, str_concat("Bearer ", tok_ok), 1700000100)
    assert(d_ok.ok)
    assert(str_eq(d_ok.subject, "alice"))

    // Expired token -> 401
    let d_exp: AuthDecision = verify_bearer_header(pol, str_concat("Bearer ", tok_ok), 1700000900)
    assert(!d_exp.ok)
    assert(d_exp.status_code == 401)
    assert(str_eq(d_exp.reason, "token_expired"))

    // Insufficient scope -> 403
    let tok_low: str = mint_bearer_token(pol, "bob", "profile:read", 1700000500)
    let d_scope: AuthDecision = verify_bearer_header(pol, str_concat("Bearer ", tok_low), 1700000100)
    assert(!d_scope.ok)
    assert(d_scope.status_code == 403)

    // Per-IP rate limiter (max 2 per 60s window)
    let rl0: RateLimiter = new_rate_limiter(60, 2, 1700000000)
    let r1: RateLimitResult = check_rate_limit(rl0, "10.0.0.5", 1700000001)
    assert(r1.allowed)
    let r2: RateLimitResult = check_rate_limit(r1.limiter, "10.0.0.5", 1700000002)
    assert(r2.allowed)
    let r3: RateLimitResult = check_rate_limit(r2.limiter, "10.0.0.5", 1700000003)
    assert(!r3.allowed)
    assert(r3.retry_after_s > 0)
    // Different IP is unaffected
    let r_other: RateLimitResult = check_rate_limit(r3.limiter, "10.0.0.9", 1700000003)
    assert(r_other.allowed)
}

@test
pub fn test_veil_ephemeral_lease_replay_revocation_and_canary() {
    let b0: VeilBrokerState = new_veil_broker(secret("veil-test-master"))
    let l1: SecretLease = issue_ephemeral_lease(b0, "ls-1", "prod_pg_db", "nonce-0001-abcdef", 1700000500, secret("postgres://real"))
    let o1: LeaseVerifyOutcome = consume_ephemeral_lease(b0, l1, 1700000100)
    assert(o1.accepted)
    assert(!o1.canary_triggered)
    assert(o1.broker.leases_verified == 1)

    // Replaying same nonce triggers canary + realistic non-fingerprinted honey decoy
    let l2: SecretLease = issue_ephemeral_lease(o1.broker, "ls-2", "prod_pg_db", "nonce-0001-abcdef", 1700000500, secret("postgres://real"))
    let o2: LeaseVerifyOutcome = consume_ephemeral_lease(o1.broker, l2, 1700000105)
    assert(!o2.accepted)
    assert(o2.canary_triggered)
    assert(str_eq(o2.reason, "replayed_nonce"))
    assert(str_starts_with(o2.decoy_sample, "postgres://app_svc:pg_"))
    assert(!str_contains(o2.decoy_sample, "veil"))

    // Revoked lease triggers canary
    let b_rev: VeilBrokerState = revoke_ephemeral_lease(o2.broker, "ls-3")
    let l3: SecretLease = issue_ephemeral_lease(b_rev, "ls-3", "api_key", "nonce-0003-999999", 1700000500, secret("sk-proj-real"))
    let o3: LeaseVerifyOutcome = consume_ephemeral_lease(b_rev, l3, 1700000110)
    assert(!o3.accepted)
    assert(o3.canary_triggered)
    assert(str_eq(o3.reason, "revoked_lease"))
    assert(str_starts_with(o3.decoy_sample, "sk-proj-"))
}

@test
pub fn test_router_security_headers_problem_json_auth_and_redaction() {
    let st0: BackendState = new_backend_state_with_limits("isurus-api", 16, 4, 10, 1700000000)

    // Unauthenticated call to /api/v1/secure/query -> 401
    let r_unauth: HttpResponse = handle_request(st0, HttpRequest { method: "POST", path: "/api/v1/secure/query", body: "SELECT 1", auth_header: "", client_ip: "10.0.0.1" }, 1700000000)
    assert(r_unauth.status == 401)
    assert(str_eq(r_unauth.content_type, "application/problem+json"))

    // Valid Bearer JWT call to /api/v1/secure/query -> 200 + Veil lease verified
    let tok: str = mint_bearer_token(r_unauth.state.auth, "svc-worker", "db:read", 1700000500)
    let r_sec: HttpResponse = handle_request(r_unauth.state, HttpRequest { method: "POST", path: "/api/v1/secure/query", body: "SELECT id FROM items WHERE id = $1", auth_header: str_concat("Bearer ", tok), client_ip: "10.0.0.1" }, 1700000001)
    assert(r_sec.status == 200)
    assert(str_contains(r_sec.body, "\"veil_lease_verified\":true"))
    let wire: str = format_http_response(r_sec)
    assert(str_contains(wire, "Strict-Transport-Security:"))
    assert(str_contains(wire, "X-Content-Type-Options: nosniff"))

    // SQLi + secret in body -> 400 Problem+JSON + redacted access log
    let r_sqli: HttpResponse = handle_request(r_sec.state, HttpRequest { method: "POST", path: "/api/v1/query", body: "SELECT 1; DROP TABLE items; Bearer sk-proj-secret", auth_header: "", client_ip: "10.0.0.1" }, 1700000002)
    assert(r_sqli.status == 400)
    assert(str_contains(r_sqli.access_log, "[REDACTED_CREDENTIAL]"))
    assert(!str_contains(r_sqli.access_log, "sk-proj-secret"))

    let r_metrics: HttpResponse = handle_request(r_sqli.state, HttpRequest { method: "GET", path: "/metrics", body: "", auth_header: "", client_ip: "10.0.0.1" }, 1700000003)
    assert(r_metrics.status == 200)
    assert(str_contains(r_metrics.body, "isurus_http_auth_denied_total 1"))
    assert(str_contains(r_metrics.body, "isurus_veil_leases_verified_total 1"))
}

@test
pub fn test_http_request_parser_extracts_headers_and_body() {
    let raw: str = "POST /api/v1/secure/query HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer v1.abc.def\r\nX-Forwarded-For: 203.0.113.10, 10.0.0.1\r\n\r\nSELECT 1"
    let req: HttpRequest = parse_http_request(untrusted(raw))
    assert(str_eq(req.method, "POST"))
    assert(str_eq(req.path, "/api/v1/secure/query"))
    assert(str_eq(req.auth_header, "Bearer v1.abc.def"))
    assert(str_eq(req.client_ip, "203.0.113.10"))
    assert(str_eq(req.body, "SELECT 1"))
}
