mod test_api_gateway_kit

import lib

fn default_policy() -> ClaimPolicy {
    let mut algs: vec[str] = []
    algs.push("RS256")
    algs.push("EdDSA")
    return policy_new("https://auth.example.com", "api://orders", algs, 30, true)
}

fn default_config() -> GatewayConfig {
    return GatewayConfig {
        claim_policy: default_policy(),
        child_span_seed: 42,
    }
}

fn valid_claims() -> Claims {
    let mut scopes: vec[str] = []
    scopes.push("orders:read")
    scopes.push("orders:write")
    let mut roles: vec[str] = []
    roles.push("viewer")
    roles.push("operator")
    return Claims {
        alg: "RS256",
        iss: "https://auth.example.com",
        aud: "api://orders",
        sub: "user-123",
        exp: 2000,
        nbf: 1000,
        iat: 1000,
        has_exp: true,
        has_nbf: true,
        scopes: scopes,
        roles: roles,
    }
}

fn valid_request() -> GatewayRequest {
    return GatewayRequest {
        traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        claims: valid_claims(),
        required_role: "operator",
        required_scope: "orders:read",
        namespace: "prod",
        entity: "order",
        resource_id: "42",
        request_path: "/v1/orders/42",
        now_secs: 1500,
        now_ms: 10000,
        cost: 1,
    }
}

pub fn test_happy_path_end_to_end() -> bool {
    let cfg = default_config()
    let req = valid_request()
    let bucket = token_bucket_new(5, 1, 10000)
    let r = guard_request(req, cfg, bucket)
    let child = parse_traceparent(r.child_traceparent)
    return r.allowed
        && r.status == 200
        && str_eq(r.stage, "ok")
        && str_eq(r.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736")
        && child.ok
        && str_eq(child.ctx.trace_id, r.trace_id)
        && !str_eq(child.ctx.span_id, "00f067aa0ba902b7")
        && str_eq(r.cache_key, "prod:order:42")
        && str_eq(r.ratelimit_key, "prod:rl:api:user-123")
        && r.remaining == 4
        && r.retry_after_ms == 0
        && str_eq(r.problem_json, "")
        && str_eq(r.err, "")
}

pub fn test_invalid_traceparent_returns_400_problem() -> bool {
    let cfg = default_config()
    let mut req = valid_request()
    req.traceparent = "00-00000000000000000000000000000000-00f067aa0ba902b7-01"
    let bucket = token_bucket_new(5, 1, 10000)
    let r = guard_request(req, cfg, bucket)
    return !r.allowed
        && r.status == 400
        && str_eq(r.stage, "traceparent")
        && str_eq(r.err, "zero_trace_id")
        && str_contains(r.problem_json, "\"status\":400")
        && str_contains(r.problem_json, "\"title\":\"Bad Request\"")
        && str_contains(r.problem_json, "\"instance\":\"/v1/orders/42\"")
        && str_contains(r.http_response, "Content-Type: application/problem+json")
}

pub fn test_invalid_claims_returns_401_and_keeps_trace_id() -> bool {
    let cfg = default_config()
    let mut req = valid_request()
    req.claims.alg = "none"
    let bucket = token_bucket_new(5, 1, 10000)
    let r = guard_request(req, cfg, bucket)
    return !r.allowed
        && r.status == 401
        && str_eq(r.stage, "auth")
        && str_eq(r.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736")
        && str_contains(r.problem_json, "\"status\":401")
        && str_contains(r.problem_json, "\"title\":\"Unauthorized\"")
        && r.remaining == 5
}

pub fn test_expired_claims_returns_401() -> bool {
    let cfg = default_config()
    let mut req = valid_request()
    req.now_secs = 2500
    let bucket = token_bucket_new(5, 1, 10000)
    let r = guard_request(req, cfg, bucket)
    return !r.allowed
        && r.status == 401
        && str_eq(r.stage, "auth")
        && str_contains(r.problem_json, "\"status\":401")
}

pub fn test_missing_role_returns_403() -> bool {
    let cfg = default_config()
    let mut req = valid_request()
    req.required_role = "admin"
    let bucket = token_bucket_new(5, 1, 10000)
    let r = guard_request(req, cfg, bucket)
    return !r.allowed
        && r.status == 403
        && str_eq(r.stage, "rbac")
        && str_eq(r.err, "missing_role")
        && str_eq(r.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736")
        && str_contains(r.problem_json, "\"status\":403")
        && str_contains(r.problem_json, "\"title\":\"Forbidden\"")
}

pub fn test_missing_scope_returns_403() -> bool {
    let cfg = default_config()
    let mut req = valid_request()
    req.required_scope = "orders:delete"
    let bucket = token_bucket_new(5, 1, 10000)
    let r = guard_request(req, cfg, bucket)
    return !r.allowed
        && r.status == 403
        && str_eq(r.stage, "rbac")
        && str_eq(r.err, "missing_scope")
        && str_contains(r.problem_json, "\"status\":403")
}

pub fn test_rate_limit_exhaustion_and_refill() -> bool {
    let cfg = default_config()
    let mut req = valid_request()
    let b0 = token_bucket_new(2, 1, 10000)

    let r1 = guard_request(req, cfg, b0)
    let r2 = guard_request(req, cfg, r1.bucket)
    let r3 = guard_request(req, cfg, r2.bucket)

    let headers = format_gateway_rate_limit_headers(r3, 2)
    let mut has_retry = false
    for h in headers {
        if str_contains(h, "Retry-After:") {
            has_retry = true
        }
    }

    // Advance clock by 1000 ms to refill 1 token
    req.now_ms = 11000
    let r4 = guard_request(req, cfg, r3.bucket)

    return r1.allowed && r1.remaining == 1
        && r2.allowed && r2.remaining == 0
        && !r3.allowed
        && r3.status == 429
        && str_eq(r3.stage, "rate_limit")
        && r3.remaining == 0
        && r3.retry_after_ms > 0
        && str_contains(r3.problem_json, "\"status\":429")
        && str_contains(r3.problem_json, "\"title\":\"Too Many Requests\"")
        && has_retry
        && r4.allowed && r4.remaining == 0
}

pub fn test_rate_limit_clock_regression_fails_closed() -> bool {
    let cfg = default_config()
    let mut req = valid_request()
    req.now_ms = 9000
    let bucket = token_bucket_new(5, 1, 10000)
    let r = guard_request(req, cfg, bucket)
    return !r.allowed
        && r.status == 429
        && str_eq(r.stage, "rate_limit")
        && str_eq(r.err, "clock_regression")
}

pub fn test_cache_key_injection_returns_400() -> bool {
    let cfg = default_config()
    let mut req = valid_request()
    req.resource_id = "42:admin"
    let bucket = token_bucket_new(5, 1, 10000)
    let r = guard_request(req, cfg, bucket)
    return !r.allowed
        && r.status == 400
        && str_eq(r.stage, "cache_key")
        && str_contains(r.problem_json, "\"status\":400")
        && str_eq(r.cache_key, "")
}

pub fn test_guard_and_begin_tx_integration() -> bool {
    let cfg = default_config()
    let req = valid_request()
    let bucket = token_bucket_new(5, 1, 10000)
    let ok_res = guard_and_begin_tx(req, cfg, bucket)

    let mut bad_req = valid_request()
    bad_req.required_role = "superadmin"
    let bad_res = guard_and_begin_tx(bad_req, cfg, bucket)

    return ok_res.allowed
        && str_eq(ok_res.tx_sql, "BEGIN")
        && !bad_res.allowed
        && bad_res.status == 403
        && str_eq(bad_res.tx_sql, "")
}

pub fn test_cache_aside_decision_integration() -> bool {
    let hit = cache_decision_for_gateway(true, "{\"ok\":true}", 500, 1000, 5000)
    let stale = cache_decision_for_gateway(true, "{\"ok\":true}", 2000, 1000, 5000)
    let miss = cache_decision_for_gateway(false, "", 0, 1000, 5000)

    let mut ok_hit = false
    match hit {
        Ok(d) => {
            ok_hit = is_cache_hit(d) && !d.should_refresh
        },
        Err(_e) => {
            ok_hit = false
        },
    }

    let mut ok_stale = false
    match stale {
        Ok(d) => {
            ok_stale = is_cache_stale(d) && d.should_refresh
        },
        Err(_e) => {
            ok_stale = false
        },
    }

    let mut ok_miss = false
    match miss {
        Ok(d) => {
            ok_miss = is_cache_miss(d)
        },
        Err(_e) => {
            ok_miss = false
        },
    }

    return ok_hit && ok_stale && ok_miss
}

pub fn test_problem_json_escapes_special_chars() -> bool {
    let cfg = default_config()
    let mut req = valid_request()
    req.required_role = "admin"
    req.request_path = "/v1/items/\"quoted\""
    let bucket = token_bucket_new(5, 1, 10000)
    let r = guard_request(req, cfg, bucket)
    return !r.allowed
        && r.status == 403
        && str_contains(r.problem_json, "\\\"quoted\\\"")
}
