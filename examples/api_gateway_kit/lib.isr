mod api_gateway_kit

import otel_trace
import auth_claims
import http_problem
import rate_limit
import db_tx
import redis_cache

pub struct GatewayRequest {
    traceparent: str,
    claims: Claims,
    required_role: str,
    required_scope: str,
    namespace: str,
    entity: str,
    resource_id: str,
    request_path: str,
    now_secs: i64,
    now_ms: i64,
    cost: i64,
}

pub struct GatewayConfig {
    claim_policy: ClaimPolicy,
    child_span_seed: i64,
}

pub struct GatewayResult {
    allowed: bool,
    status: i64,
    stage: str,
    trace_id: str,
    child_traceparent: str,
    cache_key: str,
    ratelimit_key: str,
    bucket: TokenBucket,
    remaining: i64,
    retry_after_ms: i64,
    tx_sql: str,
    problem_json: str,
    http_response: str,
    err: str,
}

fn reject_result(
    stage: str,
    base_problem: ProblemDetails,
    instance: str,
    trace_id: str,
    bucket: TokenBucket,
    remaining: i64,
    retry_after_ms: i64,
    err: str,
) -> GatewayResult
    uses []
{
    let p = with_instance(base_problem, instance)
    return GatewayResult {
        allowed: false,
        status: p.status,
        stage: stage,
        trace_id: trace_id,
        child_traceparent: "",
        cache_key: "",
        ratelimit_key: "",
        bucket: bucket,
        remaining: remaining,
        retry_after_ms: retry_after_ms,
        tx_sql: "",
        problem_json: to_json(p),
        http_response: to_http_response(p),
        err: err,
    }
}

pub fn guard_request(req: GatewayRequest, cfg: GatewayConfig, bucket: TokenBucket) -> GatewayResult
    uses []
{
    // 1. Parse and validate W3C traceparent header
    let tp = parse_traceparent(req.traceparent)
    if !tp.ok {
        let p = bad_request(str_concat("invalid traceparent: ", tp.err))
        return reject_result("traceparent", p, req.request_path, "", bucket, bucket.tokens, 0, tp.err)
    }
    let trace_id = tp.ctx.trace_id
    let child_id = derive_child_span_id(tp.ctx.span_id, cfg.child_span_seed)
    let child_tp = next_child_traceparent(req.traceparent, child_id)

    // 2. Validate JWT claims
    let cv = validate_claims(req.claims, cfg.claim_policy, req.now_secs)
    if !cv.ok {
        let p = unauthorized(str_concat("invalid claims: ", cv.err))
        return reject_result("auth", p, req.request_path, trace_id, bucket, bucket.tokens, 0, cv.err)
    }

    // 3. Enforce RBAC role and scope checks
    if str_len(req.required_role) > 0 && !has_role(req.claims, req.required_role) {
        let p = forbidden(str_concat("missing role: ", req.required_role))
        return reject_result("rbac", p, req.request_path, trace_id, bucket, bucket.tokens, 0, "missing_role")
    }
    if str_len(req.required_scope) > 0 && !has_scope(req.claims, req.required_scope) {
        let p = forbidden(str_concat("missing scope: ", req.required_scope))
        return reject_result("rbac", p, req.request_path, trace_id, bucket, bucket.tokens, 0, "missing_scope")
    }

    // 4. Enforce token-bucket rate limit
    let rl = token_bucket_consume(bucket, req.now_ms, req.cost)
    if !rl.allowed {
        let p = too_many_requests(str_concat("rate limit exceeded: ", rl.err))
        return reject_result("rate_limit", p, req.request_path, trace_id, rl.bucket, rl.remaining, rl.retry_after_ms, rl.err)
    }

    // 5. Build safe Redis cache key and rate-limit key
    let ck_res = build_cache_key(req.namespace, req.entity, req.resource_id)
    let mut cache_key = ""
    match ck_res {
        Ok(k) => {
            cache_key = k
        },
        Err(e) => {
            let p = bad_request(e)
            return reject_result("cache_key", p, req.request_path, trace_id, rl.bucket, rl.remaining, 0, e)
        },
    }

    let rlk_res = build_ratelimit_key(req.namespace, "api", req.claims.sub)
    let mut ratelimit_key = ""
    match rlk_res {
        Ok(k) => {
            ratelimit_key = k
        },
        Err(e) => {
            let p = bad_request(e)
            return reject_result("cache_key", p, req.request_path, trace_id, rl.bucket, rl.remaining, 0, e)
        },
    }

    return GatewayResult {
        allowed: true,
        status: 200,
        stage: "ok",
        trace_id: trace_id,
        child_traceparent: child_tp,
        cache_key: cache_key,
        ratelimit_key: ratelimit_key,
        bucket: rl.bucket,
        remaining: rl.remaining,
        retry_after_ms: rl.retry_after_ms,
        tx_sql: "",
        problem_json: "",
        http_response: "",
        err: "",
    }
}

pub fn guard_and_begin_tx(req: GatewayRequest, cfg: GatewayConfig, bucket: TokenBucket) -> GatewayResult
    uses []
{
    let gr = guard_request(req, cfg, bucket)
    if !gr.allowed {
        return gr
    }
    let tx0 = tx_new()
    let tr = begin(tx0)
    if !tr.ok {
        let p = internal_server_error(str_concat("transaction error: ", tr.err))
        return reject_result("tx", p, req.request_path, gr.trace_id, gr.bucket, gr.remaining, 0, tr.err)
    }
    return GatewayResult {
        allowed: true,
        status: gr.status,
        stage: gr.stage,
        trace_id: gr.trace_id,
        child_traceparent: gr.child_traceparent,
        cache_key: gr.cache_key,
        ratelimit_key: gr.ratelimit_key,
        bucket: gr.bucket,
        remaining: gr.remaining,
        retry_after_ms: gr.retry_after_ms,
        tx_sql: tr.sql,
        problem_json: "",
        http_response: "",
        err: "",
    }
}

pub fn format_gateway_rate_limit_headers(res: GatewayResult, limit: i64) -> vec[str]
    uses []
{
    return format_rate_limit_headers(limit, res.remaining, res.retry_after_ms, res.allowed)
}

pub fn cache_decision_for_gateway(found: bool, value: str, age_ms: i64, soft_ttl_ms: i64, hard_ttl_ms: i64) -> res[CacheDecision, str]
    uses []
{
    return cache_aside_decide(found, value, age_ms, soft_ttl_ms, hard_ttl_ms)
}
