mod security_gateway_kit

import cors_policy
import csp_headers
import webhook_sig
import idempotency_store
import http_problem

// Zero-capability (`allow = []`) webhook/browser security gate composing:
//   cors_policy -> webhook_sig -> idempotency_store -> csp_headers -> http_problem.

pub struct SecurityConfig {
    cors: CorsPolicy,
    webhook_policy: VerifyPolicy,
    csp_nonce: str,
    hsts: HstsOptions,
}

pub struct SecurityRequest {
    method: str,
    origin: str,
    request_method: str,
    request_headers: str,
    request_path: str,
    sig_header: str,
    payload: str,
    expected_sig_hex: str,
    idempotency_key: str,
    request_hash: str,
    now_secs: i64,
    now_ms: i64,
}

pub struct SecurityGateResult {
    allowed: bool,
    status: i64,
    stage: str,
    action: str,
    store: IdemStore,
    replay_status: i64,
    replay_body: str,
    response_headers: str,
    problem_json: str,
    http_response: str,
    err: str,
}

pub struct SecurityHeadersResult {
    ok: bool,
    stage: str,
    err: str,
    headers_crlf: str,
}

// Constructs a strict default SecurityConfig for webhook + browser API endpoints.
pub fn default_security_config(allowed_origins: str, csp_nonce: str) -> SecurityConfig
    uses []
{
    let cors = cors_policy_new(
        allowed_origins,
        "POST,OPTIONS",
        "Content-Type,X-Webhook-Signature,Idempotency-Key",
        false,
        600,
    )
    return SecurityConfig {
        cors: cors,
        webhook_policy: policy_default_sha256(),
        csp_nonce: csp_nonce,
        hsts: hsts_strict_options(),
    }
}

// Builds strict CSP (with optional validated script nonce), HSTS, and standard
// API hardening response headers formatted as CRLF lines. Fails closed on
// invalid nonce or HSTS options.
pub fn build_response_security_headers(cfg: SecurityConfig) -> SecurityHeadersResult
    uses []
{
    let mut csp_b = csp_strict_default()
    if str_len(cfg.csp_nonce) > 0 {
        csp_b = csp_with_script_nonce(csp_b, cfg.csp_nonce)
    }
    let csp_res = csp_build(csp_b)
    if !csp_res.ok {
        return SecurityHeadersResult {
            ok: false,
            stage: "csp",
            err: csp_res.err,
            headers_crlf: "",
        }
    }
    let hsts_res = hsts_value(
        cfg.hsts.max_age,
        cfg.hsts.include_subdomains,
        cfg.hsts.preload,
    )
    if !hsts_res.ok {
        return SecurityHeadersResult {
            ok: false,
            stage: "hsts",
            err: hsts_res.err,
            headers_crlf: "",
        }
    }
    let mut headers: vec[Header] = []
    headers.push(Header { name: "Content-Security-Policy", value: csp_res.value })
    headers.push(Header { name: "Strict-Transport-Security", value: hsts_res.value })
    headers.push(x_content_type_options_nosniff())
    headers.push(referrer_policy_no_referrer())
    headers.push(x_frame_options_deny())
    headers.push(permissions_policy_strict())
    return SecurityHeadersResult {
        ok: true,
        stage: "ok",
        err: "",
        headers_crlf: format_headers_crlf(headers),
    }
}

fn format_problem_http_with_headers(p: ProblemDetails, extra_headers: str) -> str
    uses []
{
    let body = to_json(p)
    let mut reason = p.title
    if str_len(reason) == 0 {
        reason = status_title(p.status)
    }
    let mut res = "HTTP/1.1 "
    res = str_concat(res, i64_to_str(p.status))
    res = str_concat(res, " ")
    res = str_concat(res, reason)
    res = str_concat(res, "\r\n")
    res = str_concat(res, extra_headers)
    res = str_concat(res, "Content-Type: ")
    res = str_concat(res, content_type_problem_json())
    res = str_concat(res, "\r\nContent-Length: ")
    res = str_concat(res, i64_to_str(str_len(body)))
    res = str_concat(res, "\r\n\r\n")
    res = str_concat(res, body)
    return res
}

fn reject_result(
    stage: str,
    action: str,
    base_problem: ProblemDetails,
    instance: str,
    store: IdemStore,
    extra_headers: str,
    err: str,
) -> SecurityGateResult
    uses []
{
    let p = with_instance(base_problem, instance)
    let p_json = to_json(p)
    let http_res = format_problem_http_with_headers(p, extra_headers)
    return SecurityGateResult {
        allowed: false,
        status: p.status,
        stage: stage,
        action: action,
        store: store,
        replay_status: 0,
        replay_body: "",
        response_headers: extra_headers,
        problem_json: p_json,
        http_response: http_res,
        err: err,
    }
}

fn webhook_problem_for_err(err: str) -> ProblemDetails
    uses []
{
    let detail = str_concat("webhook verification failed: ", err)
    if str_eq(err, "signature_mismatch")
        || str_eq(err, "signature_length_mismatch")
        || str_eq(err, "timestamp_expired")
        || str_eq(err, "timestamp_in_future") {
        return unauthorized(detail)
    }
    return bad_request(detail)
}

// Validates a CORS OPTIONS preflight request and attaches strict CSP/HSTS headers.
// Returns 204 No Content on allow or 403 RFC 9457 problem+json on deny.
pub fn guard_preflight(
    req: SecurityRequest,
    cfg: SecurityConfig,
    store: IdemStore,
) -> SecurityGateResult
    uses []
{
    let dec = validate_preflight(cfg.cors, req.origin, req.request_method, req.request_headers)
    let cors_hdrs = format_response_headers(dec)
    if !dec.allowed {
        let p = forbidden(str_concat("cors preflight rejected: ", dec.reason))
        return reject_result("cors", "Preflight", p, req.request_path, store, cors_hdrs, dec.reason)
    }
    let sec = build_response_security_headers(cfg)
    if !sec.ok {
        let p = internal_server_error(str_concat("security header error: ", sec.err))
        return reject_result(sec.stage, "Preflight", p, req.request_path, store, cors_hdrs, sec.err)
    }
    let all_hdrs = str_concat(cors_hdrs, sec.headers_crlf)
    let mut http_res = "HTTP/1.1 204 No Content\r\n"
    http_res = str_concat(http_res, all_hdrs)
    http_res = str_concat(http_res, "\r\n")
    return SecurityGateResult {
        allowed: true,
        status: 204,
        stage: "preflight",
        action: "Preflight",
        store: store,
        replay_status: 0,
        replay_body: "",
        response_headers: all_hdrs,
        problem_json: "",
        http_response: http_res,
        err: "",
    }
}

// Executes the full pure webhook/browser security gate:
//   1. CORS preflight (OPTIONS) or standard origin/method check
//   2. Webhook signature & replay-window verification (`ct_eq`)
//   3. Idempotency `begin_request` (Execute / Replay / Conflict / InFlight / Invalid)
//   4. Strict CSP/HSTS + standard hardening response headers
//   5. RFC 9457 `application/problem+json` response on any rejection
pub fn guard_webhook_request(
    req: SecurityRequest,
    cfg: SecurityConfig,
    store: IdemStore,
) -> SecurityGateResult
    uses []
{
    if str_eq(req.method, "OPTIONS") {
        return guard_preflight(req, cfg, store)
    }

    // 1. CORS origin and method check
    let cors_dec = validate_request(cfg.cors, req.origin, req.method)
    let cors_hdrs = format_response_headers(cors_dec)
    if !cors_dec.allowed {
        let p = forbidden(str_concat("cors rejected: ", cors_dec.reason))
        return reject_result("cors", "", p, req.request_path, store, cors_hdrs, cors_dec.reason)
    }

    // 2. Webhook signature and replay-window verification
    let sig_res = verify_webhook_signature(
        req.sig_header,
        req.payload,
        req.expected_sig_hex,
        req.now_secs,
        cfg.webhook_policy,
    )
    if !sig_res.ok {
        let p = webhook_problem_for_err(sig_res.err)
        return reject_result("webhook_sig", "", p, req.request_path, store, cors_hdrs, sig_res.err)
    }

    // 3. Build strict CSP/HSTS and standard response headers before mutating state
    let sec = build_response_security_headers(cfg)
    if !sec.ok {
        let p = internal_server_error(str_concat("security header error: ", sec.err))
        return reject_result(sec.stage, "", p, req.request_path, store, cors_hdrs, sec.err)
    }
    let all_hdrs = str_concat(cors_hdrs, sec.headers_crlf)

    // 4. Idempotency gate: Execute / Replay / Conflict / InFlight / Invalid
    let br = begin_request(store, req.idempotency_key, req.request_hash, req.now_ms)
    let action_enum = begin_result_action(br)
    let action_str = begin_action_name(action_enum)

    match action_enum {
        BeginAction.Execute => {
            return SecurityGateResult {
                allowed: true,
                status: 200,
                stage: "ok",
                action: action_str,
                store: br.store,
                replay_status: 0,
                replay_body: "",
                response_headers: all_hdrs,
                problem_json: "",
                http_response: "",
                err: "",
            }
        },
        BeginAction.Replay => {
            let mut st = br.entry.status_code
            if st == 0 {
                st = 200
            }
            let body = br.entry.response_body
            let mut http_res = "HTTP/1.1 "
            http_res = str_concat(http_res, i64_to_str(st))
            http_res = str_concat(http_res, " OK\r\n")
            http_res = str_concat(http_res, all_hdrs)
            http_res = str_concat(http_res, "Content-Type: application/json\r\nContent-Length: ")
            http_res = str_concat(http_res, i64_to_str(str_len(body)))
            http_res = str_concat(http_res, "\r\n\r\n")
            http_res = str_concat(http_res, body)
            return SecurityGateResult {
                allowed: true,
                status: st,
                stage: "replay",
                action: action_str,
                store: br.store,
                replay_status: st,
                replay_body: body,
                response_headers: all_hdrs,
                problem_json: "",
                http_response: http_res,
                err: "",
            }
        },
        BeginAction.Conflict => {
            let p = conflict(str_concat("idempotency conflict: ", br.err))
            return reject_result("idempotency", action_str, p, req.request_path, br.store, all_hdrs, br.err)
        },
        BeginAction.InFlight => {
            let p = conflict(str_concat("idempotency in flight: ", br.err))
            return reject_result("idempotency", action_str, p, req.request_path, br.store, all_hdrs, br.err)
        },
        BeginAction.Invalid => {
            if str_eq(br.err, "store_full") {
                let p = service_unavailable(str_concat("idempotency store unavailable: ", br.err))
                return reject_result("idempotency", action_str, p, req.request_path, br.store, all_hdrs, br.err)
            }
            let p = bad_request(str_concat("invalid idempotency request: ", br.err))
            return reject_result("idempotency", action_str, p, req.request_path, br.store, all_hdrs, br.err)
        },
    }
}

// Marks an Execute-claimed idempotency key as Completed for future Replay.
pub fn complete_webhook_request(
    store: IdemStore,
    key: str,
    status_code: i64,
    response_body: str,
    now_ms: i64,
) -> StoreResult
    uses []
{
    return complete_request(store, key, status_code, response_body, now_ms)
}

// Aborts an Execute-claimed idempotency key so a subsequent retry may execute.
pub fn abort_webhook_request(store: IdemStore, key: str) -> StoreResult
    uses []
{
    return abort_request(store, key)
}
