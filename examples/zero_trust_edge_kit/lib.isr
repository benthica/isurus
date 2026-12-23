mod zero_trust_edge_kit

import http_forwarded
import circuit_breaker
import csrf_policy
import tenant_isolation
import mime_sniff
import structured_log
import http_problem

// Zero-capability (`allow = []`) zero-trust edge request gate composing:
//   http_forwarded (trusted-proxy client IP extraction)
//   -> circuit_breaker (fail-closed availability gate, 503)
//   -> csrf_policy (Sec-Fetch-Site / Origin / Referer / double-submit token, 403)
//   -> tenant_isolation (actor/resource tenant, role, scope, break-glass, 403)
//   -> mime_sniff (upload filename/MIME validation + Content-Disposition + nosniff, 400/415)
//   -> structured_log (redacted JSON audit log)
//   -> http_problem (RFC 9457 application/problem+json).

pub struct EdgeConfig {
    trusted_proxy_hops: i64,
    prefer_forwarded_header: bool,
    breaker: BreakerConfig,
    csrf: CsrfPolicy,
    tenant: TenantPolicy,
    logger: LoggerConfig,
    instance_base: str,
}

pub struct EdgeRequest {
    request_id: str,
    now_ms: i64,
    method: str,
    path: str,
    forwarded_header: str,
    xff_header: str,
    sec_fetch_site: str,
    origin: str,
    referer: str,
    cookie_token: str,
    header_token: str,
    authorization: str,
    tenant: TenantContext,
    upload_filename: str,
    upload_mime: str,
}

pub struct EdgeDecision {
    allowed: bool,
    status: i64,
    stage: str,
    client_ip: str,
    client_ip_version: i64,
    sanitized_filename: str,
    content_disposition: str,
    nosniff_header: str,
    normalized_mime: str,
    break_glass_used: bool,
    breaker_snapshot: BreakerSnapshot,
    audit_log_json: str,
    problem_json: str,
    http_response: str,
    error: str,
}

fn instance_uri(cfg: EdgeConfig, path: str) -> str
    uses []
{
    if str_len(cfg.instance_base) == 0 {
        return path
    }
    return str_concat(cfg.instance_base, path)
}

fn build_problem_for_stage(
    cfg: EdgeConfig,
    status: i64,
    title: str,
    detail: str,
    path: str,
) -> ProblemDetails
    uses []
{
    let mut base = problem_simple(status, title, detail)
    if status == 503 {
        base = service_unavailable(detail)
    } else if status == 403 {
        base = forbidden(detail)
    } else if status == 400 {
        base = bad_request(detail)
    }
    return with_instance(base, instance_uri(cfg, path))
}

fn build_audit_log(
    cfg: EdgeConfig,
    req: EdgeRequest,
    allowed: bool,
    status: i64,
    stage: str,
    client_ip: str,
    reason: str,
    break_glass: bool,
) -> str
    uses []
{
    let mut level = LogLevel.Warn
    if allowed {
        level = LogLevel.Info
    } else if status >= 500 {
        level = LogLevel.Error
    }
    let mut msg = str_concat("edge request rejected at ", stage)
    if allowed {
        msg = "edge request allowed"
    }
    let mut entry = log_entry_new(req.now_ms, level, cfg.logger.service, msg)
    entry = log_add_str_with_config(cfg.logger, entry, "request_id", req.request_id)
    entry = log_add_str_with_config(cfg.logger, entry, "method", req.method)
    entry = log_add_str_with_config(cfg.logger, entry, "path", req.path)
    entry = log_add_str_with_config(cfg.logger, entry, "stage", stage)
    entry = log_add_str_with_config(cfg.logger, entry, "client_ip", client_ip)
    entry = log_add_str_with_config(cfg.logger, entry, "tenant", req.tenant.actor_tenant)
    entry = log_add_str_with_config(cfg.logger, entry, "reason", reason)
    entry = log_add_str_with_config(cfg.logger, entry, "authorization", req.authorization)
    entry = log_add_str_with_config(cfg.logger, entry, "token", req.header_token)
    entry = log_add_i64(entry, "status", status)
    entry = log_add_bool(entry, "allowed", allowed)
    entry = log_add_bool(entry, "break_glass", break_glass)
    return emit_log(cfg.logger, entry)
}

fn reject_decision(
    cfg: EdgeConfig,
    req: EdgeRequest,
    status: i64,
    title: str,
    stage: str,
    reason: str,
    client_ip: str,
    client_ip_version: i64,
    break_glass: bool,
    snap: BreakerSnapshot,
) -> EdgeDecision
    uses []
{
    let prob = build_problem_for_stage(cfg, status, title, reason, req.path)
    let log_json = build_audit_log(cfg, req, false, status, stage, client_ip, reason, break_glass)
    return EdgeDecision {
        allowed: false,
        status: status,
        stage: stage,
        client_ip: client_ip,
        client_ip_version: client_ip_version,
        sanitized_filename: "",
        content_disposition: "",
        nosniff_header: nosniff_header_value(),
        normalized_mime: "",
        break_glass_used: break_glass,
        breaker_snapshot: snap,
        audit_log_json: log_json,
        problem_json: to_json(prob),
        http_response: to_http_response(prob),
        error: reason,
    }
}

fn resolve_client_ip(cfg: EdgeConfig, req: EdgeRequest) -> IpValidationResult
    uses []
{
    let use_fwd = cfg.prefer_forwarded_header && str_len(req.forwarded_header) > 0
    if use_fwd {
        let fres = extract_forwarded_client(req.forwarded_header, cfg.trusted_proxy_hops)
        if !fres.ok {
            return IpValidationResult { ok: false, ip: "", version: 0, error: fres.error }
        }
        return IpValidationResult { ok: true, ip: fres.client_ip, version: fres.ip_version, error: "" }
    }
    if str_len(req.xff_header) > 0 {
        let xres = extract_xff_client(req.xff_header, cfg.trusted_proxy_hops)
        if !xres.ok {
            return IpValidationResult { ok: false, ip: "", version: 0, error: xres.error }
        }
        return IpValidationResult { ok: true, ip: xres.client_ip, version: xres.ip_version, error: "" }
    }
    if str_len(req.forwarded_header) > 0 {
        let fres2 = extract_forwarded_client(req.forwarded_header, cfg.trusted_proxy_hops)
        if !fres2.ok {
            return IpValidationResult { ok: false, ip: "", version: 0, error: fres2.error }
        }
        return IpValidationResult { ok: true, ip: fres2.client_ip, version: fres2.ip_version, error: "" }
    }
    return IpValidationResult { ok: false, ip: "", version: 0, error: "missing_forwarded_header" }
}

fn mime_error_status(err: str) -> i64
    uses []
{
    if str_eq(err, "empty_filename") ||
       str_eq(err, "no_safe_chars") ||
       str_eq(err, "crlf_injection") ||
       str_eq(err, "control_char") ||
       str_eq(err, "invalid_mime") ||
       str_eq(err, "missing_ext") {
        return 400
    }
    return 415
}

pub fn evaluate_edge_request(
    cfg: EdgeConfig,
    breaker_snap: BreakerSnapshot,
    req: EdgeRequest,
) -> EdgeDecision
    uses []
{
    // Stage 1: Extract client IP via trusted-proxy hops (http_forwarded)
    let ip_res = resolve_client_ip(cfg, req)
    if !ip_res.ok {
        return reject_decision(
            cfg,
            req,
            400,
            "Bad Request",
            "forwarded",
            ip_res.error,
            "",
            0,
            false,
            breaker_snap,
        )
    }

    // Stage 2: Circuit breaker availability gate (circuit_breaker -> 503)
    let allow_dec = breaker_allow(cfg.breaker, breaker_snap, req.now_ms)
    if !allow_dec.allowed {
        return reject_decision(
            cfg,
            req,
            503,
            "Service Unavailable",
            "circuit_breaker",
            allow_dec.reason,
            ip_res.ip,
            ip_res.version,
            false,
            allow_dec.snapshot,
        )
    }
    let next_snap = allow_dec.snapshot

    // Stage 3: CSRF validation (csrf_policy -> 403)
    let csrf_dec = validate_csrf_request(
        cfg.csrf,
        req.method,
        req.sec_fetch_site,
        req.origin,
        req.referer,
        req.cookie_token,
        req.header_token,
    )
    if !csrf_dec.allowed {
        return reject_decision(
            cfg,
            req,
            403,
            "Forbidden",
            "csrf",
            csrf_dec.reason,
            ip_res.ip,
            ip_res.version,
            false,
            next_snap,
        )
    }

    // Stage 4: Tenant isolation check (tenant_isolation -> 403)
    let tenant_dec = authorize_tenant_access(req.tenant, cfg.tenant)
    if !tenant_dec.allowed {
        return reject_decision(
            cfg,
            req,
            403,
            "Forbidden",
            "tenant_isolation",
            tenant_dec.err,
            ip_res.ip,
            ip_res.version,
            tenant_dec.break_glass_used,
            next_snap,
        )
    }

    // Stage 5: Upload MIME and filename validation (mime_sniff -> 400/415)
    let mut safe_file = ""
    let mut disp_hdr = ""
    let mut norm_mime = ""
    if str_len(req.upload_filename) > 0 || str_len(req.upload_mime) > 0 {
        let disp = content_disposition_attachment(req.upload_filename)
        if !disp.ok {
            return reject_decision(
                cfg,
                req,
                400,
                "Bad Request",
                "mime_sniff",
                disp.error,
                ip_res.ip,
                ip_res.version,
                tenant_dec.break_glass_used,
                next_snap,
            )
        }
        let mime_res = is_safe_upload(req.upload_filename, req.upload_mime)
        if !mime_res.ok {
            let st = mime_error_status(mime_res.error)
            let mut title = "Unsupported Media Type"
            if st == 400 {
                title = "Bad Request"
            }
            return reject_decision(
                cfg,
                req,
                st,
                title,
                "mime_sniff",
                mime_res.error,
                ip_res.ip,
                ip_res.version,
                tenant_dec.break_glass_used,
                next_snap,
            )
        }
        safe_file = disp.filename
        disp_hdr = disp.header_value
        norm_mime = mime_res.mime
    }

    // Stage 6: Emit redacted structured audit log (structured_log)
    let log_json = build_audit_log(
        cfg,
        req,
        true,
        200,
        "allow",
        ip_res.ip,
        "ok",
        tenant_dec.break_glass_used,
    )

    return EdgeDecision {
        allowed: true,
        status: 200,
        stage: "allow",
        client_ip: ip_res.ip,
        client_ip_version: ip_res.version,
        sanitized_filename: safe_file,
        content_disposition: disp_hdr,
        nosniff_header: nosniff_header_value(),
        normalized_mime: norm_mime,
        break_glass_used: tenant_dec.break_glass_used,
        breaker_snapshot: next_snap,
        audit_log_json: log_json,
        problem_json: "",
        http_response: "",
        error: "",
    }
}
