mod test_zero_trust_edge_kit

import lib

fn default_roles() -> vec[str]
    uses []
{
    let mut roles: vec[str] = []
    roles.push("editor")
    roles.push("admin")
    return roles
}

fn default_scopes() -> vec[str]
    uses []
{
    let mut scopes: vec[str] = []
    scopes.push("docs:write")
    return scopes
}

fn base_config() -> EdgeConfig
    uses []
{
    let logger = logger_config_default("zero-trust-edge")
    return EdgeConfig {
        trusted_proxy_hops: 1,
        prefer_forwarded_header: true,
        breaker: default_breaker_config(),
        csrf: csrf_policy_default("https://app.example.com"),
        tenant: policy_strict(default_roles(), default_scopes(), true),
        logger: logger,
        instance_base: "https://edge.example.com",
    }
}

fn base_request() -> EdgeRequest
    uses []
{
    let tenant = TenantContext {
        actor_tenant: "acme-prod",
        resource_tenant: "acme-prod",
        actor_role: "editor",
        actor_scopes: default_scopes(),
        platform_admin_break_glass: false,
        audit_reason: "",
    }
    return EdgeRequest {
        request_id: "req-001",
        now_ms: 1700000000000,
        method: "POST",
        path: "/api/v1/uploads",
        forwarded_header: "for=198.51.100.24;proto=https, for=203.0.113.10;proto=https",
        xff_header: "198.51.100.24, 203.0.113.10",
        sec_fetch_site: "same-origin",
        origin: "https://app.example.com",
        referer: "https://app.example.com/upload",
        cookie_token: "AbCdEf0123456789AbCdEf0123456789",
        header_token: "AbCdEf0123456789AbCdEf0123456789",
        authorization: "Bearer super-secret-jwt-value",
        tenant: tenant,
        upload_filename: "quarterly_report.pdf",
        upload_mime: "application/pdf",
    }
}

fn test_happy_path_allows_and_redacts_secrets() -> bool
    uses []
{
    let cfg = base_config()
    let snap = breaker_new(1700000000000)
    let req = base_request()
    let dec = evaluate_edge_request(cfg, snap, req)
    if !dec.allowed { return false }
    if dec.status != 200 { return false }
    if !str_eq(dec.stage, "allow") { return false }
    if !str_eq(dec.client_ip, "203.0.113.10") { return false }
    if dec.client_ip_version != 4 { return false }
    if !str_eq(dec.normalized_mime, "application/pdf") { return false }
    if !str_eq(dec.nosniff_header, "nosniff") { return false }
    if !str_contains(dec.content_disposition, "attachment; filename=\"quarterly_report.pdf\"") { return false }
    if !str_contains(dec.audit_log_json, "[REDACTED]") { return false }
    if str_contains(dec.audit_log_json, "super-secret-jwt-value") { return false }
    if str_contains(dec.audit_log_json, "AbCdEf0123456789AbCdEf0123456789") { return false }
    if str_len(dec.problem_json) != 0 { return false }
    return true
}

fn test_xff_fallback_extracts_client_ip() -> bool
    uses []
{
    let cfg = base_config()
    let snap = breaker_new(1700000000000)
    let mut req = base_request()
    req.forwarded_header = ""
    req.xff_header = "192.0.2.55, 203.0.113.1"
    let dec = evaluate_edge_request(cfg, snap, req)
    if !dec.allowed { return false }
    if !str_eq(dec.client_ip, "203.0.113.1") { return false }
    return true
}

fn test_missing_forwarded_headers_returns_400() -> bool
    uses []
{
    let cfg = base_config()
    let snap = breaker_new(1700000000000)
    let mut req = base_request()
    req.forwarded_header = ""
    req.xff_header = ""
    let dec = evaluate_edge_request(cfg, snap, req)
    if dec.allowed { return false }
    if dec.status != 400 { return false }
    if !str_eq(dec.stage, "forwarded") { return false }
    if !str_contains(dec.problem_json, "\"status\":400") { return false }
    if !str_contains(dec.http_response, "application/problem+json") { return false }
    return true
}

fn test_open_circuit_breaker_returns_503_problem_json() -> bool
    uses []
{
    let cfg = base_config()
    let snap = breaker_force_open(breaker_new(1700000000000), 1700000000000)
    let mut req = base_request()
    req.now_ms = 1700000000500
    let dec = evaluate_edge_request(cfg, snap, req)
    if dec.allowed { return false }
    if dec.status != 503 { return false }
    if !str_eq(dec.stage, "circuit_breaker") { return false }
    if !str_contains(dec.problem_json, "\"status\":503") { return false }
    if !str_contains(dec.audit_log_json, "\"level\":\"ERROR\"") { return false }
    return true
}

fn test_csrf_mismatch_returns_403_and_redacts_token() -> bool
    uses []
{
    let cfg = base_config()
    let snap = breaker_new(1700000000000)
    let mut req = base_request()
    req.header_token = "WrongToken0123456789WrongToken01"
    let dec = evaluate_edge_request(cfg, snap, req)
    if dec.allowed { return false }
    if dec.status != 403 { return false }
    if !str_eq(dec.stage, "csrf") { return false }
    if !str_contains(dec.problem_json, "\"status\":403") { return false }
    if str_contains(dec.audit_log_json, "WrongToken0123456789WrongToken01") { return false }
    if !str_contains(dec.audit_log_json, "[REDACTED]") { return false }
    return true
}

fn test_cross_tenant_denied_returns_403() -> bool
    uses []
{
    let cfg = base_config()
    let snap = breaker_new(1700000000000)
    let mut req = base_request()
    req.tenant.resource_tenant = "other-tenant"
    let dec = evaluate_edge_request(cfg, snap, req)
    if dec.allowed { return false }
    if dec.status != 403 { return false }
    if !str_eq(dec.stage, "tenant_isolation") { return false }
    if !str_contains(dec.problem_json, "\"status\":403") { return false }
    return true
}

fn test_dangerous_mime_returns_415_problem_json() -> bool
    uses []
{
    let cfg = base_config()
    let snap = breaker_new(1700000000000)
    let mut req = base_request()
    req.upload_filename = "shell.html"
    req.upload_mime = "text/html"
    let dec = evaluate_edge_request(cfg, snap, req)
    if dec.allowed { return false }
    if dec.status != 415 { return false }
    if !str_eq(dec.stage, "mime_sniff") { return false }
    if !str_contains(dec.problem_json, "\"status\":415") { return false }
    if !str_contains(dec.problem_json, "Unsupported Media Type") { return false }
    return true
}

fn test_crlf_in_mime_returns_400_problem_json() -> bool
    uses []
{
    let cfg = base_config()
    let snap = breaker_new(1700000000000)
    let mut req = base_request()
    req.upload_mime = "application/pdf\r\nX-Evil: 1"
    let dec = evaluate_edge_request(cfg, snap, req)
    if dec.allowed { return false }
    if dec.status != 400 { return false }
    if !str_eq(dec.stage, "mime_sniff") { return false }
    if !str_contains(dec.problem_json, "\"status\":400") { return false }
    return true
}

fn test_no_upload_skips_mime_stage() -> bool
    uses []
{
    let cfg = base_config()
    let snap = breaker_new(1700000000000)
    let mut req = base_request()
    req.upload_filename = ""
    req.upload_mime = ""
    let dec = evaluate_edge_request(cfg, snap, req)
    if !dec.allowed { return false }
    if dec.status != 200 { return false }
    if str_len(dec.sanitized_filename) != 0 { return false }
    if !str_eq(dec.nosniff_header, "nosniff") { return false }
    return true
}
