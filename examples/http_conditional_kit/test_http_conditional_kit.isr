mod test_http_conditional_kit

import lib

fn default_offered() -> vec[str]
    uses []
{
    let mut offered: vec[str] = []
    offered.push("application/json")
    offered.push("text/plain")
    return offered
}

fn base_req() -> ConditionalRequest
    uses []
{
    return ConditionalRequest {
        method: "GET",
        accept: "text/plain;q=0.5, application/json;q=0.9",
        if_none_match: "",
        if_match: "",
        range_header: "",
        current_etag: "\"v1-abc\"",
        body_len: 100,
    }
}

fn test_readyz_gate_returns_503_problem_json_when_not_ready() -> bool
    uses []
{
    let cfg = default_config(default_offered())
    let mut report = evaluate_readiness(probe_policy_default())
    report = probe_add_check(report, component_unhealthy("db", true, "connection refused", 15))
    let res = handle_conditional_request(cfg, report, base_req())
    if !(!res.allowed) { return false }
    if !(res.status == 503) { return false }
    if !(str_eq(res.stage, "readyz")) { return false }
    if !(str_eq(res.content_type, "application/problem+json")) { return false }
    if !(str_contains(res.problem_json, "\"status\":503")) { return false }
    if !(str_contains(res.http_response, "HTTP/1.1 503 Service Unavailable")) { return false }
    if !(str_contains(res.probe_json, "\"http_status\":503")) { return false }
    return true
}

fn test_readyz_gate_returns_503_during_graceful_shutdown() -> bool
    uses []
{
    let cfg = default_config(default_offered())
    let policy = probe_policy_new(true, true, false)
    let report = evaluate_readiness(policy)
    let res = handle_conditional_request(cfg, report, base_req())
    if !(!res.allowed) { return false }
    if !(res.status == 503) { return false }
    if !(str_eq(res.stage, "readyz")) { return false }
    if !(str_contains(res.problem_json, "shutting down")) { return false }
    return true
}

fn test_accept_negotiation_rejects_unmatched_media_type_with_406() -> bool
    uses []
{
    let cfg = default_config(default_offered())
    let req = ConditionalRequest {
        method: "GET",
        accept: "application/xml",
        if_none_match: "",
        if_match: "",
        range_header: "",
        current_etag: "\"v1-abc\"",
        body_len: 100,
    }
    let res = handle_conditional_request(cfg, build_readiness_ok(), req)
    if !(!res.allowed) { return false }
    if !(res.status == 406) { return false }
    if !(str_eq(res.stage, "accept")) { return false }
    if !(str_contains(res.problem_json, "\"title\":\"Not Acceptable\"")) { return false }
    return true
}

fn test_accept_negotiation_rejects_crlf_injection_with_400() -> bool
    uses []
{
    let cfg = default_config(default_offered())
    let req = ConditionalRequest {
        method: "GET",
        accept: "application/json\r\nX-Injected: 1",
        if_none_match: "",
        if_match: "",
        range_header: "",
        current_etag: "\"v1-abc\"",
        body_len: 100,
    }
    let res = handle_conditional_request(cfg, build_readiness_ok(), req)
    if !(!res.allowed) { return false }
    if !(res.status == 400) { return false }
    if !(str_eq(res.stage, "accept")) { return false }
    if !(str_eq(res.err, "crlf_injection")) { return false }
    return true
}

fn test_if_none_match_returns_304_with_etag_cache_control_and_vary() -> bool
    uses []
{
    let cfg = default_config(default_offered())
    let req = ConditionalRequest {
        method: "GET",
        accept: "application/json",
        if_none_match: "W/\"v1-abc\"",
        if_match: "",
        range_header: "",
        current_etag: "\"v1-abc\"",
        body_len: 100,
    }
    let res = handle_conditional_request(cfg, build_readiness_ok(), req)
    if !(res.allowed) { return false }
    if !(res.status == 304) { return false }
    if !(str_eq(res.stage, "if_none_match")) { return false }
    if !(str_eq(res.etag, "\"v1-abc\"")) { return false }
    if !(str_eq(res.cache_control, "public, must-revalidate, max-age=60, s-maxage=300")) { return false }
    if !(str_eq(res.vary, "Accept")) { return false }
    if !(str_contains(res.response_headers, "ETag: \"v1-abc\"")) { return false }
    if !(str_contains(res.response_headers, "Cache-Control: public, must-revalidate")) { return false }
    if !(str_contains(res.response_headers, "Vary: Accept")) { return false }
    return true
}

fn test_if_none_match_on_put_returns_412_precondition_failed() -> bool
    uses []
{
    let cfg = default_config(default_offered())
    let req = ConditionalRequest {
        method: "PUT",
        accept: "application/json",
        if_none_match: "*",
        if_match: "",
        range_header: "",
        current_etag: "\"v1-abc\"",
        body_len: 100,
    }
    let res = handle_conditional_request(cfg, build_readiness_ok(), req)
    if !(!res.allowed) { return false }
    if !(res.status == 412) { return false }
    if !(str_eq(res.stage, "if_none_match")) { return false }
    if !(str_contains(res.problem_json, "\"title\":\"Precondition Failed\"")) { return false }
    return true
}

fn test_if_match_fails_with_412_on_weak_etag_mismatch() -> bool
    uses []
{
    let cfg = default_config(default_offered())
    let req = ConditionalRequest {
        method: "PUT",
        accept: "application/json",
        if_none_match: "",
        if_match: "W/\"v1-abc\"",
        range_header: "",
        current_etag: "\"v1-abc\"",
        body_len: 100,
    }
    let res = handle_conditional_request(cfg, build_readiness_ok(), req)
    if !(!res.allowed) { return false }
    if !(res.status == 412) { return false }
    if !(str_eq(res.stage, "if_match")) { return false }
    if !(str_contains(res.http_response, "HTTP/1.1 412 Precondition Failed")) { return false }
    return true
}

fn test_if_match_strong_match_proceeds_to_200_ok() -> bool
    uses []
{
    let cfg = default_config(default_offered())
    let req = ConditionalRequest {
        method: "PUT",
        accept: "application/json",
        if_none_match: "",
        if_match: "\"other\", \"v1-abc\"",
        range_header: "",
        current_etag: "\"v1-abc\"",
        body_len: 100,
    }
    let res = handle_conditional_request(cfg, build_readiness_ok(), req)
    if !(res.allowed) { return false }
    if !(res.status == 200) { return false }
    if !(str_eq(res.stage, "ok")) { return false }
    return true
}

fn test_range_returns_206_partial_content_with_content_range() -> bool
    uses []
{
    let cfg = default_config(default_offered())
    let req = ConditionalRequest {
        method: "GET",
        accept: "text/plain",
        if_none_match: "",
        if_match: "",
        range_header: "bytes=10-29",
        current_etag: "\"v1-abc\"",
        body_len: 100,
    }
    let res = handle_conditional_request(cfg, build_readiness_ok(), req)
    if !(res.allowed) { return false }
    if !(res.status == 206) { return false }
    if !(str_eq(res.stage, "range")) { return false }
    if !(str_eq(res.content_type, "text/plain")) { return false }
    if !(str_eq(res.content_range, "bytes 10-29/100")) { return false }
    if !(res.range_start == 10) { return false }
    if !(res.range_end == 29) { return false }
    if !(res.range_len == 20) { return false }
    if !(str_contains(res.response_headers, "Content-Range: bytes 10-29/100")) { return false }
    return true
}

fn test_range_unsatisfiable_returns_416_with_wildcard_content_range() -> bool
    uses []
{
    let cfg = default_config(default_offered())
    let req = ConditionalRequest {
        method: "GET",
        accept: "application/json",
        if_none_match: "",
        if_match: "",
        range_header: "bytes=200-300",
        current_etag: "\"v1-abc\"",
        body_len: 100,
    }
    let res = handle_conditional_request(cfg, build_readiness_ok(), req)
    if !(!res.allowed) { return false }
    if !(res.status == 416) { return false }
    if !(str_eq(res.stage, "range")) { return false }
    if !(str_eq(res.content_range, "bytes */100")) { return false }
    if !(str_contains(res.response_headers, "Content-Range: bytes */100")) { return false }
    if !(str_contains(res.problem_json, "\"title\":\"Range Not Satisfiable\"")) { return false }
    return true
}

fn test_full_200_response_emits_cache_control_etag_and_deduplicated_vary() -> bool
    uses []
{
    let mut extra: vec[str] = []
    extra.push("accept")
    extra.push("Accept-Encoding")
    let cfg = config_with_cache(default_offered(), "immutable", 86400, 0, extra)
    let res = handle_conditional_request(cfg, build_readiness_ok(), base_req())
    if !(res.allowed) { return false }
    if !(res.status == 200) { return false }
    if !(str_eq(res.stage, "ok")) { return false }
    if !(str_eq(res.content_type, "application/json")) { return false }
    if !(str_eq(res.etag, "\"v1-abc\"")) { return false }
    if !(str_eq(res.cache_control, "public, max-age=86400, immutable")) { return false }
    if !(str_eq(res.vary, "Accept, Accept-Encoding")) { return false }
    if !(res.range_len == 100) { return false }
    return true
}

fn test_no_store_private_cache_mode_emits_strict_private_header() -> bool
    uses []
{
    let empty_extra: vec[str] = []
    let cfg = config_with_cache(default_offered(), "no_store_private", 0, 0, empty_extra)
    let res = handle_conditional_request(cfg, build_readiness_ok(), base_req())
    if !(res.allowed) { return false }
    if !(res.status == 200) { return false }
    if !(str_eq(res.cache_control, "private, no-store, no-cache, must-revalidate, max-age=0")) { return false }
    return true
}
