mod test_api_web_edge_kit

import lib

fn make_cfg() -> EdgeConfig
    uses []
{
    return default_edge_config("https://api.example.com/v1/items", "__Host-sid")
}

fn make_req(
    method: str,
    idem_key: str,
    raw_query: str,
    cookie_header: str,
    new_session_id: str,
    total_items: i64,
    upstream_status: i64,
) -> EdgeRequest
    uses []
{
    return EdgeRequest {
        method: method,
        idempotency_key: idem_key,
        raw_query: raw_query,
        cookie_header: cookie_header,
        new_session_id: new_session_id,
        total_items: total_items,
        upstream_status: upstream_status,
        now_ms: 1000,
        deadline_ms: 5000,
        backoff_ms: 100,
    }
}

pub fn test_happy_path_full_pipeline() -> bool
    uses []
{
    let cfg = make_cfg()
    let st0 = budget_record_request(cfg.retry_cfg, budget_state_new(1000), 1000)
    let req = make_req(
        "GET",
        "",
        "?page=2&limit=20&filter=active",
        "theme=dark; __Host-sid=sess_abc123",
        "sess_rotated_456",
        95,
        503,
    )
    let res = handle_edge_request(cfg, req, st0)
    return res.allowed
        && res.status == 200
        && str_eq(res.stage, "ok")
        && res.session_found
        && str_eq(res.session_id, "sess_abc123")
        && res.page_meta.ok
        && res.page_meta.page == 2
        && res.page_meta.limit == 20
        && res.page_meta.offset == 20
        && res.page_meta.total_pages == 5
        && res.page_meta.has_prev
        && res.page_meta.has_next
        && str_eq(
            res.link_header,
            "Link: <https://api.example.com/v1/items?page=1&limit=20>; rel=\"first\", <https://api.example.com/v1/items?page=1&limit=20>; rel=\"prev\", <https://api.example.com/v1/items?page=3&limit=20>; rel=\"next\", <https://api.example.com/v1/items?page=5&limit=20>; rel=\"last\"",
        )
        && str_eq(
            res.set_cookie_header,
            "Set-Cookie: __Host-sid=sess_rotated_456; Path=/; HttpOnly; Secure; SameSite=Strict",
        )
        && str_contains(res.response_headers, "\r\nSet-Cookie: __Host-sid=sess_rotated_456")
        && res.retry_allowed
        && str_eq(res.retry_reason, "retry_allowed")
        && res.retry_state.retries == 1
        && str_eq(res.problem_json, "")
}

pub fn test_rejects_hpp_duplicate_param_400() -> bool
    uses []
{
    let cfg = make_cfg()
    let st0 = budget_state_new(1000)
    let req = make_req("GET", "", "page=1&page=2&limit=10", "", "", 50, 200)
    let res = handle_edge_request(cfg, req, st0)
    return !res.allowed
        && res.status == 400
        && str_eq(res.stage, "hpp")
        && str_eq(res.err, "duplicate_query_param")
        && str_contains(res.problem_json, "\"status\":400")
        && str_contains(res.problem_json, "duplicate query parameter: page")
        && str_contains(res.http_response, "Content-Type: application/problem+json")
}

pub fn test_rejects_crlf_query_injection_400() -> bool
    uses []
{
    let cfg = make_cfg()
    let st0 = budget_state_new(1000)
    let req = make_req("GET", "", "page=1&filter=ok%0D%0AX-Evil:1", "", "", 50, 200)
    let res = handle_edge_request(cfg, req, st0)
    return !res.allowed
        && res.status == 400
        && str_eq(res.stage, "url_query")
        && str_contains(res.problem_json, "\"status\":400")
        && str_contains(res.http_response, "HTTP/1.1 400")
}

pub fn test_rejects_query_caps_too_many_params_and_too_long() -> bool
    uses []
{
    let strict_cfg = EdgeConfig {
        query_limits: query_limits_new(32, 2),
        session_cookie_name: "sid",
        min_limit: 1,
        max_limit: 50,
        default_limit: 10,
        base_url: "https://api.example.com/v1/items",
        retry_cfg: default_budget_config(),
        min_attempt_ms: 50,
    }
    let st0 = budget_state_new(1000)
    let r_many = make_req("GET", "", "a=1&b=2&c=3", "", "", 50, 200)
    let res_many = handle_edge_request(strict_cfg, r_many, st0)

    let r_long = make_req(
        "GET",
        "",
        "filter=abcdefghijklmnopqrstuvwxyz0123456789",
        "",
        "",
        50,
        200,
    )
    let res_long = handle_edge_request(strict_cfg, r_long, st0)

    return !res_many.allowed
        && res_many.status == 400
        && str_eq(res_many.stage, "url_query")
        && str_eq(res_many.err, "too_many_params")
        && !res_long.allowed
        && res_long.status == 400
        && str_eq(res_long.stage, "url_query")
        && str_eq(res_long.err, "query_too_long")
}

pub fn test_rejects_empty_key_and_bad_percent_encoding() -> bool
    uses []
{
    let cfg = make_cfg()
    let st0 = budget_state_new(1000)
    let r_empty = make_req("GET", "", "=val", "", "", 10, 200)
    let res_empty = handle_edge_request(cfg, r_empty, st0)

    let r_bad_pct = make_req("GET", "", "q=%ZZ", "", "", 10, 200)
    let res_bad_pct = handle_edge_request(cfg, r_bad_pct, st0)

    return !res_empty.allowed
        && res_empty.status == 400
        && str_eq(res_empty.err, "empty_key")
        && !res_bad_pct.allowed
        && res_bad_pct.status == 400
        && str_eq(res_bad_pct.stage, "url_query")
}

pub fn test_pagination_clamps_limit_and_rejects_invalid_page() -> bool
    uses []
{
    let cfg = make_cfg()
    let st0 = budget_state_new(1000)

    let r_clamp = make_req("GET", "", "page=1&limit=9999", "", "", 250, 200)
    let res_clamp = handle_edge_request(cfg, r_clamp, st0)

    let r_zero = make_req("GET", "", "page=0&limit=10", "", "", 50, 200)
    let res_zero = handle_edge_request(cfg, r_zero, st0)

    let r_alpha = make_req("GET", "", "page=abc", "", "", 50, 200)
    let res_alpha = handle_edge_request(cfg, r_alpha, st0)

    return res_clamp.allowed
        && res_clamp.page_meta.limit == 100
        && res_clamp.page_meta.total_pages == 3
        && !res_zero.allowed
        && res_zero.status == 400
        && str_eq(res_zero.stage, "pagination")
        && str_eq(res_zero.err, "invalid_page")
        && !res_alpha.allowed
        && res_alpha.status == 400
        && str_eq(res_alpha.stage, "pagination")
}

pub fn test_cookie_policy_host_prefix_and_injection_reject() -> bool
    uses []
{
    let cfg = default_edge_config("https://api.example.com/v1/items", "sid")
    let st0 = budget_state_new(1000)

    let r_ok = make_req("GET", "", "", "sid=existing_tok", "", 10, 200)
    let res_ok = handle_edge_request(cfg, r_ok, st0)

    let r_bad = make_req("GET", "", "", "", "bad;value", 10, 200)
    let res_bad = handle_edge_request(cfg, r_bad, st0)

    return res_ok.allowed
        && res_ok.session_found
        && str_eq(res_ok.session_id, "existing_tok")
        && str_eq(
            res_ok.set_cookie_header,
            "Set-Cookie: __Host-sid=existing_tok; Path=/; HttpOnly; Secure; SameSite=Strict",
        )
        && !res_bad.allowed
        && res_bad.status == 400
        && str_eq(res_bad.stage, "cookie_policy")
        && str_contains(res_bad.problem_json, "\"status\":400")
}

pub fn test_retry_budget_429_503_vs_400_and_post_idempotency() -> bool
    uses []
{
    let cfg = make_cfg()
    let st0 = budget_record_request(cfg.retry_cfg, budget_state_new(1000), 1000)

    let r_429 = make_req("GET", "", "page=1", "", "", 20, 429)
    let res_429 = handle_edge_request(cfg, r_429, st0)

    let r_503 = make_req("GET", "", "page=1", "", "", 20, 503)
    let res_503 = handle_edge_request(cfg, r_503, st0)

    let r_400 = make_req("GET", "", "page=1", "", "", 20, 400)
    let res_400 = handle_edge_request(cfg, r_400, st0)

    let r_post_no_key = make_req("POST", "", "page=1", "", "", 20, 503)
    let res_post_no_key = handle_edge_request(cfg, r_post_no_key, st0)

    let r_post_key = make_req("POST", "idem-key-123456", "page=1", "", "", 20, 503)
    let res_post_key = handle_edge_request(cfg, r_post_key, st0)

    return res_429.allowed
        && res_429.retry_allowed
        && str_eq(res_429.retry_reason, "retry_allowed")
        && res_429.retry_state.retries == 1
        && res_503.allowed
        && res_503.retry_allowed
        && str_eq(res_503.retry_reason, "retry_allowed")
        && res_400.allowed
        && !res_400.retry_allowed
        && str_eq(res_400.retry_reason, "non_retryable_status")
        && res_400.retry_state.retries == 0
        && res_post_no_key.allowed
        && !res_post_no_key.retry_allowed
        && res_post_no_key.retry_state.retries == 0
        && res_post_key.allowed
        && res_post_key.retry_allowed
        && res_post_key.retry_state.retries == 1
}

pub fn test_cookie_header_crlf_fails_closed() -> bool
    uses []
{
    let cfg = make_cfg()
    let st0 = budget_state_new(1000)
    let req = make_req("GET", "", "page=1", "__Host-sid=abc\r\nX-Evil: 1", "", 10, 200)
    let res = handle_edge_request(cfg, req, st0)
    return res.allowed
        && !res.session_found
        && str_eq(res.session_id, "")
        && str_eq(res.set_cookie_header, "")
}

pub fn test_parse_uint_param_guards_overflow_and_invalid() -> bool
    uses []
{
    return parse_uint_param("", 20) == 20
        && parse_uint_param("42", 20) == 42
        && parse_uint_param("-1", 20) == -1
        && parse_uint_param("12a", 20) == -1
        && parse_uint_param("9223372036854775808", 20) == -1
}
