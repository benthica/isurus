mod api_web_edge_kit

import url_query
import cookie_policy
import pagination
import retry_budget
import http_problem

// Zero-capability (`allow = []`) web-edge API request handler guard composing:
//   url_query -> cookie_policy -> pagination -> cookie_policy (__Host- Set-Cookie)
//   -> retry_budget -> http_problem (RFC 9457 application/problem+json).

pub struct EdgeConfig {
    query_limits: QueryLimits,
    session_cookie_name: str,
    min_limit: i64,
    max_limit: i64,
    default_limit: i64,
    base_url: str,
    retry_cfg: RetryBudgetConfig,
    min_attempt_ms: i64,
}

pub struct EdgeRequest {
    method: str,
    idempotency_key: str,
    raw_query: str,
    cookie_header: str,
    new_session_id: str,
    total_items: i64,
    upstream_status: i64,
    now_ms: i64,
    deadline_ms: i64,
    backoff_ms: i64,
}

pub struct EdgeGuardResult {
    allowed: bool,
    status: i64,
    stage: str,
    session_found: bool,
    session_id: str,
    page_meta: PageMeta,
    link_header: str,
    set_cookie_header: str,
    response_headers: str,
    retry_allowed: bool,
    retry_reason: str,
    retry_status_class: str,
    retry_state: RetryBudgetState,
    problem_json: str,
    http_response: str,
    err: str,
}

// Strict default configuration for a web-edge API endpoint.
pub fn default_edge_config(base_url: str, session_cookie_name: str) -> EdgeConfig
    uses []
{
    return EdgeConfig {
        query_limits: query_limits_default(),
        session_cookie_name: session_cookie_name,
        min_limit: 1,
        max_limit: 100,
        default_limit: 20,
        base_url: base_url,
        retry_cfg: default_budget_config(),
        min_attempt_ms: 50,
    }
}

fn empty_page_meta() -> PageMeta
    uses []
{
    return PageMeta {
        ok: false,
        page: 0,
        limit: 0,
        offset: 0,
        total_items: 0,
        total_pages: 0,
        has_next: false,
        has_prev: false,
        next_page: 0,
        prev_page: 0,
        err: "",
    }
}

fn reject_problem(
    status: i64,
    stage: str,
    err_code: str,
    detail: str,
    retry_state: RetryBudgetState,
) -> EdgeGuardResult
    uses []
{
    let prob = problem_simple(status, status_title(status), detail)
    return EdgeGuardResult {
        allowed: false,
        status: status,
        stage: stage,
        session_found: false,
        session_id: "",
        page_meta: empty_page_meta(),
        link_header: "",
        set_cookie_header: "",
        response_headers: "",
        retry_allowed: false,
        retry_reason: "",
        retry_status_class: "",
        retry_state: retry_state,
        problem_json: to_json(prob),
        http_response: to_http_response(prob),
        err: err_code,
    }
}

fn ascii_digit_value(ch: str) -> i64
    uses []
{
    if ch == "0" { return 0 }
    if ch == "1" { return 1 }
    if ch == "2" { return 2 }
    if ch == "3" { return 3 }
    if ch == "4" { return 4 }
    if ch == "5" { return 5 }
    if ch == "6" { return 6 }
    if ch == "7" { return 7 }
    if ch == "8" { return 8 }
    if ch == "9" { return 9 }
    return -1
}

// Parses a non-negative base-10 integer string with overflow guarding.
// Returns `default_val` for empty string, or `-1` on invalid characters/overflow.
pub fn parse_uint_param(s: str, default_val: i64) -> i64
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return default_val
    }
    let max_div_10 = 922337203685477580
    let mut acc: i64 = 0
    let mut i: i64 = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        let d = ascii_digit_value(ch)
        if d < 0 {
            return -1
        }
        if acc > max_div_10 {
            return -1
        }
        if acc == max_div_10 && d > 7 {
            return -1
        }
        acc = acc * 10 + d
        i = i + 1
    }
    return acc
}

// Checks whether any query parameter key appears more than once (HPP guard).
pub fn find_duplicate_query_key(params: vec[QueryParam]) -> str
    uses []
{
    let mut i: i64 = 0
    while i < params.len() {
        let k = params[i].key
        if count_param(params, k) > 1 {
            return k
        }
        i = i + 1
    }
    return ""
}

fn append_header_line(acc: str, line: str) -> str
    uses []
{
    if str_len(line) == 0 {
        return acc
    }
    if str_len(acc) == 0 {
        return line
    }
    return str_concat(str_concat(acc, "\r\n"), line)
}

// Runs the pure 0-cap web-edge API guard pipeline:
//   1. Parse query params (reject CRLF, length/param caps, invalid encoding, HPP with 400 problem+json)
//   2. Extract session cookie from incoming Cookie header
//   3. Compute overflow-safe pagination metadata + RFC 8288 Link header
//   4. Build strict __Host- session Set-Cookie header
//   5. Evaluate outbound retry budget decision on upstream status (e.g. 429/503 vs 400)
pub fn handle_edge_request(
    cfg: EdgeConfig,
    req: EdgeRequest,
    retry_state: RetryBudgetState,
) -> EdgeGuardResult
    uses []
{
    // Stage 1: Parse query string with strict caps & CRLF / encoding checks.
    let qres = parse_query_with_limits(req.raw_query, cfg.query_limits)
    if !qres.ok {
        return reject_problem(
            400,
            "url_query",
            qres.error,
            str_concat("invalid query string: ", qres.error),
            retry_state,
        )
    }
    let params = parse_query_params_with_limits(req.raw_query, cfg.query_limits)
    let dup_key = find_duplicate_query_key(params)
    if str_len(dup_key) > 0 {
        return reject_problem(
            400,
            "hpp",
            "duplicate_query_param",
            str_concat("duplicate query parameter: ", dup_key),
            retry_state,
        )
    }

    // Stage 2: Extract session cookie from incoming Cookie header (fail-closed on CRLF).
    let cookies = parse_cookie_header(req.cookie_header)
    let mut session_found = false
    let mut session_id = ""
    let copt = get_cookie_from_pairs(cookies, cfg.session_cookie_name)
    match copt {
        Some(v) => {
            session_found = true
            session_id = v
        }
        None => {}
    }

    // Stage 3: Compute safe pagination + RFC 8288 Link header.
    let page_lookup = get_param_strict(params, "page")
    let mut page: i64 = 1
    if page_lookup.found {
        page = parse_uint_param(page_lookup.value, -1)
    }
    if page < 1 {
        return reject_problem(
            400,
            "pagination",
            "invalid_page",
            "query parameter 'page' must be a positive integer",
            retry_state,
        )
    }

    let limit_lookup = get_param_strict(params, "limit")
    let mut limit: i64 = cfg.default_limit
    if limit_lookup.found {
        limit = parse_uint_param(limit_lookup.value, -1)
    }
    if limit < 1 {
        return reject_problem(
            400,
            "pagination",
            "invalid_limit",
            "query parameter 'limit' must be a positive integer",
            retry_state,
        )
    }

    let meta = build_page_meta(page, limit, cfg.min_limit, cfg.max_limit, req.total_items)
    if !meta.ok {
        return reject_problem(
            400,
            "pagination",
            meta.err,
            str_concat("invalid pagination parameters: ", meta.err),
            retry_state,
        )
    }

    let link_res = format_link_header(cfg.base_url, meta)
    if !link_res.ok {
        return reject_problem(
            400,
            "pagination_link",
            link_res.err,
            str_concat("invalid pagination Link header: ", link_res.err),
            retry_state,
        )
    }

    // Stage 4: Build strict __Host- session Set-Cookie header.
    let mut cookie_token = req.new_session_id
    if str_len(cookie_token) == 0 && session_found {
        cookie_token = session_id
    }
    let mut set_cookie_line = ""
    if str_len(cookie_token) > 0 {
        let opts = host_session_cookie_options(cfg.session_cookie_name, cookie_token)
        let h_opt = set_cookie_header(opts)
        match h_opt {
            Some(h) => {
                set_cookie_line = format_header_line(h)
            }
            None => {
                let bres = build_set_cookie_value(opts)
                return reject_problem(
                    400,
                    "cookie_policy",
                    bres.err,
                    str_concat("invalid session cookie: ", bres.err),
                    retry_state,
                )
            }
        }
    }

    let mut headers = ""
    headers = append_header_line(headers, link_res.value)
    headers = append_header_line(headers, set_cookie_line)

    // Stage 5: Evaluate outbound retry budget decision on upstream status.
    let retry_dec = evaluate_retry(
        cfg.retry_cfg,
        retry_state,
        req.method,
        req.idempotency_key,
        req.upstream_status,
        req.now_ms,
        req.deadline_ms,
        req.backoff_ms,
        cfg.min_attempt_ms,
    )

    return EdgeGuardResult {
        allowed: true,
        status: 200,
        stage: "ok",
        session_found: session_found,
        session_id: session_id,
        page_meta: meta,
        link_header: link_res.value,
        set_cookie_header: set_cookie_line,
        response_headers: headers,
        retry_allowed: retry_dec.should_retry,
        retry_reason: retry_dec.reason,
        retry_status_class: retry_dec.status_class,
        retry_state: retry_dec.state,
        problem_json: "",
        http_response: "",
        err: "",
    }
}
