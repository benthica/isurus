mod http_conditional_kit

import http_etag
import content_negotiation
import http_cache_control
import http_range
import health_probe
import http_problem

// Zero-capability (`allow = []`) HTTP conditional/caching/probe pipeline composing:
//   health_probe (/readyz gate, 503)
//   -> content_negotiation (Accept media negotiation, 406)
//   -> http_etag (If-None-Match 304 / If-Match 412)
//   -> http_range (Range 206 vs 416)
//   -> http_cache_control + http_etag + content_negotiation (Cache-Control, ETag, Vary)
//   -> http_problem (RFC 9457 application/problem+json).

pub struct ConditionalConfig {
    offered_media: vec[str],
    default_vary: str,
    extra_vary: vec[str],
    cache_mode: str,
    max_age: i64,
    s_maxage: i64,
    max_ranges: i64,
}

pub struct ConditionalRequest {
    method: str,
    accept: str,
    if_none_match: str,
    if_match: str,
    range_header: str,
    current_etag: str,
    body_len: i64,
}

pub struct ConditionalResult {
    allowed: bool,
    status: i64,
    stage: str,
    content_type: str,
    etag: str,
    cache_control: str,
    vary: str,
    content_range: str,
    range_start: i64,
    range_end: i64,
    range_len: i64,
    response_headers: str,
    probe_json: str,
    problem_json: str,
    http_response: str,
    err: str,
}

// Default config: public revalidate cache policy, Vary: Accept, default max ranges.
pub fn default_config(offered_media: vec[str]) -> ConditionalConfig
    uses []
{
    let empty_vary: vec[str] = []
    return ConditionalConfig {
        offered_media: offered_media,
        default_vary: "Accept",
        extra_vary: empty_vary,
        cache_mode: "public_revalidate",
        max_age: 60,
        s_maxage: 300,
        max_ranges: default_max_ranges(),
    }
}

// Config constructor with explicit cache mode ("public_revalidate", "immutable", "no_store_private").
pub fn config_with_cache(
    offered_media: vec[str],
    cache_mode: str,
    max_age: i64,
    s_maxage: i64,
    extra_vary: vec[str],
) -> ConditionalConfig
    uses []
{
    return ConditionalConfig {
        offered_media: offered_media,
        default_vary: "Accept",
        extra_vary: extra_vary,
        cache_mode: cache_mode,
        max_age: max_age,
        s_maxage: s_maxage,
        max_ranges: default_max_ranges(),
    }
}

// Helper producing a passing readiness probe report.
pub fn build_readiness_ok() -> ProbeReport
    uses []
{
    let policy = probe_policy_default()
    let mut report = evaluate_readiness(policy)
    report = probe_add_check(report, component_healthy("database", true, 2))
    return report
}

fn append_line(acc: str, name: str, value: str) -> str
    uses []
{
    if str_len(value) == 0 {
        return acc
    }
    let line = str_concat(str_concat(name, ": "), value)
    if str_len(acc) == 0 {
        return line
    }
    return str_concat(str_concat(acc, "\r\n"), line)
}

fn reason_for_status(status: i64) -> str
    uses []
{
    if status == 406 {
        return "Not Acceptable"
    }
    if status == 412 {
        return "Precondition Failed"
    }
    if status == 416 {
        return "Range Not Satisfiable"
    }
    return status_title(status)
}

fn reject_problem(
    status: i64,
    stage: str,
    err_code: str,
    detail: str,
    probe_json: str,
    content_range: str,
    etag: str,
    cache_control: str,
    vary: str,
) -> ConditionalResult
    uses []
{
    let title = reason_for_status(status)
    let prob = problem_simple(status, title, detail)
    let mut headers = ""
    headers = append_line(headers, "Content-Type", content_type_problem_json())
    headers = append_line(headers, "ETag", etag)
    headers = append_line(headers, "Cache-Control", cache_control)
    headers = append_line(headers, "Vary", vary)
    headers = append_line(headers, "Content-Range", content_range)
    return ConditionalResult {
        allowed: false,
        status: status,
        stage: stage,
        content_type: content_type_problem_json(),
        etag: etag,
        cache_control: cache_control,
        vary: vary,
        content_range: content_range,
        range_start: 0,
        range_end: 0,
        range_len: 0,
        response_headers: headers,
        probe_json: probe_json,
        problem_json: to_json(prob),
        http_response: to_http_response(prob),
        err: err_code,
    }
}

fn build_cache_control_value(cfg: ConditionalConfig) -> str
    uses []
{
    let mut builder = no_store_private()
    if str_eq(cfg.cache_mode, "public_revalidate") {
        builder = revalidate_public(cfg.max_age, cfg.s_maxage)
    } else {
        if str_eq(cfg.cache_mode, "immutable") {
            builder = immutable_asset(cfg.max_age)
        } else {
            if !str_eq(cfg.cache_mode, "no_store_private") {
                return ""
            }
        }
    }
    let res = cc_build(builder)
    if !res.ok {
        return ""
    }
    return res.value
}

// Executes the pure 0-cap HTTP conditional request pipeline:
//   1. /readyz readiness gate (503 problem+json if not ready)
//   2. Accept media-type negotiation (400 malformed, 406 no acceptable match)
//   3. Build Cache-Control, ETag, and Vary headers
//   4. Evaluate If-Match (412 on strong mismatch, 400 malformed)
//   5. Evaluate If-None-Match (304 on GET/HEAD match, 412 on non-safe match, 400 malformed)
//   6. Evaluate Range (206 with Content-Range on valid range, 416 on unsatisfiable/invalid)
pub fn handle_conditional_request(
    cfg: ConditionalConfig,
    readiness: ProbeReport,
    req: ConditionalRequest,
) -> ConditionalResult
    uses []
{
    let probe_json = probe_to_json(readiness)

    // Stage 1: /readyz gate
    if !is_probe_ok(readiness) {
        let mut detail = "service is not ready"
        if str_len(readiness.primary_reason) > 0 {
            detail = str_concat("service is not ready: ", readiness.primary_reason)
        }
        return reject_problem(
            503,
            "readyz",
            "not_ready",
            detail,
            probe_json,
            "",
            "",
            "",
            "",
        )
    }

    // Stage 2: Accept media-type negotiation
    let neg = negotiate_media(req.accept, cfg.offered_media)
    if !neg.ok {
        return reject_problem(
            400,
            "accept",
            neg.error,
            str_concat("invalid Accept header: ", neg.error),
            probe_json,
            "",
            "",
            "",
            "",
        )
    }
    if !neg.matched {
        return reject_problem(
            406,
            "accept",
            "not_acceptable",
            "no offered media type matches Accept header",
            probe_json,
            "",
            "",
            "",
            "",
        )
    }

    // Stage 3: Build Cache-Control, ETag, and Vary headers
    let cc_value = build_cache_control_value(cfg)
    if str_len(cc_value) == 0 {
        return reject_problem(
            500,
            "cache_control",
            "invalid_cache_policy",
            "configured cache policy is invalid",
            probe_json,
            "",
            "",
            "",
            "",
        )
    }

    let parsed_etag = parse_etag(req.current_etag)
    if !parsed_etag.ok {
        return reject_problem(
            400,
            "etag",
            parsed_etag.err,
            str_concat("invalid resource ETag: ", parsed_etag.err),
            probe_json,
            "",
            "",
            cc_value,
            "",
        )
    }
    let formatted_etag = format_etag(parsed_etag.etag)
    if !formatted_etag.ok {
        return reject_problem(
            400,
            "etag",
            formatted_etag.err,
            str_concat("invalid resource ETag: ", formatted_etag.err),
            probe_json,
            "",
            "",
            cc_value,
            "",
        )
    }
    let etag_value = formatted_etag.value

    let vary_res = vary_merge(cfg.default_vary, cfg.extra_vary)
    if !vary_res.ok {
        return reject_problem(
            500,
            "vary",
            vary_res.error,
            str_concat("invalid Vary header configuration: ", vary_res.error),
            probe_json,
            "",
            etag_value,
            cc_value,
            "",
        )
    }
    let vary_value = vary_res.value

    // Stage 4: If-Match (strong comparison)
    if str_len(str_trim(req.if_match)) > 0 {
        let im = eval_if_match(req.if_match, etag_value)
        if !im.ok {
            return reject_problem(
                400,
                "if_match",
                im.err,
                str_concat("invalid If-Match header: ", im.err),
                probe_json,
                "",
                etag_value,
                cc_value,
                vary_value,
            )
        }
        if im.status == 412 {
            return reject_problem(
                412,
                "if_match",
                "precondition_failed",
                "If-Match precondition failed",
                probe_json,
                "",
                etag_value,
                cc_value,
                vary_value,
            )
        }
    }

    // Stage 5: If-None-Match (method-aware: 304 for GET/HEAD, 412 otherwise)
    if str_len(str_trim(req.if_none_match)) > 0 {
        let inm = eval_if_none_match_method(req.method, req.if_none_match, etag_value)
        if !inm.ok {
            return reject_problem(
                400,
                "if_none_match",
                inm.err,
                str_concat("invalid If-None-Match header: ", inm.err),
                probe_json,
                "",
                etag_value,
                cc_value,
                vary_value,
            )
        }
        if inm.status == 304 {
            let mut h304 = ""
            h304 = append_line(h304, "ETag", etag_value)
            h304 = append_line(h304, "Cache-Control", cc_value)
            h304 = append_line(h304, "Vary", vary_value)
            return ConditionalResult {
                allowed: true,
                status: 304,
                stage: "if_none_match",
                content_type: "",
                etag: etag_value,
                cache_control: cc_value,
                vary: vary_value,
                content_range: "",
                range_start: 0,
                range_end: 0,
                range_len: 0,
                response_headers: h304,
                probe_json: probe_json,
                problem_json: "",
                http_response: "",
                err: "",
            }
        }
        if inm.status == 412 {
            return reject_problem(
                412,
                "if_none_match",
                "precondition_failed",
                "If-None-Match precondition failed",
                probe_json,
                "",
                etag_value,
                cc_value,
                vary_value,
            )
        }
    }

    // Stage 6: Range (206 Partial Content vs 416 Range Not Satisfiable)
    if str_len(str_trim(req.range_header)) > 0 {
        let rr = parse_and_resolve_first(req.range_header, req.body_len, cfg.max_ranges)
        if !rr.ok {
            return reject_problem(
                416,
                "range",
                rr.err,
                str_concat("range not satisfiable: ", rr.err),
                probe_json,
                rr.content_range,
                etag_value,
                cc_value,
                vary_value,
            )
        }
        let mut h206 = ""
        h206 = append_line(h206, "Content-Type", neg.value)
        h206 = append_line(h206, "Content-Range", rr.content_range)
        h206 = append_line(h206, "ETag", etag_value)
        h206 = append_line(h206, "Cache-Control", cc_value)
        h206 = append_line(h206, "Vary", vary_value)
        return ConditionalResult {
            allowed: true,
            status: 206,
            stage: "range",
            content_type: neg.value,
            etag: etag_value,
            cache_control: cc_value,
            vary: vary_value,
            content_range: rr.content_range,
            range_start: rr.start,
            range_end: rr.end,
            range_len: rr.length,
            response_headers: h206,
            probe_json: probe_json,
            problem_json: "",
            http_response: "",
            err: "",
        }
    }

    // Stage 7: Full 200 OK response with Content-Type, ETag, Cache-Control, and Vary
    let mut h200 = ""
    h200 = append_line(h200, "Content-Type", neg.value)
    h200 = append_line(h200, "ETag", etag_value)
    h200 = append_line(h200, "Cache-Control", cc_value)
    h200 = append_line(h200, "Vary", vary_value)
    return ConditionalResult {
        allowed: true,
        status: 200,
        stage: "ok",
        content_type: neg.value,
        etag: etag_value,
        cache_control: cc_value,
        vary: vary_value,
        content_range: "",
        range_start: 0,
        range_end: 0,
        range_len: req.body_len,
        response_headers: h200,
        probe_json: probe_json,
        problem_json: "",
        http_response: "",
        err: "",
    }
}
