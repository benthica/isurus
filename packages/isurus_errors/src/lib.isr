mod isurus_errors

// Structured Errors, Cause Chains, HTTP Status Mapping, JSON Rendering,
// and Retry Classification for Isurus (0-capability pure library).

pub enum ErrorKind {
    NotFound,
    InvalidInput,
    Unauthorized,
    Forbidden,
    Timeout,
    Conflict,
    RateLimited,
    Unavailable,
    Internal,
}

pub struct AppError {
    kind: ErrorKind,
    code: str,
    message: str,
    context_chain: str,
    trace: str,
    retryable: bool,
}

// ---------------------------------------------------------------------------
// Kind metadata & classification
// ---------------------------------------------------------------------------

pub fn error_kind_name(kind: ErrorKind) -> str
    uses []
{
    match kind {
        ErrorKind.NotFound => return "NOT_FOUND",
        ErrorKind.InvalidInput => return "INVALID_INPUT",
        ErrorKind.Unauthorized => return "UNAUTHORIZED",
        ErrorKind.Forbidden => return "FORBIDDEN",
        ErrorKind.Timeout => return "TIMEOUT",
        ErrorKind.Conflict => return "CONFLICT",
        ErrorKind.RateLimited => return "RATE_LIMITED",
        ErrorKind.Unavailable => return "UNAVAILABLE",
        ErrorKind.Internal => return "INTERNAL",
    }
}

pub fn error_kind_default_code(kind: ErrorKind) -> str
    uses []
{
    match kind {
        ErrorKind.NotFound => return "ERR_NOT_FOUND",
        ErrorKind.InvalidInput => return "ERR_INVALID_INPUT",
        ErrorKind.Unauthorized => return "ERR_UNAUTHORIZED",
        ErrorKind.Forbidden => return "ERR_FORBIDDEN",
        ErrorKind.Timeout => return "ERR_TIMEOUT",
        ErrorKind.Conflict => return "ERR_CONFLICT",
        ErrorKind.RateLimited => return "ERR_RATE_LIMITED",
        ErrorKind.Unavailable => return "ERR_UNAVAILABLE",
        ErrorKind.Internal => return "ERR_INTERNAL",
    }
}

pub fn error_kind_http_status(kind: ErrorKind) -> i64
    uses []
    post (status) => status >= 400 && status <= 599
{
    match kind {
        ErrorKind.NotFound => return 404,
        ErrorKind.InvalidInput => return 400,
        ErrorKind.Unauthorized => return 401,
        ErrorKind.Forbidden => return 403,
        ErrorKind.Timeout => return 504,
        ErrorKind.Conflict => return 409,
        ErrorKind.RateLimited => return 429,
        ErrorKind.Unavailable => return 503,
        ErrorKind.Internal => return 500,
    }
}

pub fn error_kind_retryable(kind: ErrorKind) -> bool
    uses []
{
    match kind {
        ErrorKind.Timeout => return true,
        ErrorKind.RateLimited => return true,
        ErrorKind.Unavailable => return true,
        ErrorKind.NotFound => return false,
        ErrorKind.InvalidInput => return false,
        ErrorKind.Unauthorized => return false,
        ErrorKind.Forbidden => return false,
        ErrorKind.Conflict => return false,
        ErrorKind.Internal => return false,
    }
}

// ---------------------------------------------------------------------------
// Constructors
// ---------------------------------------------------------------------------

pub fn err_new(kind: ErrorKind, code: str, message: str) -> AppError
    uses []
{
    let mut resolved_code = code
    if str_len(resolved_code) == 0 {
        resolved_code = error_kind_default_code(kind)
    }
    return AppError {
        kind: kind,
        code: resolved_code,
        message: message,
        context_chain: "",
        trace: "",
        retryable: error_kind_retryable(kind),
    }
}

pub fn err_not_found(code: str, message: str) -> AppError
    uses []
{
    return err_new(ErrorKind.NotFound, code, message)
}

pub fn err_invalid(code: str, message: str) -> AppError
    uses []
{
    return err_new(ErrorKind.InvalidInput, code, message)
}

pub fn err_unauthorized(code: str, message: str) -> AppError
    uses []
{
    return err_new(ErrorKind.Unauthorized, code, message)
}

pub fn err_forbidden(code: str, message: str) -> AppError
    uses []
{
    return err_new(ErrorKind.Forbidden, code, message)
}

pub fn err_timeout(code: str, message: str) -> AppError
    uses []
{
    return err_new(ErrorKind.Timeout, code, message)
}

pub fn err_conflict(code: str, message: str) -> AppError
    uses []
{
    return err_new(ErrorKind.Conflict, code, message)
}

pub fn err_rate_limited(code: str, message: str) -> AppError
    uses []
{
    return err_new(ErrorKind.RateLimited, code, message)
}

pub fn err_unavailable(code: str, message: str) -> AppError
    uses []
{
    return err_new(ErrorKind.Unavailable, code, message)
}

pub fn err_internal(code: str, message: str) -> AppError
    uses []
{
    return err_new(ErrorKind.Internal, code, message)
}

// ---------------------------------------------------------------------------
// Cause chain & trace wrapping
// ---------------------------------------------------------------------------

pub fn with_context(err: AppError, msg: str) -> AppError
    uses []
{
    if str_len(msg) == 0 {
        return err
    }
    let mut next_chain = msg
    if str_len(err.context_chain) > 0 {
        next_chain = str_concat(str_concat(msg, ": "), err.context_chain)
    }
    return AppError {
        kind: err.kind,
        code: err.code,
        message: err.message,
        context_chain: next_chain,
        trace: err.trace,
        retryable: err.retryable,
    }
}

pub fn with_trace(err: AppError, trace: str) -> AppError
    uses []
{
    return AppError {
        kind: err.kind,
        code: err.code,
        message: err.message,
        context_chain: err.context_chain,
        trace: trace,
        retryable: err.retryable,
    }
}

pub fn with_retryable(err: AppError, retryable: bool) -> AppError
    uses []
{
    return AppError {
        kind: err.kind,
        code: err.code,
        message: err.message,
        context_chain: err.context_chain,
        trace: err.trace,
        retryable: retryable,
    }
}

// ---------------------------------------------------------------------------
// Inspection & formatting
// ---------------------------------------------------------------------------

pub fn http_status(err: AppError) -> i64
    uses []
    post (status) => status >= 400 && status <= 599
{
    return error_kind_http_status(err.kind)
}

pub fn is_retryable(err: AppError) -> bool
    uses []
{
    return err.retryable
}

pub fn format_chain(err: AppError) -> str
    uses []
{
    let head = str_concat(str_concat("[", err.code), str_concat("] ", err.message))
    if str_len(err.context_chain) == 0 {
        return head
    }
    return str_concat(str_concat(err.context_chain, ": "), head)
}

fn json_quote(s: str) -> str
    uses []
{
    return str_concat(str_concat("\"", json_escape(s)), "\"")
}

fn bool_str(v: bool) -> str
    uses []
{
    if v {
        return "true"
    }
    return "false"
}

pub fn to_json(err: AppError) -> str
    uses []
{
    let mut out = "{"
    out = str_concat(out, "\"kind\":")
    out = str_concat(out, json_quote(error_kind_name(err.kind)))
    out = str_concat(out, ",\"code\":")
    out = str_concat(out, json_quote(err.code))
    out = str_concat(out, ",\"status\":")
    out = str_concat(out, i64_to_str(http_status(err)))
    out = str_concat(out, ",\"message\":")
    out = str_concat(out, json_quote(err.message))
    out = str_concat(out, ",\"context_chain\":")
    out = str_concat(out, json_quote(err.context_chain))
    out = str_concat(out, ",\"trace\":")
    out = str_concat(out, json_quote(err.trace))
    out = str_concat(out, ",\"retryable\":")
    out = str_concat(out, bool_str(err.retryable))
    out = str_concat(out, "}")
    return out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

pub fn test_constructors_and_default_codes() {
    let e1 = err_not_found("", "user 42 missing")
    assert_str_eq(e1.code, "ERR_NOT_FOUND")
    assert_str_eq(error_kind_name(e1.kind), "NOT_FOUND")
    assert_str_eq(e1.message, "user 42 missing")
    assert(!is_retryable(e1))

    let e2 = err_invalid("BAD_EMAIL", "missing @")
    assert_str_eq(e2.code, "BAD_EMAIL")
    assert_eq(http_status(e2), 400)
    assert(!is_retryable(e2))

    let e3 = err_timeout("", "db query exceeded 500ms")
    assert_str_eq(e3.code, "ERR_TIMEOUT")
    assert(is_retryable(e3))

    let e4 = err_internal("", "panic recovered")
    assert_str_eq(e4.code, "ERR_INTERNAL")
    assert_eq(http_status(e4), 500)
    assert(!is_retryable(e4))
}

pub fn test_http_status_mapping_all_kinds() {
    assert_eq(http_status(err_invalid("", "x")), 400)
    assert_eq(http_status(err_unauthorized("", "x")), 401)
    assert_eq(http_status(err_forbidden("", "x")), 403)
    assert_eq(http_status(err_not_found("", "x")), 404)
    assert_eq(http_status(err_conflict("", "x")), 409)
    assert_eq(http_status(err_rate_limited("", "x")), 429)
    assert_eq(http_status(err_internal("", "x")), 500)
    assert_eq(http_status(err_unavailable("", "x")), 503)
    assert_eq(http_status(err_timeout("", "x")), 504)
}

pub fn test_retry_classification_and_override() {
    assert(!is_retryable(err_not_found("", "nope")))
    assert(!is_retryable(err_invalid("", "bad")))
    assert(!is_retryable(err_unauthorized("", "no")))
    assert(!is_retryable(err_forbidden("", "denied")))
    assert(!is_retryable(err_conflict("", "dup")))
    assert(!is_retryable(err_internal("", "bug")))

    assert(is_retryable(err_timeout("", "slow")))
    assert(is_retryable(err_rate_limited("", "429")))
    assert(is_retryable(err_unavailable("", "down")))

    let overridden = with_retryable(err_internal("TEMP_GLITCH", "transient"), true)
    assert(is_retryable(overridden))
}

pub fn test_cause_chain_wrapping_and_format() {
    let root = err_timeout("DB_TIMEOUT", "read timed out")
    assert_str_eq(format_chain(root), "[DB_TIMEOUT] read timed out")

    let mid = with_context(root, "load user profile")
    let top = with_context(mid, "handle GET /users/42")
    let unchanged = with_context(top, "")
    assert_str_eq(
        format_chain(unchanged),
        "handle GET /users/42: load user profile: [DB_TIMEOUT] read timed out",
    )

    let traced = with_trace(top, "trace-abc-123")
    assert_str_eq(traced.trace, "trace-abc-123")
    assert_str_eq(traced.code, "DB_TIMEOUT")
    assert(is_retryable(traced))
}

pub fn test_json_rendering_and_escaping() {
    let raw = err_invalid("QUOTE_ERR", "bad \"value\" with \\slash\nand\ttab")
    let wrapped = with_trace(with_context(raw, "parse \"body\""), "tr-99")
    let j = to_json(wrapped)

    assert(j.contains("\"kind\":\"INVALID_INPUT\""))
    assert(j.contains("\"code\":\"QUOTE_ERR\""))
    assert(j.contains("\"status\":400"))
    assert(j.contains("\"retryable\":false"))
    assert(j.contains("\"trace\":\"tr-99\""))
    assert(j.contains("bad \\\"value\\\" with \\\\slash\\nand\\ttab"))
    assert(j.contains("parse \\\"body\\\""))
}

pub fn test_json_minimal_error_shape() {
    let e = err_unavailable("UPSTREAM_DOWN", "backend offline")
    let j = to_json(e)
    assert_str_eq(
        j,
        "{\"kind\":\"UNAVAILABLE\",\"code\":\"UPSTREAM_DOWN\",\"status\":503,\"message\":\"backend offline\",\"context_chain\":\"\",\"trace\":\"\",\"retryable\":true}",
    )
}
