mod http_problem

// RFC 9457 Problem Details for HTTP APIs (`application/problem+json`).
// Zero-capability pure error builder and JSON serializer.
pub struct ProblemDetails {
    type_uri: str,
    title: str,
    status: i64,
    detail: str,
    instance: str,
}

// Returns the RFC 9457 media type header value.
pub fn content_type_problem_json() -> str
    uses []
{
    return "application/problem+json"
}

// Returns the RFC 9457 default problem type URI.
pub fn default_type_uri() -> str
    uses []
{
    return "about:blank"
}

// Escapes a string safely for JSON output (quotes, backslashes, CR/LF, tab,
// backspace, form feed, and remaining ASCII control chars 0x00..0x1F -> \u00XX).
pub fn escape_json(s: str) -> str
    uses []
{
    return json_escape(s)
}

// Wraps an escaped string in double quotes for JSON serialization.
pub fn json_quote(s: str) -> str
    uses []
{
    return str_concat(str_concat("\"", escape_json(s)), "\"")
}

// Returns the canonical HTTP reason phrase for supported status codes.
pub fn status_title(status: i64) -> str
    uses []
{
    if status == 400 {
        return "Bad Request"
    }
    if status == 401 {
        return "Unauthorized"
    }
    if status == 403 {
        return "Forbidden"
    }
    if status == 404 {
        return "Not Found"
    }
    if status == 409 {
        return "Conflict"
    }
    if status == 422 {
        return "Unprocessable Content"
    }
    if status == 429 {
        return "Too Many Requests"
    }
    if status == 500 {
        return "Internal Server Error"
    }
    if status == 503 {
        return "Service Unavailable"
    }
    return "HTTP Error"
}

// Constructs a ProblemDetails value.
// Empty `type_uri` defaults to "about:blank" per RFC 9457.
// Empty `title` defaults to `status_title(status)`.
pub fn problem_new(
    type_uri: str,
    title: str,
    status: i64,
    detail: str,
    instance: str,
) -> ProblemDetails
    uses []
{
    let mut resolved_type = type_uri
    if str_len(resolved_type) == 0 {
        resolved_type = default_type_uri()
    }
    let mut resolved_title = title
    if str_len(resolved_title) == 0 {
        resolved_title = status_title(status)
    }
    return ProblemDetails {
        type_uri: resolved_type,
        title: resolved_title,
        status: status,
        detail: detail,
        instance: instance,
    }
}

// Constructs a ProblemDetails value with default "about:blank" type and empty instance.
pub fn problem_simple(status: i64, title: str, detail: str) -> ProblemDetails
    uses []
{
    return problem_new(default_type_uri(), title, status, detail, "")
}

// Builder helpers (immutable updates).
pub fn with_type_uri(p: ProblemDetails, type_uri: str) -> ProblemDetails
    uses []
{
    let mut resolved_type = type_uri
    if str_len(resolved_type) == 0 {
        resolved_type = default_type_uri()
    }
    return ProblemDetails {
        type_uri: resolved_type,
        title: p.title,
        status: p.status,
        detail: p.detail,
        instance: p.instance,
    }
}

pub fn with_detail(p: ProblemDetails, detail: str) -> ProblemDetails
    uses []
{
    return ProblemDetails {
        type_uri: p.type_uri,
        title: p.title,
        status: p.status,
        detail: detail,
        instance: p.instance,
    }
}

pub fn with_instance(p: ProblemDetails, instance: str) -> ProblemDetails
    uses []
{
    return ProblemDetails {
        type_uri: p.type_uri,
        title: p.title,
        status: p.status,
        detail: p.detail,
        instance: instance,
    }
}

// Standard HTTP status helpers.
pub fn bad_request(detail: str) -> ProblemDetails
    uses []
{
    return problem_simple(400, "Bad Request", detail)
}

pub fn unauthorized(detail: str) -> ProblemDetails
    uses []
{
    return problem_simple(401, "Unauthorized", detail)
}

pub fn forbidden(detail: str) -> ProblemDetails
    uses []
{
    return problem_simple(403, "Forbidden", detail)
}

pub fn not_found(detail: str) -> ProblemDetails
    uses []
{
    return problem_simple(404, "Not Found", detail)
}

pub fn conflict(detail: str) -> ProblemDetails
    uses []
{
    return problem_simple(409, "Conflict", detail)
}

pub fn unprocessable_entity(detail: str) -> ProblemDetails
    uses []
{
    return problem_simple(422, "Unprocessable Content", detail)
}

pub fn too_many_requests(detail: str) -> ProblemDetails
    uses []
{
    return problem_simple(429, "Too Many Requests", detail)
}

pub fn internal_server_error(detail: str) -> ProblemDetails
    uses []
{
    return problem_simple(500, "Internal Server Error", detail)
}

pub fn service_unavailable(detail: str) -> ProblemDetails
    uses []
{
    return problem_simple(503, "Service Unavailable", detail)
}

// Status classification predicates.
pub fn is_client_error(status: i64) -> bool
    uses []
{
    return status >= 400 && status <= 499
}

pub fn is_server_error(status: i64) -> bool
    uses []
{
    return status >= 500 && status <= 599
}

// Serializes a ProblemDetails value to a valid RFC 9457 JSON object string.
// Always emits `type`, `title`, and `status`; emits `detail` and `instance` when non-empty.
pub fn to_json(p: ProblemDetails) -> str
    uses []
{
    let mut t_uri = p.type_uri
    if str_len(t_uri) == 0 {
        t_uri = default_type_uri()
    }
    let mut t_title = p.title
    if str_len(t_title) == 0 {
        t_title = status_title(p.status)
    }
    let mut out = "{\"type\":"
    out = str_concat(out, json_quote(t_uri))
    out = str_concat(out, ",\"title\":")
    out = str_concat(out, json_quote(t_title))
    out = str_concat(out, ",\"status\":")
    out = str_concat(out, i64_to_str(p.status))
    if str_len(p.detail) > 0 {
        out = str_concat(out, ",\"detail\":")
        out = str_concat(out, json_quote(p.detail))
    }
    if str_len(p.instance) > 0 {
        out = str_concat(out, ",\"instance\":")
        out = str_concat(out, json_quote(p.instance))
    }
    out = str_concat(out, "}")
    return out
}

// Formats a minimal HTTP/1.1 error response with `Content-Type: application/problem+json`.
pub fn to_http_response(p: ProblemDetails) -> str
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
    res = str_concat(res, "\r\nContent-Type: ")
    res = str_concat(res, content_type_problem_json())
    res = str_concat(res, "\r\nContent-Length: ")
    res = str_concat(res, i64_to_str(str_len(body)))
    res = str_concat(res, "\r\n\r\n")
    res = str_concat(res, body)
    return res
}
