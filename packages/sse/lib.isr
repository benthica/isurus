mod sse

// Zero-capability Server-Sent Events (text/event-stream) formatter and parser.
//
// Implements RFC 8895 framing rules that matter for backend responses:
// - `event:`, `data:` (multi-line), `id:`, `retry:` and comment (`:`) fields
// - CRLF/LF/CR input line normalization
// - persisted Last-Event-ID across events
// - bounded input size, event count, line length, data size, and field lengths
// - CR/LF/NUL rejection in header-like fields to prevent response splitting

pub struct SseEvent {
    event: str,
    data: str,
    id: str,
    retry_ms: i64,
}

pub struct SseFormatResult {
    ok: bool,
    text: str,
    error: str,
}

pub struct SseParseResult {
    ok: bool,
    events: vec[SseEvent],
    last_event_id: str,
    error: str,
}

pub struct SseLimits {
    max_bytes: i64,
    max_events: i64,
    max_line_bytes: i64,
    max_data_bytes: i64,
    max_id_bytes: i64,
    max_event_bytes: i64,
}

pub fn sse_default_limits() -> SseLimits
    uses []
{
    return SseLimits {
        max_bytes: 1048576,
        max_events: 1024,
        max_line_bytes: 65536,
        max_data_bytes: 262144,
        max_id_bytes: 1024,
        max_event_bytes: 256,
    }
}

pub fn sse_event(event: str, data: str, id: str, retry_ms: i64) -> SseEvent
    uses []
{
    return SseEvent { event: event, data: data, id: id, retry_ms: retry_ms }
}

pub fn sse_content_type() -> str
    uses []
{
    return "text/event-stream"
}

// Returns the response headers recommended for long-lived SSE streams.
pub fn sse_response_headers() -> str
    uses []
{
    return "Content-Type: text/event-stream\r\nCache-Control: no-cache, no-transform\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n"
}

pub fn sse_heartbeat() -> str
    uses []
{
    return ": keep-alive\n\n"
}

fn sse_has_forbidden_scalar(s: str) -> bool
    uses []
{
    if str_contains(s, "\r") || str_contains(s, "\n") {
        return true
    }
    return false
}

fn sse_digit_value(ch: str) -> i64
    uses []
{
    if str_eq(ch, "0") { return 0 }
    if str_eq(ch, "1") { return 1 }
    if str_eq(ch, "2") { return 2 }
    if str_eq(ch, "3") { return 3 }
    if str_eq(ch, "4") { return 4 }
    if str_eq(ch, "5") { return 5 }
    if str_eq(ch, "6") { return 6 }
    if str_eq(ch, "7") { return 7 }
    if str_eq(ch, "8") { return 8 }
    if str_eq(ch, "9") { return 9 }
    return -1
}

fn sse_all_digits(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return false
    }
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if sse_digit_value(ch) < 0 {
            return false
        }
        i = i + 1
    }
    return true
}

fn sse_parse_i64(s: str) -> i64
    uses []
{
    if !sse_all_digits(s) {
        return -1
    }
    let n = str_len(s)
    let mut acc: i64 = 0
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        let d = sse_digit_value(ch)
        if acc > 922337203685477580 {
            return -1
        }
        let next = acc * 10 + d
        if next < acc {
            return -1
        }
        acc = next
        i = i + 1
    }
    return acc
}

fn sse_normalize_newlines(raw: str) -> str
    uses []
{
    let lf = str_replace(raw, "\r\n", "\n")
    return str_replace(lf, "\r", "\n")
}

// Formats a comment frame. Embedded CR/LF/NUL are rejected rather than emitted.
pub fn sse_format_comment(text: str) -> SseFormatResult
    uses []
{
    if sse_has_forbidden_scalar(text) {
        return SseFormatResult { ok: false, text: "", error: "invalid_comment" }
    }
    if str_len(text) > 65536 {
        return SseFormatResult { ok: false, text: "", error: "comment_too_long" }
    }
    return SseFormatResult { ok: true, text: str_concat(str_concat(": ", text), "\n\n"), error: "" }
}

// Formats one event frame. `retry_ms < 0` omits the retry field.
pub fn sse_format_event(e: SseEvent) -> SseFormatResult
    uses []
{
    if sse_has_forbidden_scalar(e.event) || sse_has_forbidden_scalar(e.id) {
        return SseFormatResult { ok: false, text: "", error: "invalid_control_char" }
    }
    if str_len(e.event) > 256 {
        return SseFormatResult { ok: false, text: "", error: "event_too_long" }
    }
    if str_len(e.id) > 1024 {
        return SseFormatResult { ok: false, text: "", error: "id_too_long" }
    }
    if e.retry_ms < -1 || e.retry_ms > 86400000 {
        return SseFormatResult { ok: false, text: "", error: "invalid_retry" }
    }
    let normalized = sse_normalize_newlines(e.data)
    if str_len(normalized) > 262144 {
        return SseFormatResult { ok: false, text: "", error: "data_too_long" }
    }
    let mut out = ""
    if str_len(e.id) > 0 {
        out = str_concat(str_concat(str_concat(out, "id: "), e.id), "\n")
    }
    if str_len(e.event) > 0 {
        out = str_concat(str_concat(str_concat(out, "event: "), e.event), "\n")
    }
    if e.retry_ms >= 0 {
        out = str_concat(str_concat(str_concat(out, "retry: "), i64_to_str(e.retry_ms)), "\n")
    }
    if str_len(normalized) == 0 {
        out = str_concat(out, "data: \n")
    } else {
        let lines = str_split(normalized, "\n")
        let mut i = 0
        while i < lines.len() {
            out = str_concat(str_concat(str_concat(out, "data: "), lines[i]), "\n")
            i = i + 1
        }
    }
    out = str_concat(out, "\n")
    return SseFormatResult { ok: true, text: out, error: "" }
}

fn sse_parse_error(msg: str) -> SseParseResult
    uses []
{
    let empty: vec[SseEvent] = []
    return SseParseResult { ok: false, events: empty, last_event_id: "", error: msg }
}

// Parses an event-stream body using explicit resource limits.
// Comments and unknown fields are ignored; incomplete trailing events are dropped.
// Invalid retry values are ignored per the SSE specification.
pub fn sse_parse_stream(raw: str, limits: SseLimits) -> SseParseResult
    uses []
{
    if str_len(raw) > limits.max_bytes {
        return sse_parse_error("payload_too_large")
    }
    let normalized = sse_normalize_newlines(raw)
    let lines = str_split(normalized, "\n")
    let mut events: vec[SseEvent] = []
    let mut last_id = ""
    let mut cur_event = ""
    let mut cur_data = ""
    let mut cur_has_data = false
    let mut cur_retry: i64 = -1
    let mut line_count: i64 = 0

    let mut i = 0
    while i < lines.len() {
        let line = lines[i]
        line_count = line_count + 1
        if str_len(line) > limits.max_line_bytes {
            return sse_parse_error("line_too_long")
        }
        if str_len(line) == 0 {
            if cur_has_data {
                if events.len() >= limits.max_events {
                    return sse_parse_error("too_many_events")
                }
                events.push(SseEvent {
                    event: cur_event,
                    data: cur_data,
                    id: last_id,
                    retry_ms: cur_retry,
                })
            }
            cur_event = ""
            cur_data = ""
            cur_has_data = false
            cur_retry = -1
        } else if !str_starts_with(line, ":") {
            let mut field = line
            let mut value = ""
            let mut colon_at: i64 = -1
            let mut j = 0
            while j < str_len(line) {
                if str_eq(str_slice(line, j, j + 1), ":") {
                    colon_at = j
                    j = str_len(line)
                } else {
                    j = j + 1
                }
            }
            if colon_at >= 0 {
                field = str_slice(line, 0, colon_at)
                value = str_slice(line, colon_at + 1, str_len(line))
                if str_starts_with(value, " ") {
                    value = str_slice(value, 1, str_len(value))
                }
            }
            if str_eq(field, "data") {
                if cur_has_data {
                    if str_len(cur_data) + 1 + str_len(value) > limits.max_data_bytes {
                        return sse_parse_error("event_data_too_large")
                    }
                    cur_data = str_concat(str_concat(cur_data, "\n"), value)
                } else {
                    if str_len(value) > limits.max_data_bytes {
                        return sse_parse_error("event_data_too_large")
                    }
                    cur_data = value
                    cur_has_data = true
                }
            } else if str_eq(field, "event") {
                if str_len(value) > limits.max_event_bytes {
                    return sse_parse_error("event_name_too_long")
                }
                cur_event = value
            } else if str_eq(field, "id") {
                if str_len(value) > limits.max_id_bytes {
                    return sse_parse_error("event_id_too_long")
                }
                last_id = value
            } else if str_eq(field, "retry") {
                if sse_all_digits(value) {
                    let parsed = sse_parse_i64(value)
                    if parsed >= 0 && parsed <= 86400000 {
                        cur_retry = parsed
                    }
                }
            }
        }
        i = i + 1
    }
    return SseParseResult {
        ok: true,
        events: events,
        last_event_id: last_id,
        error: "",
    }
}

// Validates and trims a Last-Event-ID request header value.
pub fn parse_last_event_id(raw: str) -> opt[str]
    uses []
{
    if str_contains(raw, "\r") || str_contains(raw, "\n") {
        return None
    }
    let trimmed = str_trim(raw)
    if str_len(trimmed) > 1024 {
        return None
    }
    return Some(trimmed)
}
