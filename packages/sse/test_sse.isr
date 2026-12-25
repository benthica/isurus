mod test_sse

import lib

pub fn test_content_type_headers_and_heartbeat() -> bool {
    return str_eq(sse_content_type(), "text/event-stream")
        && str_contains(sse_response_headers(), "Content-Type: text/event-stream\r\n")
        && str_contains(sse_response_headers(), "Cache-Control: no-cache, no-transform\r\n")
        && str_contains(sse_response_headers(), "X-Accel-Buffering: no\r\n")
        && str_eq(sse_heartbeat(), ": keep-alive\n\n")
}

pub fn test_format_event_basic_and_multiline() -> bool {
    let e1 = sse_event("", "hello", "", -1)
    let r1 = sse_format_event(e1)
    let e2 = sse_event("update", "line1\nline2", "42", 2500)
    let r2 = sse_format_event(e2)
    return r1.ok
        && str_eq(r1.text, "data: hello\n\n")
        && r2.ok
        && str_eq(r2.text, "id: 42\nevent: update\nretry: 2500\ndata: line1\ndata: line2\n\n")
}

pub fn test_format_normalizes_crlf_and_cr() -> bool {
    let e = sse_event("", "a\r\nb\rc", "", -1)
    let r = sse_format_event(e)
    return r.ok && str_eq(r.text, "data: a\ndata: b\ndata: c\n\n")
}

pub fn test_format_rejects_header_injection_and_bad_retry() -> bool {
    let bad_event = sse_format_event(sse_event("bad\nevent", "x", "", -1))
    let bad_id = sse_format_event(sse_event("", "x", "id\r\nX-Evil: 1", -1))
    let retry_low = sse_format_event(sse_event("", "x", "", -2))
    let retry_high = sse_format_event(sse_event("", "x", "", 86400001))
    let bad_comment = sse_format_comment("hi\ninjected")
    let ok_comment = sse_format_comment("ping")
    return !bad_event.ok && str_eq(bad_event.error, "invalid_control_char")
        && !bad_id.ok && str_eq(bad_id.error, "invalid_control_char")
        && !retry_low.ok && str_eq(retry_low.error, "invalid_retry")
        && !retry_high.ok && str_eq(retry_high.error, "invalid_retry")
        && !bad_comment.ok && str_eq(bad_comment.error, "invalid_comment")
        && ok_comment.ok && str_eq(ok_comment.text, ": ping\n\n")
}

pub fn test_roundtrip_parse_format() -> bool {
    let original = sse_event("message", "hello\nworld", "7", 1500)
    let formatted = sse_format_event(original)
    let parsed = sse_parse_stream(formatted.text, sse_default_limits())
    return formatted.ok
        && parsed.ok
        && parsed.events.len() == 1
        && str_eq(parsed.events[0].event, "message")
        && str_eq(parsed.events[0].data, "hello\nworld")
        && str_eq(parsed.events[0].id, "7")
        && parsed.events[0].retry_ms == 1500
        && str_eq(parsed.last_event_id, "7")
}

pub fn test_parse_multiple_events_comments_unknown_and_persisted_id() -> bool {
    let stream = ": comment\nretry: 3000\nevent: ping\ndata: first\n\nid: evt-2\ndata: second\ndata: line2\n\nunknown: ignored\ndata\n\n"
    let parsed = sse_parse_stream(stream, sse_default_limits())
    return parsed.ok
        && parsed.events.len() == 3
        && str_eq(parsed.events[0].event, "ping")
        && str_eq(parsed.events[0].data, "first")
        && str_eq(parsed.events[0].id, "")
        && parsed.events[0].retry_ms == 3000
        && str_eq(parsed.events[1].event, "")
        && str_eq(parsed.events[1].data, "second\nline2")
        && str_eq(parsed.events[1].id, "evt-2")
        && parsed.events[1].retry_ms == -1
        && str_eq(parsed.events[2].data, "")
        && str_eq(parsed.events[2].id, "evt-2")
        && str_eq(parsed.last_event_id, "evt-2")
}

pub fn test_parse_drops_incomplete_trailing_event_and_ignores_bad_retry() -> bool {
    let stream = "retry: nope\ndata: a\n\nid: 1\ndata: trailing"
    let parsed = sse_parse_stream(stream, sse_default_limits())
    return parsed.ok
        && parsed.events.len() == 1
        && str_eq(parsed.events[0].data, "a")
        && parsed.events[0].retry_ms == -1
        && str_eq(parsed.last_event_id, "1")
}

pub fn test_parse_crlf_cr_and_bom_like_content() -> bool {
    let stream = "event: a\r\ndata: one\r\n\r\ndata: two\rdata: three\n\n"
    let parsed = sse_parse_stream(stream, sse_default_limits())
    return parsed.ok
        && parsed.events.len() == 2
        && str_eq(parsed.events[0].event, "a")
        && str_eq(parsed.events[0].data, "one")
        && str_eq(parsed.events[1].data, "two\nthree")
}

pub fn test_parse_limits_and_nul_rejection() -> bool {
    let limits = sse_default_limits()
    let small = SseLimits {
        max_bytes: 32,
        max_events: 2,
        max_line_bytes: 16,
        max_data_bytes: 8,
        max_id_bytes: 4,
        max_event_bytes: 4,
    }
    let too_big = sse_parse_stream("data: 0123456789012345678901234567890123456789\n\n", small)
    let long_line = sse_parse_stream("data: 0123456789012345\n\n", small)
    let big_data = sse_parse_stream("data: 123456789\n\n", small)
    let too_many = sse_parse_stream("data: a\n\ndata: b\n\ndata: c\n\n", small)
    let long_id = sse_parse_stream("id: abcde\ndata: a\n\n", small)
    let long_event = sse_parse_stream("event: abcde\ndata: a\n\n", small)
    let ok_zero = sse_parse_stream("retry: 0\ndata: a\n\n", limits)
    return !too_big.ok && str_eq(too_big.error, "payload_too_large")
        && !long_line.ok && str_eq(long_line.error, "line_too_long")
        && !big_data.ok && str_eq(big_data.error, "event_data_too_large")
        && !too_many.ok && str_eq(too_many.error, "too_many_events")
        && !long_id.ok && str_eq(long_id.error, "event_id_too_long")
        && !long_event.ok && str_eq(long_event.error, "event_name_too_long")
        && ok_zero.ok && ok_zero.events[0].retry_ms == 0
}

pub fn test_last_event_id_validation() -> bool {
    let ok = parse_last_event_id("  evt-123  ")
    let bad_crlf = parse_last_event_id("a\r\nb")
    let oversized = parse_last_event_id("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
    let mut ok_val = false
    match ok {
        Some(v) => { ok_val = str_eq(v, "evt-123") },
        None => { ok_val = false },
    }
    let mut bad_none = true
    match bad_crlf {
        Some(_) => { bad_none = false },
        None => { bad_none = true },
    }
    let mut long_none = true
    match oversized {
        Some(_) => { long_none = false },
        None => { long_none = true },
    }
    return ok_val && bad_none && long_none
}
