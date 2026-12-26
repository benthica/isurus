mod isurus_observability

#[derive(Json)]
pub struct LogEvent {
    level: str,
    service: str,
    trace_id: str,
    message: str,
    latency_ms: i64,
}

pub fn is_valid_traceparent(tp: str) -> bool {
    if str_len(tp) != 55 {
        return false
    }
    if !tp.starts_with("00-") {
        return false
    }
    let parts = str_split(tp, "-")
    if parts.len() != 4 {
        return false
    }
    let tid = parts.get(1).unwrap_or("")
    let sid = parts.get(2).unwrap_or("")
    let flg = parts.get(3).unwrap_or("")
    return str_len(tid) == 32 && str_len(sid) == 16 && str_len(flg) == 2
}

pub fn extract_trace_id(tp: str) -> opt[str] {
    if !is_valid_traceparent(tp) {
        return None
    }
    let parts = str_split(tp, "-")
    return parts.get(1)
}

pub fn redact_log_message(msg: str) -> str {
    if msg.contains("Bearer ") || msg.contains("eyJ") {
        return "[REDACTED_AUTH_PAYLOAD]"
    }
    return msg
}

pub fn latency_bucket(ms: i64) -> str
    pre ms >= 0
{
    if ms <= 5 { return "le_5ms" }
    if ms <= 25 { return "le_25ms" }
    if ms <= 100 { return "le_100ms" }
    if ms <= 500 { return "le_500ms" }
    return "gt_500ms"
}

pub fn test_w3c_traceparent_validation() {
    let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    assert(is_valid_traceparent(valid))
    assert_str_eq(extract_trace_id(valid).unwrap_or(""), "4bf92f3577b34da6a3ce929d0e0e4736")
    assert(!is_valid_traceparent("01-short-01"))
    assert(extract_trace_id("invalid").is_none())
}

pub fn test_pii_redaction_and_buckets() {
    assert_str_eq(redact_log_message("Bearer secret.jwt.tok"), "[REDACTED_AUTH_PAYLOAD]")
    assert_str_eq(redact_log_message("token=eyJhbGciOiJIUzI1NiJ9"), "[REDACTED_AUTH_PAYLOAD]")
    assert_str_eq(redact_log_message("order created"), "order created")
    assert_str_eq(latency_bucket(2), "le_5ms")
    assert_str_eq(latency_bucket(15), "le_25ms")
    assert_str_eq(latency_bucket(80), "le_100ms")
    assert_str_eq(latency_bucket(250), "le_500ms")
    assert_str_eq(latency_bucket(900), "gt_500ms")
}

pub fn test_structured_log_json() {
    let ev = LogEvent {
        level: "INFO",
        service: "gateway",
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736",
        message: redact_log_message("request ok"),
        latency_ms: 4,
    }
    let j = LogEvent_to_json(ev)
    assert(j.contains("\"level\":\"INFO\""))
    assert(j.contains("\"service\":\"gateway\""))
}
