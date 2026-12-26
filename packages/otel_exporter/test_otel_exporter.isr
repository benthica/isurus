mod test_otel_exporter

import lib

fn sample_span(span_id: str, name: str, start_ns: i64, end_ns: i64) -> OtlpSpan {
    return make_span(
        "4bf92f3577b34da6a3ce929d0e0e4736",
        span_id,
        "00f067aa0ba902b7",
        name,
        2,
        start_ns,
        end_ns,
        1,
        ""
    )
}

pub fn test_bounded_batch_drop_on_full() -> bool {
    let cfg = default_config("api-svc", "http://127.0.0.1:4318/v1/traces", 2)
    let b0 = new_batch(cfg)
    let r1 = enqueue_span(b0, sample_span("1111111111111111", "op1", 100, 200))
    let r2 = enqueue_span(r1.batch, sample_span("2222222222222222", "op2", 200, 300))
    let r3 = enqueue_span(r2.batch, sample_span("3333333333333333", "op3", 300, 400))
    let r4 = enqueue_span(r3.batch, sample_span("4444444444444444", "op4", 400, 500))
    return r1.ok && !r1.dropped
        && r2.ok && !r2.dropped
        && !r3.ok && r3.dropped && str_eq(r3.err, "batch_full")
        && !r4.ok && r4.dropped && str_eq(r4.err, "batch_full")
        && r4.batch.spans.len() == 2
        && r4.batch.dropped_count == 2
}

pub fn test_reject_invalid_span_fields() -> bool {
    let cfg = default_config("api-svc", "http://127.0.0.1:4318/v1/traces", 4)
    let b0 = new_batch(cfg)
    let bad_trace = enqueue_span(b0, make_span("00000000000000000000000000000000", "1111111111111111", "", "op", 1, 10, 20, 0, ""))
    let bad_span = enqueue_span(b0, make_span("4bf92f3577b34da6a3ce929d0e0e4736", "0000000000000000", "", "op", 1, 10, 20, 0, ""))
    let bad_parent = enqueue_span(b0, make_span("4bf92f3577b34da6a3ce929d0e0e4736", "1111111111111111", "BAD", "op", 1, 10, 20, 0, ""))
    let empty_name = enqueue_span(b0, make_span("4bf92f3577b34da6a3ce929d0e0e4736", "1111111111111111", "", "", 1, 10, 20, 0, ""))
    let bad_time = enqueue_span(b0, make_span("4bf92f3577b34da6a3ce929d0e0e4736", "1111111111111111", "", "op", 1, 50, 10, 0, ""))
    return !bad_trace.ok && !bad_trace.dropped && str_eq(bad_trace.err, "invalid_trace_id")
        && !bad_span.ok && str_eq(bad_span.err, "invalid_span_id")
        && !bad_parent.ok && str_eq(bad_parent.err, "invalid_parent_span_id")
        && !empty_name.ok && str_eq(empty_name.err, "empty_span_name")
        && !bad_time.ok && str_eq(bad_time.err, "invalid_time_range")
}

pub fn test_encode_otlp_payload_and_escaping() -> bool {
    let cfg = default_config("pay\"svc", "http://127.0.0.1:4318/v1/traces", 4)
    let b0 = new_batch(cfg)
    let s1 = with_attr(
        with_attr(sample_span("1111111111111111", "GET /items", 1000, 2500), "http.method", "GET"),
        "note",
        "a\"b\nc"
    )
    let r1 = enqueue_span(b0, s1)
    let payload = encode_otlp_payload(r1.batch)
    return r1.ok
        && str_contains(payload, "\"resourceSpans\":[")
        && str_contains(payload, "\"scopeSpans\":[")
        && str_contains(payload, "\"service.name\"")
        && str_contains(payload, "\"pay\\\"svc\"")
        && str_contains(payload, "\"traceId\":\"4bf92f3577b34da6a3ce929d0e0e4736\"")
        && str_contains(payload, "\"spanId\":\"1111111111111111\"")
        && str_contains(payload, "\"parentSpanId\":\"00f067aa0ba902b7\"")
        && str_contains(payload, "\"startTimeUnixNano\":\"1000\"")
        && str_contains(payload, "\"endTimeUnixNano\":\"2500\"")
        && str_contains(payload, "\"http.method\"")
        && str_contains(payload, "\"a\\\"b\\nc\"")
}

pub fn test_drain_preserves_dropped_count() -> bool {
    let cfg = default_config("svc", "http://127.0.0.1:4318/v1/traces", 1)
    let b0 = new_batch(cfg)
    let r1 = enqueue_span(b0, sample_span("1111111111111111", "op1", 10, 20))
    let r2 = enqueue_span(r1.batch, sample_span("2222222222222222", "op2", 20, 30))
    let drained = drain_batch(r2.batch)
    return drained.spans.len() == 0 && drained.dropped_count == 1
}

pub fn test_http_request_format_and_crlf_guard() -> bool {
    let req = encode_otlp_http_request("127.0.0.1:4318", "/v1/traces", "{}")
    let bad_host = encode_otlp_http_request("127.0.0.1\r\nEvil: 1", "/v1/traces", "{}")
    let bad_path = encode_otlp_http_request("127.0.0.1:4318", "v1/traces", "{}")
    return str_starts_with(req, "POST /v1/traces HTTP/1.1\r\n")
        && str_contains(req, "Content-Type: application/json\r\n")
        && str_contains(req, "Content-Length: 2\r\n")
        && str_ends_with(req, "\r\n\r\n{}")
        && str_eq(bad_host, "")
        && str_eq(bad_path, "")
}

pub fn test_export_empty_and_invalid_endpoint() -> bool
    uses [Net.Http]
{
    let empty_ok = export_batch_http(new_batch(default_config("svc", "http://127.0.0.1:4318/v1/traces", 4)))
    let bad_ep = export_batch_http(new_batch(default_config("svc", "ftp://bad/v1/traces", 4)))
    let crlf_ep = export_batch_http(new_batch(default_config("svc", "http://127.0.0.1\r\n/v1/traces", 4)))
    return empty_ok.ok && empty_ok.exported_count == 0
        && !bad_ep.ok && str_eq(bad_ep.err, "invalid_endpoint")
        && !crlf_ep.ok && str_eq(crlf_ep.err, "invalid_endpoint")
}

pub fn test_encode_typed_attrs() -> bool {
    let int_attr = encode_int_attr_json("http.status_code", 200)
    let neg_attr = encode_int_attr_json("offset", -42)
    let true_attr = encode_bool_attr_json("error", true)
    let false_attr = encode_bool_attr_json("cached", false)
    return str_eq(int_attr, "{\"key\":\"http.status_code\",\"value\":{\"intValue\":\"200\"}}")
        && str_eq(neg_attr, "{\"key\":\"offset\",\"value\":{\"intValue\":\"-42\"}}")
        && str_eq(true_attr, "{\"key\":\"error\",\"value\":{\"boolValue\":true}}")
        && str_eq(false_attr, "{\"key\":\"cached\",\"value\":{\"boolValue\":false}}")
}

pub fn test_encode_event_json() -> bool {
    let mut attrs: vec[OtlpAttr] = []
    attrs.push(OtlpAttr { key: "exception.type", value: "timeout" })
    attrs.push(OtlpAttr { key: "detail", value: "a\"b" })
    let ev = OtlpEvent {
        name: "exception",
        time_unix_nano: 123456789,
        attributes: attrs,
    }
    let encoded = encode_event_json(ev)
    let empty_attrs: vec[OtlpAttr] = []
    let empty_ev = OtlpEvent {
        name: "retry",
        time_unix_nano: 999,
        attributes: empty_attrs,
    }
    let empty_encoded = encode_event_json(empty_ev)
    return str_contains(encoded, "\"timeUnixNano\":\"123456789\"")
        && str_contains(encoded, "\"name\":\"exception\"")
        && str_contains(encoded, "{\"key\":\"exception.type\",\"value\":{\"stringValue\":\"timeout\"}}")
        && str_contains(encoded, "{\"key\":\"detail\",\"value\":{\"stringValue\":\"a\\\"b\"}}")
        && str_eq(empty_encoded, "{\"timeUnixNano\":\"999\",\"name\":\"retry\",\"attributes\":[]}")
}
