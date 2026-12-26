mod otel_exporter

// Single OTLP key-value string attribute.
pub struct OtlpAttr {
    key: str,
    value: str,
}

// Single OTLP span event with nanosecond timestamp and string attributes.
pub struct OtlpEvent {
    name: str,
    time_unix_nano: i64,
    attributes: vec[OtlpAttr],
}

// OTLP/HTTP JSON span representation matching OpenTelemetry Trace proto JSON mapping.
pub struct OtlpSpan {
    trace_id: str,
    span_id: str,
    parent_span_id: str,
    name: str,
    kind: i64,
    start_time_unix_nano: i64,
    end_time_unix_nano: i64,
    status_code: i64,
    status_message: str,
    attributes: vec[OtlpAttr],
}

// Configuration for a bounded OTLP/HTTP JSON batch exporter.
pub struct BatchConfig {
    service_name: str,
    scope_name: str,
    endpoint: str,
    max_batch_size: i64,
}

// Bounded in-memory span batch with drop-on-full accounting.
pub struct SpanBatch {
    config: BatchConfig,
    spans: vec[OtlpSpan],
    dropped_count: i64,
}

// Result of enqueueing a span into a SpanBatch.
pub struct EnqueueResult {
    ok: bool,
    batch: SpanBatch,
    dropped: bool,
    err: str,
}

// Result of exporting a SpanBatch over OTLP/HTTP JSON.
pub struct ExportResult {
    ok: bool,
    exported_count: i64,
    dropped_count: i64,
    response: str,
    err: str,
}

fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

fn is_lower_hex(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n <= 0 {
        return false
    }
    let hex_chars = "0123456789abcdef"
    let mut i = 0
    while i < n {
        if !str_contains(hex_chars, str_slice(s, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

fn is_all_zero_hex(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n <= 0 {
        return false
    }
    let mut i = 0
    while i < n {
        if !str_eq(str_slice(s, i, i + 1), "0") {
            return false
        }
        i = i + 1
    }
    return true
}

// Validates a W3C/OTLP trace ID (32 lowercase hex chars, not all zero).
pub fn is_valid_trace_id_hex(trace_id: str) -> bool
    uses []
{
    return str_len(trace_id) == 32 && is_lower_hex(trace_id) && !is_all_zero_hex(trace_id)
}

// Validates a W3C/OTLP span ID (16 lowercase hex chars, not all zero).
pub fn is_valid_span_id_hex(span_id: str) -> bool
    uses []
{
    return str_len(span_id) == 16 && is_lower_hex(span_id) && !is_all_zero_hex(span_id)
}

// Validates an OTLP/HTTP collector endpoint URL (http:// or https://, CRLF-free).
pub fn is_valid_endpoint(url: str) -> bool
    uses []
{
    if str_len(url) <= 0 || has_crlf(url) {
        return false
    }
    return str_starts_with(url, "http://") || str_starts_with(url, "https://")
}

// Builds a default exporter BatchConfig.
pub fn default_config(service_name: str, endpoint: str, max_batch_size: i64) -> BatchConfig
    uses []
{
    return BatchConfig {
        service_name: service_name,
        scope_name: "isurus.otel_exporter",
        endpoint: endpoint,
        max_batch_size: max_batch_size,
    }
}

// Creates a new empty bounded SpanBatch.
pub fn new_batch(config: BatchConfig) -> SpanBatch
    uses []
{
    let empty_spans: vec[OtlpSpan] = []
    return SpanBatch {
        config: config,
        spans: empty_spans,
        dropped_count: 0,
    }
}

// Constructs an OtlpSpan with an empty attribute list.
pub fn make_span(
    trace_id: str,
    span_id: str,
    parent_span_id: str,
    name: str,
    kind: i64,
    start_time_unix_nano: i64,
    end_time_unix_nano: i64,
    status_code: i64,
    status_message: str
) -> OtlpSpan
    uses []
{
    let attrs: vec[OtlpAttr] = []
    return OtlpSpan {
        trace_id: trace_id,
        span_id: span_id,
        parent_span_id: parent_span_id,
        name: name,
        kind: kind,
        start_time_unix_nano: start_time_unix_nano,
        end_time_unix_nano: end_time_unix_nano,
        status_code: status_code,
        status_message: status_message,
        attributes: attrs,
    }
}

// Returns a copy of `span` with an additional string attribute appended.
pub fn with_attr(span: OtlpSpan, key: str, value: str) -> OtlpSpan
    uses []
{
    let mut attrs = span.attributes
    attrs.push(OtlpAttr { key: key, value: value })
    return OtlpSpan {
        trace_id: span.trace_id,
        span_id: span.span_id,
        parent_span_id: span.parent_span_id,
        name: span.name,
        kind: span.kind,
        start_time_unix_nano: span.start_time_unix_nano,
        end_time_unix_nano: span.end_time_unix_nano,
        status_code: span.status_code,
        status_message: span.status_message,
        attributes: attrs,
    }
}

// Enqueues `span` into `batch` using bounded drop-on-full semantics.
// Rejects invalid trace/span IDs, empty span names, or inverted timestamps.
// When `spans.len() >= max_batch_size`, drops the span and increments `dropped_count`.
pub fn enqueue_span(batch: SpanBatch, span: OtlpSpan) -> EnqueueResult
    uses []
{
    if !is_valid_trace_id_hex(span.trace_id) {
        return EnqueueResult {
            ok: false,
            batch: batch,
            dropped: false,
            err: "invalid_trace_id",
        }
    }
    if !is_valid_span_id_hex(span.span_id) {
        return EnqueueResult {
            ok: false,
            batch: batch,
            dropped: false,
            err: "invalid_span_id",
        }
    }
    if str_len(span.parent_span_id) > 0 && !is_valid_span_id_hex(span.parent_span_id) {
        return EnqueueResult {
            ok: false,
            batch: batch,
            dropped: false,
            err: "invalid_parent_span_id",
        }
    }
    if str_len(span.name) <= 0 {
        return EnqueueResult {
            ok: false,
            batch: batch,
            dropped: false,
            err: "empty_span_name",
        }
    }
    if span.end_time_unix_nano < span.start_time_unix_nano {
        return EnqueueResult {
            ok: false,
            batch: batch,
            dropped: false,
            err: "invalid_time_range",
        }
    }
    if batch.config.max_batch_size <= 0 || batch.spans.len() >= batch.config.max_batch_size {
        let next = SpanBatch {
            config: batch.config,
            spans: batch.spans,
            dropped_count: batch.dropped_count + 1,
        }
        return EnqueueResult {
            ok: false,
            batch: next,
            dropped: true,
            err: "batch_full",
        }
    }

    let mut spans = batch.spans
    spans.push(span)
    let next = SpanBatch {
        config: batch.config,
        spans: spans,
        dropped_count: batch.dropped_count,
    }
    return EnqueueResult {
        ok: true,
        batch: next,
        dropped: false,
        err: "",
    }
}

// Clears queued spans after an export while preserving config and dropped_count.
pub fn drain_batch(batch: SpanBatch) -> SpanBatch
    uses []
{
    let empty_spans: vec[OtlpSpan] = []
    return SpanBatch {
        config: batch.config,
        spans: empty_spans,
        dropped_count: batch.dropped_count,
    }
}

// Encodes a single OtlpAttr as OTLP JSON.
pub fn encode_attr_json(attr: OtlpAttr) -> str
    uses []
{
    let k = json_quote(attr.key)
    let v = json_quote(attr.value)
    return str_concat(
        str_concat(str_concat("{\"key\":", k), ",\"value\":{\"stringValue\":"),
        str_concat(v, "}}")
    )
}

// Encodes an integer attribute as OTLP ProtoJSON (`intValue` encoded as string).
pub fn encode_int_attr_json(key: str, value: i64) -> str
    uses []
{
    let k = json_quote(key)
    let v = json_quote(i64_to_str(value))
    return str_concat(
        str_concat(str_concat("{\"key\":", k), ",\"value\":{\"intValue\":"),
        str_concat(v, "}}")
    )
}

// Encodes a boolean attribute as OTLP ProtoJSON (`boolValue`).
pub fn encode_bool_attr_json(key: str, value: bool) -> str
    uses []
{
    let k = json_quote(key)
    let mut v = "false"
    if value {
        v = "true"
    }
    return str_concat(
        str_concat(str_concat("{\"key\":", k), ",\"value\":{\"boolValue\":"),
        str_concat(v, "}}")
    )
}

// Encodes a single OtlpEvent as OTLP JSON.
pub fn encode_event_json(event: OtlpEvent) -> str
    uses []
{
    let mut out = str_concat("{\"timeUnixNano\":", json_quote(i64_to_str(event.time_unix_nano)))
    out = str_concat(out, str_concat(",\"name\":", json_quote(event.name)))
    out = str_concat(out, ",\"attributes\":[")
    let mut i = 0
    while i < event.attributes.len() {
        if i > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, encode_attr_json(event.attributes[i]))
        i = i + 1
    }
    out = str_concat(out, "]}")
    return out
}

// Encodes a single OtlpSpan as OTLP JSON.
pub fn encode_span_json(span: OtlpSpan) -> str
    uses []
{
    let mut out = str_concat("{\"traceId\":", json_quote(span.trace_id))
    out = str_concat(out, str_concat(",\"spanId\":", json_quote(span.span_id)))
    if str_len(span.parent_span_id) > 0 {
        out = str_concat(out, str_concat(",\"parentSpanId\":", json_quote(span.parent_span_id)))
    }
    out = str_concat(out, str_concat(",\"name\":", json_quote(span.name)))
    out = str_concat(out, str_concat(",\"kind\":", i64_to_str(span.kind)))
    out = str_concat(out, str_concat(",\"startTimeUnixNano\":", json_quote(i64_to_str(span.start_time_unix_nano))))
    out = str_concat(out, str_concat(",\"endTimeUnixNano\":", json_quote(i64_to_str(span.end_time_unix_nano))))
    out = str_concat(out, ",\"attributes\":[")
    let mut i = 0
    while i < span.attributes.len() {
        if i > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, encode_attr_json(span.attributes[i]))
        i = i + 1
    }
    out = str_concat(out, "]")
    out = str_concat(out, str_concat(",\"status\":{\"code\":", i64_to_str(span.status_code)))
    if str_len(span.status_message) > 0 {
        out = str_concat(out, str_concat(",\"message\":", json_quote(span.status_message)))
    }
    out = str_concat(out, "}}")
    return out
}

// Encodes an entire SpanBatch as an OTLP/HTTP JSON ExportTraceServiceRequest payload.
pub fn encode_otlp_payload(batch: SpanBatch) -> str
    uses []
{
    let mut out = "{\"resourceSpans\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":"
    out = str_concat(out, json_quote(batch.config.service_name))
    out = str_concat(out, "}}]},\"scopeSpans\":[{\"scope\":{\"name\":")
    out = str_concat(out, json_quote(batch.config.scope_name))
    out = str_concat(out, "},\"spans\":[")
    let mut i = 0
    while i < batch.spans.len() {
        if i > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, encode_span_json(batch.spans[i]))
        i = i + 1
    }
    out = str_concat(out, "]}]}]}")
    return out
}

// Formats a raw HTTP/1.1 POST request carrying an OTLP/HTTP JSON payload.
// Returns "" if host or path contains CR/LF or is empty.
pub fn encode_otlp_http_request(host: str, path: str, payload: str) -> str
    uses []
{
    if str_len(host) <= 0 || str_len(path) <= 0 || has_crlf(host) || has_crlf(path) {
        return ""
    }
    if !str_starts_with(path, "/") {
        return ""
    }
    let mut req = str_concat(str_concat("POST ", path), " HTTP/1.1\r\n")
    req = str_concat(req, str_concat(str_concat("Host: ", host), "\r\n"))
    req = str_concat(req, "Content-Type: application/json\r\n")
    req = str_concat(req, str_concat(str_concat("Content-Length: ", i64_to_str(str_len(payload))), "\r\n"))
    req = str_concat(req, "Connection: close\r\n\r\n")
    req = str_concat(req, payload)
    return req
}

// Live OTLP/HTTP JSON batch exporter using Net.Http capability.
// Empty batches short-circuit cleanly without network I/O.
pub fn export_batch_http(batch: SpanBatch) -> ExportResult
    uses [Net.Http]
{
    if !is_valid_endpoint(batch.config.endpoint) {
        return ExportResult {
            ok: false,
            exported_count: 0,
            dropped_count: batch.dropped_count,
            response: "",
            err: "invalid_endpoint",
        }
    }
    let count = batch.spans.len()
    if count == 0 {
        return ExportResult {
            ok: true,
            exported_count: 0,
            dropped_count: batch.dropped_count,
            response: "",
            err: "",
        }
    }
    let payload = encode_otlp_payload(batch)
    let res = http_post(batch.config.endpoint, payload)
    match res {
        Ok(body) => {
            return ExportResult {
                ok: true,
                exported_count: count,
                dropped_count: batch.dropped_count,
                response: body,
                err: "",
            }
        },
        Err(msg) => {
            return ExportResult {
                ok: false,
                exported_count: 0,
                dropped_count: batch.dropped_count,
                response: "",
                err: msg,
            }
        },
    }
}
