# otel_exporter

Live OTLP/HTTP JSON span exporter (`uses [Net.Http]`) with bounded batching and drop-on-full semantics, matching `packages/otel_trace/` conventions.

## API

- Types:
  - `OtlpAttr { key, value }`, `OtlpEvent { name, time_unix_nano, attributes }`
  - `OtlpSpan { trace_id, span_id, parent_span_id, name, kind, start_time_unix_nano, end_time_unix_nano, status_code, status_message, attributes }`
  - `BatchConfig { service_name, scope_name, endpoint, max_batch_size }`
  - `SpanBatch { config, spans, dropped_count }`
  - `EnqueueResult { ok, batch, dropped, err }`
  - `ExportResult { ok, exported_count, dropped_count, response, err }`
- Validation & construction (`uses []`):
  - `is_valid_trace_id_hex(trace_id)`, `is_valid_span_id_hex(span_id)`, `is_valid_endpoint(url)`
  - `default_config(service_name, endpoint, max_batch_size)`, `new_batch(config)`
  - `make_span(...)`, `with_attr(span, key, value)`
- Bounded batching (`uses []`):
  - `enqueue_span(batch, span)` — validates span IDs/name/timestamps; drops incoming span and increments `dropped_count` when `spans.len() >= max_batch_size`.
  - `drain_batch(batch)` — clears queued spans while preserving `config` and `dropped_count`.
- OTLP/HTTP JSON encoding (`uses []`):
  - `encode_attr_json(attr)`, `encode_int_attr_json(key, value)`, `encode_bool_attr_json(key, value)`
  - `encode_event_json(event)`, `encode_span_json(span)`, `encode_otlp_payload(batch)`
  - `encode_otlp_http_request(host, path, payload)` — CRLF-safe HTTP/1.1 `POST` formatter.
- Live export (`uses [Net.Http]`):
  - `export_batch_http(batch)` — validates endpoint, short-circuits empty batches, and posts the encoded OTLP/HTTP JSON payload via `http_post`.

## Verification

```sh
isurus check
isurus audit
isurus test
```

## Capabilities

Requires `Net.Http` (`allow = ["Net.Http"]`) for live OTLP HTTP export; batching and JSON payload builders are pure.
