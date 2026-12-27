# isurus_otel_otlp

OpenTelemetry OTLP/HTTP JSON traces, metrics, and logs encoder with W3C Trace Context (`traceparent` / `tracestate`), W3C Baggage, and head-based sampling in pure Isurus.

## API

- W3C Trace Context & Baggage: `parse_traceparent`, `format_traceparent`, `parse_tracestate`, `parse_baggage`
- Sampling: `should_sample`, `SamplerConfig`
- OTLP JSON Encoders: traces, metrics, and logs payload builders with strict JSON escaping
- Batching: `BatchExporterConfig` and batch partitioning helpers

## Capabilities

None (`allow = []`). Pure deterministic OTLP serialization and W3C context propagation.
