# otel_trace

Zero-capability (`allow = []`) pure W3C Trace Context (`traceparent` and `tracestate`) parser, validator, formatter, and span ID helper package for Isurus.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in this package are **pure** (`uses []`) and require zero capabilities.

## API

- Types:
  - `TraceContext { version, trace_id, span_id, trace_flags }`
  - `TraceParseResult { ok, ctx, header, err }`
  - `TracestateEntryResult { ok, key, value, err }`
- `traceparent` parsing & validation:
  - `parse_traceparent(header)` — strict `00-<32hex>-<16hex>-<2hex>` parser; rejects CRLF, wrong length, invalid delimiters, invalid/non-`00` version (including `ff`), uppercase hex, non-hex characters, all-zero `trace_id`, and all-zero `span_id`.
  - `is_lower_hex(s)`, `is_all_zero_hex(s)`, `has_crlf(s)`
  - `is_valid_version(version)`, `is_valid_trace_id(trace_id)`, `is_valid_span_id(span_id)`, `is_valid_trace_flags(flags)`
  - `is_sampled_flags(flags)`, `is_sampled(ctx)`, `with_sampled(ctx, sampled)`
- Formatting & child-span helpers:
  - `empty_trace_context()`
  - `format_traceparent(ctx)`, `format_traceparent_parts(trace_id, span_id, trace_flags)`
  - `child_span(parent, new_span_id)`, `next_child_traceparent(parent_header, new_span_id)`
  - `derive_child_span_id(parent_span_id, seed)` (deterministic pure helper, not CSPRNG)
- `tracestate` validation & formatting:
  - `is_valid_tracestate_key(key)` (simple and `tenant@system` multi-tenant keys, max 256 chars)
  - `is_valid_tracestate_value(val)` (printable ASCII `0x20..0x7E` excluding `,`/`=`, no trailing space, max 256 chars)
  - `parse_tracestate_entry(entry)`, `format_tracestate_entry(key, val)`
  - `validate_tracestate(header)` (CRLF-safe, max 32 entries, rejects duplicate keys)

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```
