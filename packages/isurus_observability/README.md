# isurus_observability

Pure zero-capability Isurus observability library:
- W3C `traceparent` parser/validator (`00-<32hex>-<16hex>-<2hex>`)
- Structured JSON log record (`LogEvent`) with Bearer/JWT redaction
- Latency histogram bucket classifier (`le_5ms` .. `gt_500ms`)

## API

See package source (`lib.isr` / `src/lib.isr`) for exported functions and types.

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
