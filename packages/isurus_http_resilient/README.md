# isurus_http_resilient

Pure zero-capability Isurus library for resilient HTTP client policies:
- Exponential backoff with bounded cap (`pre`/`post` contracts)
- Circuit breaker state machine (`Closed` -> `Open` -> `HalfOpen`)
- Retryable HTTP status classifier (`429`, `502`, `503`, `504`)
- Idempotency key & CRLF-safe header validation

## API

See package source (`lib.isr` / `src/lib.isr`) for exported functions and types.

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
