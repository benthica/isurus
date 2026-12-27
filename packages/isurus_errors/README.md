# isurus_errors

Zero-capability structured error handling for Isurus (strict ISO C99 backend, no heap-leak risk, pure functional API).

## Types

- `ErrorKind`: `NotFound`, `InvalidInput`, `Unauthorized`, `Forbidden`, `Timeout`, `Conflict`, `RateLimited`, `Unavailable`, `Internal`
- `AppError`: `kind`, `code`, `message`, `context_chain`, `trace`, `retryable`

## Functions

- Constructors: `err_new`, `err_not_found`, `err_invalid`, `err_unauthorized`, `err_forbidden`, `err_timeout`, `err_conflict`, `err_rate_limited`, `err_unavailable`, `err_internal`
- Wrapping: `with_context(err, msg)`, `with_trace(err, trace)`
- Classification: `error_kind_name(kind)`, `error_kind_retryable(kind)`, `http_status(err)`, `is_retryable(err)`
- Rendering: `format_chain(err)`, `to_json(err)` (with full JSON string escaping via `json_escape`)

## Verification

```sh
isurus check --manifest packages/isurus_errors/isurus.toml
isurus test --manifest packages/isurus_errors/isurus.toml
```

## API

See package source (`lib.isr` / `src/lib.isr`) for exported functions and types.

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
