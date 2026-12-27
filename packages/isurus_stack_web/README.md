# `isurus_stack_web`

Pure Isurus (`.isr`) zero-capability web framework primitives.

## Features

- **Typed HTTP & RFC 9457 Models (`#[derive(Json)]`)**:
  - `HttpRequest` (`method`, `path`, `query`, `headers`, `body`)
  - `HttpResponse` (`status`, `content_type`, `body`, `headers`)
  - `ProblemDetails` (RFC 9457 `type_uri`, `title`, `status`, `detail`, `instance`)
  - `TokenBucketState` and `RateLimitDecision`
- **Route Pattern Matching & Safety**:
  - Path-traversal-safe `match_route`, `route_param`, and `match_request` (e.g. `/v1/items/:id`)
  - Raw HTTP/1.1 request parsing (`parse_request`, `extract_http_body`)
- **Status-Code Response Builders**:
  - `ok_json`, `created_json` (`application/json; charset=utf-8`)
  - `bad_request` (400), `unauthorized` (401), `not_found` (404), `method_not_allowed` (405), `too_many_requests` (429 with `Retry-After` header) using RFC 9457 `application/problem+json`
- **Formally Verified Token-Bucket Rate Limiting**:
  - `bucket_new`, `bucket_refill_tokens`, `bucket_retry_after_sec`, and `rate_limit_decide` with `pre`/`post` contracts verified by `isurus prove`
- **Built-in Unit Tests**:
  - `test_route_matching_and_params`
  - `test_request_parsing_and_safety`
  - `test_json_derive_roundtrip`
  - `test_status_builders_and_rfc9457`
  - `test_rate_limit_token_bucket`
  - `test_demo_router_end_to_end`

## Usage

```bash
isurus check packages/isurus_stack_web/src/lib.isr
isurus prove packages/isurus_stack_web/src/lib.isr
isurus test packages/isurus_stack_web/src/lib.isr
```

## API

See package source (`lib.isr` / `src/lib.isr`) for exported functions and types.

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
