# api_gateway_kit

Zero-capability (`allow = []`) pure integration package composing the Phase A + B packages from `/tmp/isurus_320/packages/`:

- `otel_trace` — W3C `traceparent` parsing and deterministic child span derivation
- `auth_claims` — JWT claims validation (`alg`, `iss`, `aud`, `exp`, `nbf`) and RBAC role/scope matching
- `rate_limit` — Integer-safe token-bucket rate limiter and `Retry-After` / `RateLimit-*` header formatting
- `redis_cache` — Safe delimiter-checked Redis cache/rate-limit key builders and cache-aside decisions
- `db_tx` — Transaction state machine (`tx_new`, `begin`) emitting guarded SQL
- `http_problem` — RFC 9457 (`application/problem+json`) structured error JSON and HTTP/1.1 response formatting

## Pipeline

`guard_request(req, cfg, bucket)` executes a pure request-guard pipeline:

1. Parse & validate `traceparent`, derive a child `traceparent` preserving `trace_id` (400 on failure).
2. Validate JWT claims against `ClaimPolicy` (401 on failure).
3. Enforce required RBAC role and scope (403 on failure).
4. Consume from `TokenBucket` (429 on exhaustion or clock regression).
5. Build safe `namespace:entity:id` cache key and `namespace:rl:api:sub` rate-limit key (400 on delimiter/whitespace injection).

`guard_and_begin_tx(req, cfg, bucket)` extends the pipeline to initiate a guarded `db_tx` transaction (`BEGIN`) only when all request-guard checks pass.

## Verification

```sh
/tmp/isurus_320/target/release/isurus lock
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```
