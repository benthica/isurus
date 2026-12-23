# security_gateway_kit

Zero-capability (`allow = []`) pure integration package composing the 4 Phase E security packages plus `http_problem`:

- `cors_policy` — Fail-closed CORS origin, method, header, and preflight (`OPTIONS`) validation
- `csp_headers` — Strict CSP (optional validated nonce), HSTS, and standard browser security response headers
- `webhook_sig` — Strict `t=<unix_sec>,v1=<hex>` parsing, overflow-safe replay window, and constant-time digest verification (`ct_eq`)
- `idempotency_store` — Immutable idempotency state machine (`Execute` / `Replay` / `Conflict` / `InFlight` / `Invalid`)
- `http_problem` — RFC 9457 (`application/problem+json`) structured error JSON and HTTP/1.1 response formatting

## Pipeline

`guard_webhook_request(req, cfg, store)` runs a pure fail-closed webhook/browser security gate:

1. **CORS check** — `OPTIONS` delegates to `guard_preflight` (`204 No Content` with CORS + security headers or `403` `problem+json`). Non-preflight requests validate origin and method via `validate_request` (`403` on failure).
2. **Webhook signature & replay check** — `verify_webhook_signature` validates payload size, `t=<unix_sec>,v1=<hex>` format, replay/future-skew window, and constant-time hex digest (`401` on signature/timestamp rejection, `400` on malformed header/policy).
3. **Strict CSP/HSTS response headers** — `build_response_security_headers` validates CSP (including optional script nonce), HSTS (`preload` invariants), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and strict `Permissions-Policy` before mutating idempotency state (`500` on invalid config).
4. **Idempotency gate** — `begin_request` returns `Execute` (allowed, `200`, key claimed `InFlight`), `Replay` (allowed, cached status/body + security headers), `Conflict` / `InFlight` (`409` `problem+json`), or `Invalid` (`503` on `store_full`, `400` otherwise).
5. **Lifecycle helpers** — `complete_webhook_request` and `abort_webhook_request` transition `InFlight` keys cleanly.

## Dependencies & Layout

`isurus.toml` uses relative paths matching `/tmp/isurus_320/examples/security_gateway_kit/`:

```toml
[dependencies]
cors_policy = "../../packages/cors_policy/lib.isr"
csp_headers = "../../packages/csp_headers/lib.isr"
webhook_sig = "../../packages/webhook_sig/lib.isr"
idempotency_store = "../../packages/idempotency_store/lib.isr"
http_problem = "../../packages/http_problem/lib.isr"
```

When verifying outside `/tmp/isurus_320/examples/`, mirror the layout with a symlinked `packages` directory (e.g., `<scratch>/packages -> /tmp/isurus_320/packages` and `<scratch>/examples/security_gateway_kit/`).

## Verification

```sh
/tmp/isurus_320/target/release/isurus lock
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```
