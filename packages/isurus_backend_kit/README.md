# isurus_backend_kit

Production backend starter kit for Isurus (`v3.5.0+`), combining:

- **Lifecycle & Graceful Shutdown (`src/lifecycle.isr`)**: `STARTING -> READY -> DRAINING -> STOPPED` state machine with in-flight request tracking, overload backpressure (`429`), and drain rejection (`503`).
- **Database Pool, SQLi Guard & Migrations (`src/db.isr`)**: Bounded connection checkout/release pool, fail-closed parameterized SQL guard, and idempotent BLAKE2b hash-chained migration ledger.
- **Observability (`src/observability.isr`)**: Structured JSONL access logging with automatic credential redaction, W3C-style trace IDs, `/healthz` + `/readyz` JSON probes, and Prometheus `/metrics` exposition.
- **HTTP/1.1 Router (`src/router.isr`)**: Security headers (`HSTS`, `nosniff`, `DENY`, `CSP`), RFC 9457 `application/problem+json` errors, and strict `[policy]` capability isolation.

## Verification

```bash
isurus check packages/isurus_backend_kit/src/main.isr
isurus test packages/isurus_backend_kit/src/main.isr
isurus audit --sarif packages/isurus_backend_kit/src/main.isr
isurus run packages/isurus_backend_kit/src/main.isr
```
