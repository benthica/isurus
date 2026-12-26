# isurus-ledgerd — FinTech Double-Entry Ledger & Webhook Engine

Turnkey Product 3 for `benthica/isurus` Wave 8 (#73). Strict ISO C99, zero external dependencies, no `-lm`.

## Architecture

Composes existing `runtime/` headers directly:
- `runtime/isurus_ledger.h`: Fixed-point minor-unit arithmetic, banker's rounding (`ROUND_HALF_EVEN`) fee splits, immutable double-entry journal postings, idempotency deduplication, overdraft guard, and trial-balance replay verification (`Assets + Expenses == Liabilities + Equity + Revenue`).
- `runtime/isurus_dlock_lease.h`: Thread-safe distributed lock manager with canonical account-order locking and strictly monotonic storage-side fencing tokens to prevent split-brain double-spend.
- `runtime/isurus_saga_outbox.h`: Transactional outbox event emission, lease claiming, retry backoff, and published state tracking.
- `runtime/isurus_webhook_sec.h`: Stripe-style HMAC-SHA256 webhook signing (`t=<unix_ts>,v1=<hex>`), constant-time verification, and strict SSRF URL validation blocking private RFC1918 ranges, loopback, link-local, cloud metadata (`169.254.169.254`), IPv4-mapped IPv6, and non-HTTPS schemes.
- `runtime/isurus_json_schema_patch.h`: RFC 9457 Problem Details (`application/problem+json`) error payloads.

## Files

- `ledgerd_core.h` — Header-only core library (`static inline`), HTTP router, and RFC 9457 problem serializer.
- `main.c` — Runnable CLI/HTTP/1.1 daemon (`--self-test`, `--port <N>`).
- `test_ledgerd.c` — Standalone test suite (account rules, banker's rounding, idempotency, overdraft, fencing split-brain, SSRF, HMAC-SHA256, multi-threaded transfers, trial-balance corruption detection, RFC 9457 HTTP responses).

## Build & Run

```sh
# Build and run daemon self-test (strict ISO C99 + ASan + UBSan, NO -lm)
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
  -I runtime -I products/isurus-ledgerd \
  products/isurus-ledgerd/main.c -o /tmp/isurus_ledgerd
/tmp/isurus_ledgerd --self-test

# Run HTTP daemon on localhost:8080
/tmp/isurus_ledgerd --port 8080

# Build and run standalone test suite
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
  -I runtime -I products/isurus-ledgerd \
  products/isurus-ledgerd/test_ledgerd.c -o /tmp/test_ledgerd
/tmp/test_ledgerd
```

## HTTP Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/health` | Service health check |
| `POST` | `/v1/accounts` | Create `ASSET`/`LIABILITY`/`EQUITY`/`REVENUE`/`EXPENSE` account |
| `GET` | `/v1/accounts/<id>` | Query account balance |
| `POST` | `/v1/transfers` | Execute idempotent double-entry transfer with optional `fee_bps` & `fencing_token` |
| `POST` | `/v1/webhooks` | Register HTTPS webhook endpoint (SSRF-validated) |
| `POST` | `/v1/outbox/relay` | Claim pending outbox events & sign Stripe-style HMAC-SHA256 webhook deliveries |
| `GET` | `/v1/audit/trial-balance?currency=USD` | Full replay trial-balance audit report |
