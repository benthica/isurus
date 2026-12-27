# rate_limit

Zero-capability (`allow = []`) pure integer-safe rate limiting primitives for Isurus: token bucket, fixed window counter, and `Retry-After` / `RateLimit-*` / `X-RateLimit-*` header formatters.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in this package are **pure** (`uses []`) and require zero capabilities.

## Safety Guarantees

- **No negative tokens**: token counts and remaining header values are clamped to `>= 0`.
- **No integer overflow**: refill, elapsed time, and ceiling-division helpers avoid unchecked `a * b` and `ms + 999` overflow even near `i64::MAX`.
- **Fail-closed on clock regression**: if `now_ms < last_refill_ms` (or `now_ms < window_start_ms`), operations return `allowed = false` with `err = "clock_regression"` without mutating state.
- **Zero capabilities**: manifest declares `[policy] allow = []` and every function has `uses []`.

## API

- **Token Bucket** (`TokenBucket`, `TokenBucketResult`):
  - `token_bucket_new(capacity, refill_per_sec, now_ms) -> TokenBucket`
  - `token_bucket_with_tokens(capacity, initial_tokens, refill_per_sec, now_ms) -> TokenBucket`
  - `token_bucket_refill(bucket, now_ms) -> TokenBucketResult`
  - `token_bucket_consume(bucket, now_ms, cost) -> TokenBucketResult`
- **Fixed Window** (`FixedWindow`, `FixedWindowResult`):
  - `fixed_window_new(limit, window_ms, now_ms) -> FixedWindow`
  - `fixed_window_reset(window, now_ms) -> FixedWindow`
  - `fixed_window_consume(window, now_ms, cost) -> FixedWindowResult`
- **Header Formatters**:
  - `ceil_ms_to_sec(ms) -> i64`
  - `format_retry_after_header(retry_after_ms) -> str`
  - `format_ratelimit_limit_header(limit) -> str`
  - `format_ratelimit_remaining_header(remaining) -> str`
  - `format_ratelimit_reset_header(reset_after_ms) -> str`
  - `format_x_ratelimit_limit_header(limit) -> str`
  - `format_x_ratelimit_remaining_header(remaining) -> str`
  - `format_x_ratelimit_reset_header(reset_epoch_sec) -> str`
  - `format_rate_limit_headers(limit, remaining, retry_after_ms, allowed) -> vec[str]`
  - `format_x_rate_limit_headers(limit, remaining, retry_after_ms, allowed) -> vec[str]`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```
