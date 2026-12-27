# rate_limit_key

Zero-capability (`allow = []`) canonical rate-limit key builder and pure token-bucket quota evaluator for Isurus. Pure functions only — no I/O, network, clock, or ambient state.

## Types

- `KeyInput`: `tenant: str`, `actor_or_ip: str`, `route: str`, `method: str`
- `KeyResult`: `ok: bool`, `key: str`, `err: str`
- `TokenBucket`: `capacity: i64`, `tokens: i64`, `refill_per_sec: i64`, `last_refill_ms: i64`, `rem_num: i64`
- `QuotaDecision`: `bucket: TokenBucket`, `allowed: bool`, `remaining: i64`, `retry_after_ms: i64`, `err: str`

## API

### Canonical Key Builder
Key format: `rl:<tenant>:<method>:<route>:<actor_or_ip>`

- `default_max_key_len() -> i64` (returns `256`)
- `has_crlf(s) -> bool`
- `has_key_separator(s) -> bool`
- `sanitize_component(raw) -> str` — trims whitespace and replaces `\r`, `\n`, `\t`, spaces, `:`, `|`, `;`, `,`, `/`, and `\` with `_`.
- `build_rate_limit_key(tenant, actor_or_ip, route, method, max_len) -> KeyResult` — sanitizes CRLF/separators, lowercases `tenant`/`actor_or_ip`, uppercases `method`, ensures leading `/` on `route`, and fails closed with `key_too_long` if length exceeds `max_len` (no silent truncation).
- `build_rate_limit_key_default(tenant, actor_or_ip, route, method) -> KeyResult`
- `build_key_from_input(input, max_len) -> KeyResult`
- `build_rate_limit_key_strict(tenant, actor_or_ip, route, method, max_len) -> KeyResult` — rejects CRLF (`crlf_detected`) and key separators `:`/`|` (`separator_detected`) outright.

### Pure Token-Bucket Quota Evaluator
- `bucket_new(capacity, refill_per_sec, now_ms) -> TokenBucket`
- `bucket_with_tokens(capacity, initial_tokens, refill_per_sec, now_ms) -> TokenBucket`
- `bucket_refill(b, now_ms) -> QuotaDecision` — overflow-safe integer refill with sub-second remainder (`rem_num` in `[0, 999]` token-ms). Fails closed on `negative_capacity`, `invalid_capacity` (`== 0`), `negative_refill_rate`, `negative_tokens`, and `clock_regression`.
- `bucket_consume(b, now_ms, cost) -> QuotaDecision` — refills and attempts to consume `cost` tokens, returning `allowed`, `remaining`, and `retry_after_ms` (`-1` on invalid config, clock regression, or `refill_per_sec == 0` deficit). Fails closed on `negative_cost`, `cost_exceeds_capacity`, and `rate_limited`.
- `evaluate_key_quota(key_res, b, now_ms, cost) -> QuotaDecision` — fails closed if `!key_res.ok`, otherwise delegates to `bucket_consume`.

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
