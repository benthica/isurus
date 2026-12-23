# `retry_budget`

Pure 0-cap outbound HTTP/RPC retry budget and retry-storm prevention guard for Isurus.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in `retry_budget` are **pure** (`uses []`) and require zero capabilities.

## Features

1. **Sliding/epoch retry budget ratio** (`retries <= min_retries + pct * requests / 100`) with overflow-safe integer arithmetic and a two-epoch sliding window.
2. **Deadline propagation check** (`remaining_ms > min_attempt_ms`, with optional backoff subtraction).
3. **HTTP method idempotency policy** (`GET`, `HEAD`, `OPTIONS`, `PUT`, `DELETE` allowed; `POST` requires a valid `Idempotency-Key` matching `[A-Za-z0-9._:-]` length `[8, 128]`; all other/empty methods fail closed).
4. **Retryable HTTP status classifier** (`429`, `502`, `503`, `504` retryable; `400`/`401`/`403`/`404` and other non-retryable codes rejected).
5. **Combined fail-closed guard** (`evaluate_retry`) that evaluates status, method idempotency, deadline, and budget in order without consuming budget on denied retries.

## API Reference

| Function | Description |
| --- | --- |
| `budget_config_new(window_ms, min_retries, retry_ratio_pct)` | Constructs a bounded `RetryBudgetConfig` (`min_retries >= 0`, `retry_ratio_pct` in `[0, 100]`, negative `window_ms` clamped to `0` which fails closed). |
| `default_budget_config()` | Default config: `window_ms=10000`, `min_retries=10`, `retry_ratio_pct=20`. |
| `budget_state_new(now_ms)` | Creates an empty `RetryBudgetState` anchored at `now_ms`. |
| `budget_allowed_retries(cfg, requests)` | Returns `min_retries + floor(retry_ratio_pct * requests / 100)`. |
| `budget_check_ratio(cfg, requests, retries)` | Stateless check for `retries <= allowed_retries`. |
| `budget_advance(cfg, state, now_ms)` | Rolls epoch counters forward across window boundaries (guards against backward clocks). |
| `budget_effective_requests(cfg, state, now_ms)` | Weighted sliding-window request count. |
| `budget_effective_retries(cfg, state, now_ms)` | Weighted sliding-window retry count. |
| `budget_record_request(cfg, state, now_ms)` | Records a primary outbound request in the current epoch. |
| `budget_try_consume_retry(cfg, state, now_ms)` | Attempts to consume one retry token if `effective_retries < allowed_retries`. |
| `check_deadline(deadline_ms, now_ms, min_attempt_ms)` | Verifies `remaining_ms > min_attempt_ms`. |
| `check_deadline_with_backoff(deadline_ms, now_ms, backoff_ms, min_attempt_ms)` | Verifies `(remaining_ms - backoff_ms) > min_attempt_ms`. |
| `validate_idempotency_key_bounds(key, min_len, max_len)` | Validates key length bounds and ASCII charset `[A-Za-z0-9._:-]`. |
| `validate_idempotency_key(key)` | Validates key with default bounds `[8, 128]`. |
| `is_valid_idempotency_key(key)` | Boolean wrapper over `validate_idempotency_key`. |
| `is_method_idempotent(method)` | Returns `true` for `GET`, `HEAD`, `OPTIONS`, `PUT`, `DELETE`. |
| `check_method_idempotency(method, idempotency_key)` | Enforces method idempotency policy (requires valid key for `POST`). |
| `classify_http_status(status)` | Classifies HTTP status into `HttpStatusClass`. |
| `is_retryable_status_class(cls)` / `is_retryable_status(status)` | Returns `true` only for `429`, `502`, `503`, `504`. |
| `status_class_name(cls)` | Returns the canonical snake_case name of `HttpStatusClass`. |
| `evaluate_retry(...)` | Combined fail-closed retry guard returning `RetryGuardDecision`. |

## Verification

```sh
cd /tmp/phase_f_agents/f09/retry_budget
/tmp/isurus_320/target/release/isurus check --manifest isurus.toml lib.isr
/tmp/isurus_320/target/release/isurus audit --manifest isurus.toml lib.isr
/tmp/isurus_320/target/release/isurus test
```
