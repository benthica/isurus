# `db_retry`

Pure 0-cap database error classifier, bounded exponential backoff with deterministic jitter, retry decision policy, and idempotency key validator for Isurus packages.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in `db_retry` are **pure** (`uses []`) and require zero capabilities.

## Types

- `DbErrorClass`: `TransientSerialization`, `TransientDeadlock`, `TransientConnection`, `TransientLock`, `FatalSyntax`, `FatalConstraint`, `FatalUnknown`
- `RetryPolicy { max_attempts: i64, base_delay_ms: i64, max_delay_ms: i64, jitter_pct: i64, require_idempotency: bool }`
- `RetryDecision { should_retry: bool, delay_ms: i64, attempt: i64, next_attempt: i64, error_class: str, reason: str }`
- `KeyValidation { valid: bool, reason: str }`

## API Reference

| Function | Description |
| --- | --- |
| `classify_sqlstate(code: str) -> DbErrorClass` | Classifies PostgreSQL SQLSTATE codes (`40001`, `40P01`, `08000`/`08001`/`08003`/`08004`/`08006`/`08007`/`08P01`, `55P03`, class `23`, class `42`) and SQLite error names/codes (`BUSY`, `LOCKED`, `SQLITE_BUSY*`, `SQLITE_LOCKED*`, `5`, `6`, `CONSTRAINT`, `SQLITE_CONSTRAINT*`, `19`, `SQLITE_ERROR`). Unknown codes fail closed as `FatalUnknown`. |
| `is_transient_class(cls: DbErrorClass) -> bool` | Returns `true` only for transient error classes. |
| `is_retryable_sqlstate(code: str) -> bool` | Convenience helper returning `is_transient_class(classify_sqlstate(code))`. |
| `error_class_name(cls: DbErrorClass) -> str` | Returns the canonical snake_case name of a `DbErrorClass`. |
| `retry_policy_new(...) -> RetryPolicy` | Constructs a bounded `RetryPolicy` (negative delays clamped to `0`, `jitter_pct` clamped to `[0, 100]`, `base_delay_ms <= max_delay_ms`, negative `max_attempts` clamped to `0` which fails closed). |
| `default_retry_policy() -> RetryPolicy` | Default safe policy: `max_attempts=3`, `base_delay_ms=50`, `max_delay_ms=2000`, `jitter_pct=20`, `require_idempotency=true`. |
| `deterministic_jitter_bucket(seed: i64, attempt: i64) -> i64` | Pure overflow-safe LCG mixing returning a deterministic bucket in `[0, 100]`. |
| `compute_backoff_ms(policy: RetryPolicy, attempt: i64, seed: i64) -> i64` | Overflow-safe exponential backoff with deterministic additive jitter strictly bounded to `[0, policy.max_delay_ms]`. |
| `validate_idempotency_key_bounds(key: str, min_len: i64, max_len: i64) -> KeyValidation` | Validates length bounds and ASCII charset `[A-Za-z0-9._:-]`. |
| `validate_idempotency_key(key: str) -> KeyValidation` | Validates an idempotency key with default length bounds `[8, 128]`. |
| `is_valid_idempotency_key(key: str) -> bool` | Boolean wrapper over `validate_idempotency_key`. |
| `decide_retry(policy, error_code, attempt, is_idempotent, seed) -> RetryDecision` | Enforces valid policy, 1-based attempt bounds, `attempt < max_attempts`, transient error classification, and `require_idempotency`. |
| `decide_retry_with_key(policy, error_code, attempt, is_idempotent, idempotency_key, seed) -> RetryDecision` | Extends `decide_retry` by also validating `idempotency_key` before authorizing retry. |

## Verification

```sh
/tmp/isurus_320/target/release/isurus check --manifest isurus.toml db_retry.isr
/tmp/isurus_320/target/release/isurus audit --manifest isurus.toml db_retry.isr
/tmp/isurus_320/target/release/isurus test --manifest isurus.toml test_db_retry.isr
```
