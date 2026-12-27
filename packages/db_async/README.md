# `db_async`

Pure, zero-capability (`allow = []`) async database query and transaction protocol abstraction for Isurus backends paired with a concrete driver such as `ffi_postgres` or `ffi_sqlite`.

## Capabilities

`[policy] allow = []` — no network, filesystem, FFI, or runtime capabilities are required. All functions are pure and side-effect free.

## Guarantees

- **Request ID monotonicity**: `enqueue_request` allocates strictly increasing `req_id` values starting from `1` (`is_req_id_monotonic`).
- **Pipeline queue bounds**: `in_flight` is strictly bounded by `max_queue` (`>= 1`); `complete_request` validates the ID and prevents underflow.
- **Cancellation flag**: `cancel_session` rejects subsequent `enqueue_request`, `tx_begin`, and `tx_commit` calls while still allowing `tx_rollback` for safe cleanup. `cancel_request` marks an individual request unretryable.
- **Deadline / timeout checks**: `is_deadline_expired` and `remaining_ms` enforce `now_ms < deadline_ms` whenever `deadline_ms > 0` (`0` means no deadline).
- **Safe retry policy**: `should_retry` allows retries only when the request is not cancelled, within `max_retries`, unexpired, experiencing a transient error (`err_transient_network`, `err_timeout`, `err_deadlock`), marked idempotent by `is_sql_idempotent` (single-statement `SELECT`/`SHOW`/`EXPLAIN`/`DESCRIBE`/`VALUES`), and in the `idle` transaction state. `retry_backoff_ms` provides deterministic capped exponential backoff.
- **SQL placeholder validation**: `validate_placeholders` counts `?` or contiguous `$1..$N` placeholders outside quoted strings (`'...'`), quoted identifiers (`"..."`), and SQL comments (`--`, `/* ... */`), rejecting mismatches, mixed styles, `$0`, gaps, negative counts, and unclosed literals/comments.
- **Transaction state machine**: enforces `idle -> in_tx -> committed | rolled_back`, with explicit `tx_reset` from terminal states back to `idle`.

## Verification

```sh
isurus check
isurus audit
isurus test
```

## API

See `packages/db_async/db_async.isr` for the full public API and `packages/db_async/test_db_async.isr` for usage examples.
