# isurus_async_structured

Zero-capability structured concurrency & resilience primitives for Isurus (strict ISO C99 backend, pure deterministic state machines).

## Components

- `RetryPolicy`: Exponential backoff with deterministic jitter (`backoff_delay_ms(policy, attempt)`, `should_retry`).
- `DeadlineBudget`: Monotonic deadline tracking (`budget_remaining_ms`, `budget_expired`, `budget_child_cap`).
- `BatchPlan`: Fan-out/fan-in work partitioning across `N` workers with bounded concurrency (`fan_out_chunks`, `chunk_start`, `chunk_len`, `total_waves`).
- `CancelState`: Cooperative cancellation tracker with reason propagation (`cancel_new`, `cancel_request`, `cancel_is_requested`, `cancel_should_abort`).
- `SupervisorPolicy`: Restart budget and escalation decision (`supervisor_new`, `supervisor_record_crash`).
- `CircuitBreaker`: Three-state breaker (`Closed`, `Open`, `HalfOpen`) with cooldown probing (`breaker_new`, `breaker_allow`, `breaker_record_success`, `breaker_record_failure`).

## Verification

```sh
isurus check --manifest packages/isurus_async_structured/isurus.toml
isurus test --manifest packages/isurus_async_structured/isurus.toml
```

## API

See package source (`lib.isr` / `src/lib.isr`) for exported functions and types.

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
