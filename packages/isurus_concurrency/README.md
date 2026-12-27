# isurus_concurrency

Pure, zero-capability (`allow = []`) structured concurrency and reactor ergonomics library for Isurus (`.isr`).

## Primitives

- **`DeadlineBudget`**: Monotonic deadline tracking (`deadline_from_budget`, `deadline_remaining_ms`, `deadline_is_expired`) with `pre`/`post`-verified child deadline clamping (`deadline_child`, `deadline_child_budget`).
- **`CancelToken`**: Hierarchical parent-child cancellation tokens with idempotent trigger, first-reason preservation, and propagation (`cancel_root`, `cancel_child`, `cancel_trigger`, `cancel_sync`).
- **`TaskGroup`**: Nursery state machine (`Open -> Draining | Cancelling -> Closed`) with bounded concurrency, fail-fast cancellation policy, active/completed/failed/cancelled counters, and `group_is_drained`.
- **`BackpressureQueue`**: Bounded admission queue with high-watermark pressure detection, 503 load-shedding, 504 deadline expiry, and `Retry-After` backoff calculation (`bp_retry_after_ms`).
- **`FanOutPlan`**: Parallel batch partitioner and quorum evaluator (`Pending`, `Reached`, `Impossible`).

All core types derive `#[derive(Json)]` for structured logging and wire serialization.

## Usage

```bash
isurus check packages/isurus_concurrency/src/lib.isr
isurus test packages/isurus_concurrency/src/lib.isr
```

## API

See package source (`lib.isr` / `src/lib.isr`) for exported functions and types.

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
