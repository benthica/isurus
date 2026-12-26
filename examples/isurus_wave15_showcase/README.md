# Isurus Wave 15 Showcase — Order Processing & Telemetry Pipeline

End-to-end runnable showcase demonstrating Isurus's type system, pattern matching, closures, error propagation, and structured async concurrency compiled to strict ISO C99 (`-std=c99 -O2 -Wall -Wextra -Werror -pthread`).

## Files

- `isurus.toml` — package manifest with capability policy (`allow = ["IO"]`).
- `src/main.isr` — domain models, traits, generic bounds, algebraic enums, higher-order `vec` pipelines, `res`/`opt` `?` propagation, `async fn` / `spawn` / `await` fan-out/fan-in scoring, and 5 built-in `test_*` functions.

## Features Exercised

1. **Traits & Generic Bounds**: `Scoreable`, `Describable`, `impl ... for Order` / `ScoreResult`, and `pick_higher_score[T: Scoreable + Describable]` / `format_best[T: Scoreable + Describable]`.
2. **Algebraic Enums & Rich Pattern Matching**: `OrderTier`, `PaymentState`, and `OrderEvent` with nested destructuring (`OrderEvent.Payment(PaymentState.Settled(amt))`), match guards (`if amt >= 50000`), and or-patterns (`OrderTier.Priority | OrderTier.Enterprise`, `0 | 1 | 2`).
3. **Capturing Closures & `vec` HOF Pipelines**: `.filter`, `.map`, `.find`, `.count`, and `.flat_map` with captured thresholds/multipliers.
4. **Error Propagation & `opt`/`res` Helpers**: `?` early-return propagation across `res[i64, str]` validators plus `.is_ok()`, `.is_err()`, `.is_some()`, and `.unwrap_or()`.
5. **Async Fan-Out / Fan-In**: `async fn score_order_async`, `async fn label_score_async`, `spawn` returning `Task[T]`, and `await` joining parallel work on the C99 work-stealing runtime (`runtime/isurus_async_runtime.h`).

## Run & Verify

```bash
# Typecheck and capability check
isurus check examples/isurus_wave15_showcase/src/main.isr

# Run all 5 automated test functions
isurus test examples/isurus_wave15_showcase/src/main.isr

# Emit strict ISO C99, compile with ASan + UBSan, and execute
isurus emit-c examples/isurus_wave15_showcase/src/main.isr > /tmp/wave15_showcase.c
gcc -std=c99 -O2 -Wall -Wextra -Werror -pthread -fsanitize=address,undefined /tmp/wave15_showcase.c -o /tmp/wave15_showcase
/tmp/wave15_showcase
```

Expected stdout:

```text
best=order#101[enterprise:ap-southeast-1]
event=settled-high-value sla_ms=45
pipeline_total=1720 net_cents=42950
async_batch_score=1529 label=ord-101:platinum
```

See [`docs/WAVE15_TYPE_SYSTEM_AND_ERGONOMICS.md`](../../docs/WAVE15_TYPE_SYSTEM_AND_ERGONOMICS.md) for the full compiler & runtime specification.
