# isurus_concurrent_api

Example concurrent request pipeline written in pure Isurus (`.isr`) demonstrating:

- **Deadline budgets & child clamping** (`clamp_deadline_ms`, `remaining_ms` with `pre`/`post` contracts)
- **Cancellation propagation** (`CancelToken` parent-child hierarchy)
- **Backpressure admission control** (200 Admit, 503 ShedLoad with `Retry-After`, 504 Deadline Expired)
- **Graceful shutdown draining** (`pipeline_begin_drain` -> complete in-flight -> `pipeline_is_drained`)
- **`#[derive(Json)]` structured result serialization**

## Run

```bash
isurus check examples/isurus_concurrent_api/src/main.isr
isurus test examples/isurus_concurrent_api/src/main.isr
isurus build examples/isurus_concurrent_api/src/main.isr
```
