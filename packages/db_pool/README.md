# `db_pool`

Zero-capability (`allow = []`, `uses []`) deterministic connection pool state machine for Isurus backends.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in `db_pool` are **pure** and declare `uses []`.

## Types

- `PoolState { min_size: i64, max_size: i64, idle: i64, leased: i64, broken: i64, leak_count: i64, closed: bool }`
- `PoolResult { pool: PoolState, ok: bool, err: str }`

## API Reference

| Function | Description |
| --- | --- |
| `pool_new(min_size: i64, max_size: i64) -> PoolState` | Creates an open pool with `min_size` idle slots (clamps negatives to `0`, ensures `max_size >= min_size`). |
| `pool_total(p: PoolState) -> i64` | Returns `idle + leased + broken`. |
| `pool_is_valid(p: PoolState) -> bool` | Checks structural invariants (`0 <= idle + leased + broken <= max_size`, non-negative counts). |
| `pool_is_closed(p: PoolState) -> bool` | Returns `true` after `pool_drain`. |
| `pool_is_healthy(p: PoolState) -> bool` | Returns `true` when open with zero broken slots and zero recorded leaks. |
| `pool_leak_count(p: PoolState) -> i64` | Returns the recorded leak counter. |
| `pool_can_shutdown(p: PoolState) -> bool` | Returns `true` when closed and all slots (`idle`, `leased`, `broken`) are `0`. |
| `pool_acquire(p: PoolState) -> PoolResult` | Reuses an idle slot or grows up to `max_size`; fails closed with `"pool_closed"` or `"pool_exhausted"`. |
| `pool_release(p: PoolState) -> PoolResult` | Releases a leased slot back to `idle` (or retires it if closed); guards with `"invalid_release"`. |
| `pool_mark_broken(p: PoolState) -> PoolResult` | Moves one leased slot to `broken`; guards with `"invalid_mark_broken"`. |
| `pool_replace_broken(p: PoolState) -> PoolResult` | Replaces one broken slot with a fresh `idle` slot (or retires it if closed); guards with `"no_broken_slots"`. |
| `pool_report_leak(p: PoolState) -> PoolResult` | Retires one leased slot and increments `leak_count` (saturating at `INT64_MAX`); guards with `"no_leased_slots"`. |
| `pool_health_check(p: PoolState, unhealthy_count: i64) -> PoolResult` | Moves up to `min(unhealthy_count, idle)` idle slots to `broken`; rejects negative counts. |
| `pool_drain(p: PoolState) -> PoolState` | Closes the pool and drops `idle`/`broken` slots while preserving active leases for graceful release. |
| `pool_backoff_ms(attempt: i64, base_ms: i64, max_ms: i64) -> i64` | Overflow-safe exponential backoff `min(base_ms * 2^attempt, max_ms)`. |

## Verification

```sh
/tmp/isurus_320/target/release/isurus check --manifest isurus.toml lib.isr
/tmp/isurus_320/target/release/isurus audit --manifest isurus.toml lib.isr
/tmp/isurus_320/target/release/isurus test --manifest isurus.toml test_db_pool.isr
```
