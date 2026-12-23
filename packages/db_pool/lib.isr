mod db_pool

pub struct PoolState {
    min_size: i64,
    max_size: i64,
    idle: i64,
    leased: i64,
    broken: i64,
    leak_count: i64,
    closed: bool,
}

pub struct PoolResult {
    pool: PoolState,
    ok: bool,
    err: str,
}

// Returns total tracked slots in the pool (idle + leased + broken).
pub fn pool_total(p: PoolState) -> i64
    uses []
    pre p.idle >= 0 && p.leased >= 0 && p.broken >= 0
    post(r) => r >= 0
{
    return p.idle + p.leased + p.broken
}

// Checks core structural invariants of the pool state machine.
pub fn pool_is_valid(p: PoolState) -> bool
    uses []
{
    if p.min_size < 0 || p.max_size < p.min_size {
        return false
    }
    if p.idle < 0 || p.leased < 0 || p.broken < 0 || p.leak_count < 0 {
        return false
    }
    let total = p.idle + p.leased + p.broken
    return total <= p.max_size
}

// Returns true when the pool has been drained/closed.
pub fn pool_is_closed(p: PoolState) -> bool
    uses []
{
    return p.closed
}

// Returns the number of leaked leases recorded by the pool.
pub fn pool_leak_count(p: PoolState) -> i64
    uses []
    pre p.leak_count >= 0
    post(r) => r >= 0
{
    return p.leak_count
}

// Returns true when the pool is open with no broken slots and no recorded leaks.
pub fn pool_is_healthy(p: PoolState) -> bool
    uses []
{
    return !p.closed && p.broken == 0 && p.leak_count == 0
}

// Returns true when the pool is closed and all slots have been retired.
pub fn pool_can_shutdown(p: PoolState) -> bool
    uses []
{
    return p.closed && p.idle == 0 && p.leased == 0 && p.broken == 0
}

// Creates a new open connection pool initialized with `min_size` idle slots.
// Clamps negative sizes to 0 and ensures `max_size >= min_size`.
pub fn pool_new(min_size: i64, max_size: i64) -> PoolState
    uses []
    post(r) => r.min_size >= 0 && r.max_size >= r.min_size && r.idle == r.min_size && r.leased == 0 && r.broken == 0 && r.leak_count == 0
{
    let mut safe_min = min_size
    if safe_min < 0 {
        safe_min = 0
    }
    let mut safe_max = max_size
    if safe_max < safe_min {
        safe_max = safe_min
    }
    return PoolState {
        min_size: safe_min,
        max_size: safe_max,
        idle: safe_min,
        leased: 0,
        broken: 0,
        leak_count: 0,
        closed: false,
    }
}

// Acquires one connection lease from the pool.
// Reuses an idle slot when available, otherwise opens a new slot up to `max_size`.
// Fails closed when the pool is closed or exhausted.
pub fn pool_acquire(p: PoolState) -> PoolResult
    uses []
    pre p.min_size >= 0 && p.max_size >= p.min_size && p.idle >= 0 && p.leased >= 0 && p.broken >= 0
    post(r) => r.pool.idle >= 0 && r.pool.leased >= 0 && r.pool.broken >= 0
{
    if p.closed {
        return PoolResult { pool: p, ok: false, err: "pool_closed" }
    }
    if p.idle > 0 {
        let next = PoolState {
            min_size: p.min_size,
            max_size: p.max_size,
            idle: p.idle - 1,
            leased: p.leased + 1,
            broken: p.broken,
            leak_count: p.leak_count,
            closed: p.closed,
        }
        return PoolResult { pool: next, ok: true, err: "" }
    }
    let total = p.idle + p.leased + p.broken
    if total < p.max_size {
        let next = PoolState {
            min_size: p.min_size,
            max_size: p.max_size,
            idle: p.idle,
            leased: p.leased + 1,
            broken: p.broken,
            leak_count: p.leak_count,
            closed: p.closed,
        }
        return PoolResult { pool: next, ok: true, err: "" }
    }
    return PoolResult { pool: p, ok: false, err: "pool_exhausted" }
}

// Releases one leased connection back to the pool.
// Guards against invalid release when `leased == 0`.
// If the pool is closed (draining), the released slot is retired instead of becoming idle.
pub fn pool_release(p: PoolState) -> PoolResult
    uses []
    pre p.min_size >= 0 && p.max_size >= p.min_size && p.idle >= 0 && p.leased >= 0 && p.broken >= 0
    post(r) => r.pool.idle >= 0 && r.pool.leased >= 0 && r.pool.broken >= 0
{
    if p.leased <= 0 {
        return PoolResult { pool: p, ok: false, err: "invalid_release" }
    }
    let mut next_idle = p.idle
    if !p.closed {
        next_idle = p.idle + 1
    }
    let next = PoolState {
        min_size: p.min_size,
        max_size: p.max_size,
        idle: next_idle,
        leased: p.leased - 1,
        broken: p.broken,
        leak_count: p.leak_count,
        closed: p.closed,
    }
    return PoolResult { pool: next, ok: true, err: "" }
}

// Marks one leased connection as broken (e.g. after a transport error).
// Guards against marking broken when no connection is leased.
pub fn pool_mark_broken(p: PoolState) -> PoolResult
    uses []
    pre p.min_size >= 0 && p.max_size >= p.min_size && p.idle >= 0 && p.leased >= 0 && p.broken >= 0
    post(r) => r.pool.idle >= 0 && r.pool.leased >= 0 && r.pool.broken >= 0
{
    if p.leased <= 0 {
        return PoolResult { pool: p, ok: false, err: "invalid_mark_broken" }
    }
    let next = PoolState {
        min_size: p.min_size,
        max_size: p.max_size,
        idle: p.idle,
        leased: p.leased - 1,
        broken: p.broken + 1,
        leak_count: p.leak_count,
        closed: p.closed,
    }
    return PoolResult { pool: next, ok: true, err: "" }
}

// Replaces one broken slot with a fresh idle slot (or retires it if the pool is closed).
pub fn pool_replace_broken(p: PoolState) -> PoolResult
    uses []
    pre p.min_size >= 0 && p.max_size >= p.min_size && p.idle >= 0 && p.leased >= 0 && p.broken >= 0
    post(r) => r.pool.idle >= 0 && r.pool.leased >= 0 && r.pool.broken >= 0
{
    if p.broken <= 0 {
        return PoolResult { pool: p, ok: false, err: "no_broken_slots" }
    }
    let mut next_idle = p.idle
    if !p.closed {
        next_idle = p.idle + 1
    }
    let next = PoolState {
        min_size: p.min_size,
        max_size: p.max_size,
        idle: next_idle,
        leased: p.leased,
        broken: p.broken - 1,
        leak_count: p.leak_count,
        closed: p.closed,
    }
    return PoolResult { pool: next, ok: true, err: "" }
}

// Records a leaked connection lease: retires the leased slot and increments `leak_count`
// using overflow-safe saturation at INT64_MAX.
pub fn pool_report_leak(p: PoolState) -> PoolResult
    uses []
    pre p.min_size >= 0 && p.max_size >= p.min_size && p.idle >= 0 && p.leased >= 0 && p.broken >= 0 && p.leak_count >= 0
    post(r) => r.pool.idle >= 0 && r.pool.leased >= 0 && r.pool.broken >= 0 && r.pool.leak_count >= 0
{
    if p.leased <= 0 {
        return PoolResult { pool: p, ok: false, err: "no_leased_slots" }
    }
    let mut next_leaks = p.leak_count
    if next_leaks < 9223372036854775807 {
        next_leaks = next_leaks + 1
    }
    let next = PoolState {
        min_size: p.min_size,
        max_size: p.max_size,
        idle: p.idle,
        leased: p.leased - 1,
        broken: p.broken,
        leak_count: next_leaks,
        closed: p.closed,
    }
    return PoolResult { pool: next, ok: true, err: "" }
}

// Applies the outcome of a health check across idle slots, moving up to
// `min(unhealthy_count, p.idle)` idle slots into `broken`.
pub fn pool_health_check(p: PoolState, unhealthy_count: i64) -> PoolResult
    uses []
    pre p.min_size >= 0 && p.max_size >= p.min_size && p.idle >= 0 && p.leased >= 0 && p.broken >= 0
    post(r) => r.pool.idle >= 0 && r.pool.leased >= 0 && r.pool.broken >= 0
{
    if unhealthy_count < 0 {
        return PoolResult { pool: p, ok: false, err: "invalid_unhealthy_count" }
    }
    let mut moved = unhealthy_count
    if moved > p.idle {
        moved = p.idle
    }
    let next = PoolState {
        min_size: p.min_size,
        max_size: p.max_size,
        idle: p.idle - moved,
        leased: p.leased,
        broken: p.broken + moved,
        leak_count: p.leak_count,
        closed: p.closed,
    }
    return PoolResult { pool: next, ok: true, err: "" }
}

// Initiates graceful drain/shutdown: closes the pool to new acquisitions and
// retires idle and broken slots while preserving active leases until released.
pub fn pool_drain(p: PoolState) -> PoolState
    uses []
    pre p.min_size >= 0 && p.max_size >= p.min_size && p.idle >= 0 && p.leased >= 0 && p.broken >= 0
    post(r) => r.closed && r.idle == 0 && r.broken == 0 && r.leased == p.leased
{
    return PoolState {
        min_size: p.min_size,
        max_size: p.max_size,
        idle: 0,
        leased: p.leased,
        broken: 0,
        leak_count: p.leak_count,
        closed: true,
    }
}

// Overflow-safe exponential backoff: min(base_ms * 2^attempt, max_ms).
// Never overflows i64 for any non-negative `attempt`, `base_ms`, and `max_ms`.
pub fn pool_backoff_ms(attempt: i64, base_ms: i64, max_ms: i64) -> i64
    uses []
    pre attempt >= 0 && base_ms >= 0 && max_ms >= 0
    post(r) => r >= 0 && r <= max_ms
{
    if base_ms == 0 || max_ms == 0 {
        return 0
    }
    let mut delay = base_ms
    if delay >= max_ms {
        return max_ms
    }
    let mut i = 0
    while i < attempt {
        if delay >= max_ms {
            return max_ms
        }
        // Safe doubling check: if delay > max_ms / 2 then delay * 2 > max_ms.
        let half_max = max_ms / 2
        if delay > half_max {
            return max_ms
        }
        delay = delay * 2
        i = i + 1
    }
    if delay > max_ms {
        return max_ms
    }
    return delay
}
