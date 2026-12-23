mod test_db_pool

import lib

pub fn test_happy_path_acquire_release() -> bool {
    let p0 = pool_new(1, 3)
    if !pool_is_valid(p0) || !pool_is_healthy(p0) || pool_is_closed(p0) {
        return false
    }
    if pool_total(p0) != 1 || p0.idle != 1 || p0.leased != 0 || p0.broken != 0 {
        return false
    }

    // Reuse idle slot
    let r1 = pool_acquire(p0)
    // Expand up to max_size
    let r2 = pool_acquire(r1.pool)
    // Release one back to idle
    let r3 = pool_release(r2.pool)

    return r1.ok
        && r1.pool.idle == 0
        && r1.pool.leased == 1
        && r2.ok
        && r2.pool.idle == 0
        && r2.pool.leased == 2
        && pool_total(r2.pool) == 2
        && r3.ok
        && r3.pool.idle == 1
        && r3.pool.leased == 1
        && pool_is_valid(r3.pool)
}

pub fn test_exhaustion_and_recovery() -> bool {
    let p0 = pool_new(0, 2)
    let r1 = pool_acquire(p0)
    let r2 = pool_acquire(r1.pool)
    let r3 = pool_acquire(r2.pool)
    // Release one and retry acquire
    let r4 = pool_release(r3.pool)
    let r5 = pool_acquire(r4.pool)

    return r1.ok
        && r2.ok
        && !r3.ok
        && str_eq(r3.err, "pool_exhausted")
        && r3.pool.leased == 2
        && r4.ok
        && r4.pool.idle == 1
        && r5.ok
        && r5.pool.leased == 2
        && pool_is_valid(r5.pool)
}

pub fn test_invalid_release_guard() -> bool {
    let p0 = pool_new(2, 4)
    let r1 = pool_release(p0)
    let r2 = pool_mark_broken(p0)
    let r3 = pool_report_leak(p0)
    let r4 = pool_replace_broken(p0)

    return !r1.ok
        && str_eq(r1.err, "invalid_release")
        && r1.pool.idle == 2
        && r1.pool.leased == 0
        && !r2.ok
        && str_eq(r2.err, "invalid_mark_broken")
        && !r3.ok
        && str_eq(r3.err, "no_leased_slots")
        && !r4.ok
        && str_eq(r4.err, "no_broken_slots")
        && pool_is_valid(r1.pool)
}

pub fn test_broken_slot_replacement() -> bool {
    let p0 = pool_new(1, 2)
    let r1 = pool_acquire(p0)
    let r2 = pool_mark_broken(r1.pool)
    if !r2.ok || r2.pool.broken != 1 || r2.pool.leased != 0 || pool_is_healthy(r2.pool) {
        return false
    }
    let r3 = pool_replace_broken(r2.pool)
    let r4 = pool_replace_broken(r3.pool)

    return r3.ok
        && r3.pool.broken == 0
        && r3.pool.idle == 1
        && pool_is_healthy(r3.pool)
        && pool_is_valid(r3.pool)
        && !r4.ok
        && str_eq(r4.err, "no_broken_slots")
}

pub fn test_health_check_and_leak_detection() -> bool {
    let p0 = pool_new(3, 5)
    let h1 = pool_health_check(p0, 2)
    // Clamped to remaining idle (1)
    let h2 = pool_health_check(h1.pool, 10)
    let h_bad = pool_health_check(p0, -1)

    // Leak detection on active lease
    let a1 = pool_acquire(p0)
    let l1 = pool_report_leak(a1.pool)

    return h1.ok
        && h1.pool.idle == 1
        && h1.pool.broken == 2
        && !pool_is_healthy(h1.pool)
        && h2.ok
        && h2.pool.idle == 0
        && h2.pool.broken == 3
        && !h_bad.ok
        && str_eq(h_bad.err, "invalid_unhealthy_count")
        && a1.ok
        && l1.ok
        && l1.pool.leased == 0
        && pool_leak_count(l1.pool) == 1
        && !pool_is_healthy(l1.pool)
        && pool_is_valid(l1.pool)
}

pub fn test_drain_and_shutdown() -> bool {
    let p0 = pool_new(2, 4)
    let r1 = pool_acquire(p0)
    let r2 = pool_acquire(r1.pool)
    let r3 = pool_mark_broken(r2.pool)
    // State: idle=0, leased=1, broken=1
    let drained = pool_drain(r3.pool)
    if !pool_is_closed(drained) || drained.idle != 0 || drained.broken != 0 || drained.leased != 1 {
        return false
    }
    if pool_can_shutdown(drained) {
        return false
    }
    // New acquisitions fail when closed
    let a_closed = pool_acquire(drained)
    // Releasing the final in-flight lease retires it cleanly
    let rel_final = pool_release(drained)

    return !a_closed.ok
        && str_eq(a_closed.err, "pool_closed")
        && rel_final.ok
        && rel_final.pool.leased == 0
        && rel_final.pool.idle == 0
        && pool_can_shutdown(rel_final.pool)
        && pool_is_valid(rel_final.pool)
}

pub fn test_backoff_overflow_safety() -> bool {
    let b0 = pool_backoff_ms(0, 100, 5000)
    let b1 = pool_backoff_ms(1, 100, 5000)
    let b2 = pool_backoff_ms(2, 100, 5000)
    let b6 = pool_backoff_ms(6, 100, 5000)
    let b_huge = pool_backoff_ms(63, 100, 9223372036854775807)
    let b_over = pool_backoff_ms(100, 4611686018427387904, 9223372036854775807)
    let b_zero_base = pool_backoff_ms(5, 0, 1000)
    let b_zero_max = pool_backoff_ms(5, 100, 0)
    let b_base_gt_max = pool_backoff_ms(0, 5000, 1000)

    return b0 == 100
        && b1 == 200
        && b2 == 400
        && b6 == 5000
        && b_huge == 9223372036854775807
        && b_over == 9223372036854775807
        && b_zero_base == 0
        && b_zero_max == 0
        && b_base_gt_max == 1000
}
