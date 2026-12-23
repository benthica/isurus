mod test_circuit_breaker

import lib

pub fn test_closed_to_open_after_threshold() -> bool {
    let cfg = breaker_config_new(3, 2, 5000, 2)
    let s0 = breaker_new(1000)

    let f1 = breaker_record_failure(cfg, s0, 1100)
    let f2 = breaker_record_failure(cfg, f1.snapshot, 1200)
    let f3 = breaker_record_failure(cfg, f2.snapshot, 1300)

    return is_closed(s0)
        && !f1.transitioned
        && is_closed(f1.snapshot)
        && f1.snapshot.consecutive_failures == 1
        && str_eq(f1.reason, "closed_failure_recorded")
        && !f2.transitioned
        && is_closed(f2.snapshot)
        && f2.snapshot.consecutive_failures == 2
        && f3.transitioned
        && is_open(f3.snapshot)
        && f3.snapshot.consecutive_failures == 3
        && f3.snapshot.opened_at_ms == 1300
        && str_eq(f3.reason, "threshold_tripped_open")
        && str_eq(f3.state_name, "open")
}

pub fn test_success_resets_consecutive_failures() -> bool {
    let cfg = breaker_config_new(3, 2, 5000, 2)
    let s0 = breaker_new(1000)

    let f1 = breaker_record_failure(cfg, s0, 1100)
    let f2 = breaker_record_failure(cfg, f1.snapshot, 1200)
    let ok = breaker_record_success(cfg, f2.snapshot, 1250)
    let f3 = breaker_record_failure(cfg, ok.snapshot, 1300)

    return is_closed(ok.snapshot)
        && ok.snapshot.consecutive_failures == 0
        && ok.snapshot.total_successes == 1
        && !f3.transitioned
        && is_closed(f3.snapshot)
        && f3.snapshot.consecutive_failures == 1
        && f3.snapshot.total_failures == 3
}

pub fn test_open_rejects_until_cooldown_then_half_open() -> bool {
    let cfg = breaker_config_new(2, 2, 5000, 2)
    let s0 = breaker_new(1000)
    let f1 = breaker_record_failure(cfg, s0, 1000)
    let f2 = breaker_record_failure(cfg, f1.snapshot, 2000)

    // Still inside cooldown (t = 6999 -> elapsed 4999 < 5000)
    let d_reject = breaker_allow(cfg, f2.snapshot, 6999)
    // Cooldown elapsed exactly (t = 7000 -> elapsed 5000 >= 5000)
    let d_probe = breaker_allow(cfg, d_reject.snapshot, 7000)

    return !d_reject.allowed
        && !d_reject.is_probe
        && str_eq(d_reject.reason, "open_circuit_rejected")
        && d_reject.remaining_cooldown_ms == 1
        && is_open(d_reject.snapshot)
        && d_reject.snapshot.total_rejected == 1
        && !breaker_can_transition_half_open(cfg, d_reject.snapshot, 6999)
        && breaker_can_transition_half_open(cfg, d_reject.snapshot, 7000)
        && d_probe.allowed
        && d_probe.is_probe
        && is_half_open(d_probe.snapshot)
        && str_eq(d_probe.reason, "half_open_probe_allowed")
        && str_eq(d_probe.state_name, "half_open")
        && d_probe.snapshot.half_open_in_flight == 1
        && d_probe.snapshot.total_allowed == 1
}

pub fn test_half_open_probe_quota_and_recovery_to_closed() -> bool {
    let cfg = breaker_config_new(1, 2, 1000, 2)
    let s0 = breaker_new(0)
    let tripped = breaker_record_failure(cfg, s0, 100)

    // First probe transitions Open -> HalfOpen (in_flight = 1)
    let p1 = breaker_allow(cfg, tripped.snapshot, 1100)
    // Second probe fills quota (in_flight = 2)
    let p2 = breaker_allow(cfg, p1.snapshot, 1110)
    // Third request rejected because probe quota is exhausted
    let p3 = breaker_allow(cfg, p2.snapshot, 1120)

    // First probe succeeds -> stays HalfOpen (successes = 1, in_flight = 1)
    let r1 = breaker_record_success(cfg, p3.snapshot, 1200)
    // Second probe succeeds -> transitions HalfOpen -> Closed
    let r2 = breaker_record_success(cfg, r1.snapshot, 1300)
    // Normal traffic allowed again
    let d_after = breaker_allow(cfg, r2.snapshot, 1350)

    return p1.allowed
        && p1.is_probe
        && p2.allowed
        && p2.is_probe
        && p2.snapshot.half_open_in_flight == 2
        && !p3.allowed
        && !p3.is_probe
        && str_eq(p3.reason, "half_open_probe_quota_exhausted")
        && !r1.transitioned
        && is_half_open(r1.snapshot)
        && r1.snapshot.half_open_successes == 1
        && r1.snapshot.half_open_in_flight == 1
        && r2.transitioned
        && is_closed(r2.snapshot)
        && str_eq(r2.reason, "half_open_recovered_closed")
        && r2.snapshot.consecutive_failures == 0
        && r2.snapshot.half_open_successes == 0
        && r2.snapshot.half_open_in_flight == 0
        && d_after.allowed
        && !d_after.is_probe
        && str_eq(d_after.reason, "closed_allow")
}

pub fn test_half_open_any_failure_reopens_circuit() -> bool {
    let cfg = breaker_config_new(1, 3, 1000, 2)
    let s0 = breaker_new(0)
    let tripped = breaker_record_failure(cfg, s0, 100)
    let p1 = breaker_allow(cfg, tripped.snapshot, 1100)
    let ok1 = breaker_record_success(cfg, p1.snapshot, 1150)
    let p2 = breaker_allow(cfg, ok1.snapshot, 1200)
    let fail = breaker_record_failure(cfg, p2.snapshot, 1250)
    let d_rej = breaker_allow(cfg, fail.snapshot, 2000)

    return is_half_open(ok1.snapshot)
        && fail.transitioned
        && is_open(fail.snapshot)
        && str_eq(fail.reason, "half_open_probe_failed_open")
        && fail.snapshot.opened_at_ms == 1250
        && fail.snapshot.half_open_successes == 0
        && fail.snapshot.half_open_in_flight == 0
        && !d_rej.allowed
        && d_rej.remaining_cooldown_ms == 250
}

pub fn test_clock_regression_safety() -> bool {
    let cfg = breaker_config_new(1, 1, 5000, 1)
    let s0 = breaker_new(10000)
    let tripped = breaker_record_failure(cfg, s0, 10000)
    // Advance clock to 13000 (2000ms remaining)
    let d1 = breaker_allow(cfg, tripped.snapshot, 13000)
    // Clock regresses backwards to 5000 and even negative -100
    let d_back = breaker_allow(cfg, d1.snapshot, 5000)
    let d_neg = breaker_allow(cfg, d_back.snapshot, -100)
    // Still rejects with monotonic anchor 13000 -> 2000ms remaining
    let rem = breaker_remaining_cooldown_ms(cfg, d_neg.snapshot, 1000)

    return !d1.allowed
        && d1.remaining_cooldown_ms == 2000
        && !d_back.allowed
        && d_back.remaining_cooldown_ms == 2000
        && d_back.snapshot.last_now_ms == 13000
        && !d_neg.allowed
        && d_neg.remaining_cooldown_ms == 2000
        && d_neg.snapshot.last_now_ms == 13000
        && rem == 2000
}

pub fn test_overflow_safe_counters_and_invalid_config() -> bool {
    let max_i64 = 9223372036854775807
    let cfg = breaker_config_new(5, 2, 1000, 1)
    let near_max = BreakerSnapshot {
        state: BreakerState.Closed,
        consecutive_failures: max_i64,
        half_open_successes: 0,
        half_open_in_flight: 0,
        opened_at_ms: 0,
        last_now_ms: max_i64,
        total_allowed: max_i64,
        total_rejected: max_i64,
        total_successes: max_i64,
        total_failures: max_i64,
    }

    // Allowing and failing at i64::MAX must saturate cleanly without wrapping negative
    let d_max = breaker_allow(cfg, near_max, max_i64)
    let f_max = breaker_record_failure(cfg, d_max.snapshot, max_i64)

    // Invalid config (zero or negative fields clamped to 0) must fail closed
    let bad_cfg = breaker_config_new(0, 2, 1000, 1)
    let bad_neg = breaker_config_new(2, -1, 1000, 1)
    let s0 = breaker_new(100)
    let d_bad = breaker_allow(bad_cfg, s0, 100)

    return d_max.allowed
        && d_max.snapshot.total_allowed == max_i64
        && f_max.transitioned
        && is_open(f_max.snapshot)
        && f_max.snapshot.consecutive_failures == max_i64
        && f_max.snapshot.total_failures == max_i64
        && !is_valid_config(bad_cfg)
        && !is_valid_config(bad_neg)
        && !d_bad.allowed
        && str_eq(d_bad.reason, "invalid_config")
        && d_bad.snapshot.total_rejected == 1
}

pub fn test_open_ignores_late_outcomes_and_force_open() -> bool {
    let cfg = breaker_config_new(2, 1, 5000, 1)
    let s0 = breaker_new(1000)
    let forced = breaker_force_open(s0, 2000)

    // Late success from pre-open call must NOT close the circuit
    let late_ok = breaker_record_success(cfg, forced, 3000)
    // Late failure must NOT push opened_at_ms forward (no starvation)
    let late_fail = breaker_record_failure(cfg, late_ok.snapshot, 4000)
    // Cooldown still expires at 2000 + 5000 = 7000
    let probe = breaker_allow(cfg, late_fail.snapshot, 7000)

    let d_reset = breaker_reset(8000)
    return is_open(forced)
        && !late_ok.transitioned
        && is_open(late_ok.snapshot)
        && str_eq(late_ok.reason, "open_ignored_late_success")
        && !late_fail.transitioned
        && late_fail.snapshot.opened_at_ms == 2000
        && probe.allowed
        && probe.is_probe
        && is_half_open(probe.snapshot)
        && is_closed(d_reset)
        && d_reset.last_now_ms == 8000
}
