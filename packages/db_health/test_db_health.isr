mod test_db_health

import db_health

pub fn test_initial_closed_allows_and_counts() -> bool {
    let cfg = db_circuit_config_new(3, 5000, 2, 2)
    let cb0 = db_circuit_new(cfg)
    let d1 = db_circuit_allow(cb0, 1000)
    let cb1 = db_circuit_record_success(d1.breaker)
    return d1.allowed
        && cb1.state == 0
        && str_eq(circuit_state_code_name(cb1.state), "closed")
        && circuit_state_code(CircuitState.Closed) == 0
        && circuit_state_code(CircuitState.Open) == 1
        && circuit_state_code(CircuitState.HalfOpen) == 2
        && str_eq(circuit_state_name(CircuitState.HalfOpen), "half_open")
        && cb1.total_requests == 1
        && cb1.total_allowed == 1
        && cb1.total_rejected == 0
        && cb1.total_successes == 1
        && cb1.total_errors == 0
        && cb1.consecutive_failures == 0
}

pub fn test_trip_open_after_threshold_and_cooldown() -> bool {
    let cfg = db_circuit_config_new(3, 5000, 2, 1)
    let cb0 = db_circuit_new(cfg)
    let cb1 = db_circuit_record_failure(cb0, 1000)
    let cb2 = db_circuit_record_failure(cb1, 1100)
    if cb2.state != 0 {
        return false
    }
    let cb3 = db_circuit_record_failure(cb2, 1200)
    if cb3.state != 1 || cb3.total_trips != 1 || cb3.opened_at_ms != 1200 {
        return false
    }
    // Before cooldown elapses: rejected
    let d_early = db_circuit_allow(cb3, 6199)
    if d_early.allowed || d_early.breaker.state != 1 || d_early.breaker.total_rejected != 1 {
        return false
    }
    // Clock moves backwards: fail-closed
    let d_back = db_circuit_allow(d_early.breaker, 1000)
    if d_back.allowed || d_back.breaker.state != 1 {
        return false
    }
    // Stale success while Open does not close breaker
    let cb_stale = db_circuit_record_success(d_back.breaker)
    if cb_stale.state != 1 {
        return false
    }
    // Exactly at cooldown boundary (1200 + 5000 = 6200): enters HalfOpen and consumes probe 1
    let d_half = db_circuit_allow(cb_stale, 6200)
    return d_half.allowed
        && d_half.breaker.state == 2
        && str_eq(circuit_state_code_name(d_half.breaker.state), "half_open")
        && d_half.breaker.half_open_probes_used == 1
}

pub fn test_half_open_probe_budget_and_close() -> bool {
    let cfg = db_circuit_config_new(1, 1000, 2, 2)
    let cb0 = db_circuit_new(cfg)
    let cb_open = db_circuit_record_failure(cb0, 100)
    let d1 = db_circuit_allow(cb_open, 1100)
    let d2 = db_circuit_allow(d1.breaker, 1110)
    // 3rd probe exceeds half_open_max_probes = 2
    let d3 = db_circuit_allow(d2.breaker, 1120)
    if !d1.allowed || !d2.allowed || d3.allowed {
        return false
    }
    if d3.breaker.half_open_probes_used != 2 || d3.breaker.total_rejected != 1 {
        return false
    }
    let cb_s1 = db_circuit_record_success(d3.breaker)
    if cb_s1.state != 2 || cb_s1.consecutive_successes != 1 {
        return false
    }
    let cb_closed = db_circuit_record_success(cb_s1)
    return cb_closed.state == 0
        && cb_closed.consecutive_successes == 0
        && cb_closed.half_open_probes_used == 0
}

pub fn test_half_open_failure_retrips_open() -> bool {
    let cfg = db_circuit_config_new(1, 1000, 2, 2)
    let cb0 = db_circuit_new(cfg)
    let cb_open = db_circuit_record_failure(cb0, 100)
    let d1 = db_circuit_allow(cb_open, 1100)
    let cb_reopen = db_circuit_record_failure(d1.breaker, 1200)
    return cb_reopen.state == 1
        && cb_reopen.total_trips == 2
        && cb_reopen.opened_at_ms == 1200
        && cb_reopen.half_open_probes_used == 0
}

pub fn test_overflow_safe_counters_and_clamping() -> bool {
    let max_i64 = 9223372036854775807
    if saturating_inc(max_i64) != max_i64 {
        return false
    }
    if saturating_inc(-5) != 1 {
        return false
    }
    if saturating_add(max_i64 - 2, 10) != max_i64 {
        return false
    }
    if saturating_add(3, 4) != 7 {
        return false
    }
    let cfg = db_circuit_config_new(0, -100, 0, -3)
    return cfg.failure_threshold == 1
        && cfg.cooldown_ms == 0
        && cfg.half_open_max_probes == 1
        && cfg.half_open_success_threshold == 1
}

pub fn test_prometheus_formatter() -> bool {
    let cfg = db_circuit_config_new(2, 1000, 1, 1)
    let cb0 = db_circuit_new(cfg)
    let cb1 = db_circuit_record_failure(cb0, 100)
    let cb2 = db_circuit_record_failure(cb1, 200)
    let text = format_db_health_metrics(cb2, 4, 12, "primary")
    let has_state = str_contains(text, "# TYPE db_circuit_state gauge\ndb_circuit_state{db=\"primary\"} 1\n")
    let has_active = str_contains(text, "# TYPE db_pool_active gauge\ndb_pool_active{db=\"primary\"} 4\n")
    let has_idle = str_contains(text, "# TYPE db_pool_idle gauge\ndb_pool_idle{db=\"primary\"} 12\n")
    let has_errs = str_contains(text, "# TYPE db_query_errors_total counter\ndb_query_errors_total{db=\"primary\"} 2\n")
    let plain = format_db_health_metrics(cb2, -1, -2, "")
    let plain_ok = str_contains(plain, "db_pool_active 0\n") && str_contains(plain, "db_pool_idle 0\n")
    let esc = format_db_health_metrics(cb2, 1, 1, "a\"b\\c\nd")
    let esc_ok = str_contains(esc, "db_circuit_state{db=\"a\\\"b\\\\c\\nd\"} 1\n")
    return has_state && has_active && has_idle && has_errs && plain_ok && esc_ok
}
