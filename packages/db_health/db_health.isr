mod db_health

pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

pub struct DbCircuitConfig {
    failure_threshold: i64,
    cooldown_ms: i64,
    half_open_max_probes: i64,
    half_open_success_threshold: i64,
}

pub struct DbCircuitBreaker {
    state: i64,
    config: DbCircuitConfig,
    consecutive_failures: i64,
    consecutive_successes: i64,
    opened_at_ms: i64,
    half_open_probes_used: i64,
    total_requests: i64,
    total_allowed: i64,
    total_rejected: i64,
    total_successes: i64,
    total_errors: i64,
    total_trips: i64,
}

pub struct DbAllowDecision {
    breaker: DbCircuitBreaker,
    allowed: bool,
}

fn i64_max_val() -> i64 {
    return 9223372036854775807
}

fn clamp_non_neg(value: i64) -> i64 {
    if value < 0 {
        return 0
    }
    return value
}

fn clamp_min_one(value: i64) -> i64 {
    if value < 1 {
        return 1
    }
    return value
}

// Overflow-safe saturating increment for non-negative counters.
pub fn saturating_inc(value: i64) -> i64 {
    let safe = clamp_non_neg(value)
    if safe >= i64_max_val() {
        return i64_max_val()
    }
    return safe + 1
}

// Overflow-safe saturating addition for non-negative counters.
pub fn saturating_add(a: i64, b: i64) -> i64 {
    let sa = clamp_non_neg(a)
    let sb = clamp_non_neg(b)
    if sa > (i64_max_val() - sb) {
        return i64_max_val()
    }
    return sa + sb
}

// Returns the numeric Prometheus gauge code for a circuit state:
// Closed = 0, Open = 1, HalfOpen = 2.
pub fn circuit_state_code(state: CircuitState) -> i64 {
    return match state {
        CircuitState.Closed => 0,
        CircuitState.Open => 1,
        CircuitState.HalfOpen => 2,
    }
}

// Returns the typed CircuitState enum for a numeric code (defaults to Closed).
pub fn circuit_state_from_code(code: i64) -> CircuitState {
    if code == 1 {
        return CircuitState.Open
    }
    if code == 2 {
        return CircuitState.HalfOpen
    }
    return CircuitState.Closed
}

// Returns the canonical lowercase name for a circuit state.
pub fn circuit_state_name(state: CircuitState) -> str {
    return match state {
        CircuitState.Closed => "closed",
        CircuitState.Open => "open",
        CircuitState.HalfOpen => "half_open",
    }
}

// Returns the canonical lowercase name for a numeric circuit state code.
pub fn circuit_state_code_name(code: i64) -> str {
    return circuit_state_name(circuit_state_from_code(code))
}

// Constructs a validated circuit breaker configuration.
// Thresholds and probe budget are clamped to >= 1; cooldown_ms is clamped to >= 0.
pub fn db_circuit_config_new(
    failure_threshold: i64,
    cooldown_ms: i64,
    half_open_max_probes: i64,
    half_open_success_threshold: i64,
) -> DbCircuitConfig {
    return DbCircuitConfig {
        failure_threshold: clamp_min_one(failure_threshold),
        cooldown_ms: clamp_non_neg(cooldown_ms),
        half_open_max_probes: clamp_min_one(half_open_max_probes),
        half_open_success_threshold: clamp_min_one(half_open_success_threshold),
    }
}

// Initializes a new DB circuit breaker in the Closed state with zeroed counters.
pub fn db_circuit_new(config: DbCircuitConfig) -> DbCircuitBreaker {
    return DbCircuitBreaker {
        state: 0,
        config: config,
        consecutive_failures: 0,
        consecutive_successes: 0,
        opened_at_ms: 0,
        half_open_probes_used: 0,
        total_requests: 0,
        total_allowed: 0,
        total_rejected: 0,
        total_successes: 0,
        total_errors: 0,
        total_trips: 0,
    }
}

// Overflow-safe check for (now_ms - opened_at_ms) >= cooldown_ms.
// If the clock moves backwards (now_ms < opened_at_ms), stays fail-closed.
fn is_cooldown_elapsed(opened_at_ms: i64, cooldown_ms: i64, now_ms: i64) -> bool {
    if now_ms < opened_at_ms {
        return false
    }
    if cooldown_ms <= 0 {
        return true
    }
    if opened_at_ms < 0 && now_ms >= 0 {
        // cooldown_ms > 0 and opened_at_ms < 0, so addition cannot overflow i64.
        return now_ms >= (cooldown_ms + opened_at_ms)
    }
    // Same sign and now_ms >= opened_at_ms, so subtraction cannot overflow i64.
    return (now_ms - opened_at_ms) >= cooldown_ms
}

// Evaluates whether a DB operation at `now_ms` is allowed.
// Transitions Open -> HalfOpen when cooldown has elapsed, and enforces
// half_open_max_probes while in HalfOpen.
pub fn db_circuit_allow(cb: DbCircuitBreaker, now_ms: i64) -> DbAllowDecision {
    let reqs = saturating_inc(cb.total_requests)
    let code = cb.state
    if code == 0 {
        let next = DbCircuitBreaker {
            state: 0,
            config: cb.config,
            consecutive_failures: cb.consecutive_failures,
            consecutive_successes: cb.consecutive_successes,
            opened_at_ms: cb.opened_at_ms,
            half_open_probes_used: 0,
            total_requests: reqs,
            total_allowed: saturating_inc(cb.total_allowed),
            total_rejected: cb.total_rejected,
            total_successes: cb.total_successes,
            total_errors: cb.total_errors,
            total_trips: cb.total_trips,
        }
        return DbAllowDecision { breaker: next, allowed: true }
    }
    if code == 1 {
        if is_cooldown_elapsed(cb.opened_at_ms, cb.config.cooldown_ms, now_ms) {
            let next = DbCircuitBreaker {
                state: 2,
                config: cb.config,
                consecutive_failures: cb.consecutive_failures,
                consecutive_successes: 0,
                opened_at_ms: cb.opened_at_ms,
                half_open_probes_used: 1,
                total_requests: reqs,
                total_allowed: saturating_inc(cb.total_allowed),
                total_rejected: cb.total_rejected,
                total_successes: cb.total_successes,
                total_errors: cb.total_errors,
                total_trips: cb.total_trips,
            }
            return DbAllowDecision { breaker: next, allowed: true }
        }
        let next = DbCircuitBreaker {
            state: 1,
            config: cb.config,
            consecutive_failures: cb.consecutive_failures,
            consecutive_successes: cb.consecutive_successes,
            opened_at_ms: cb.opened_at_ms,
            half_open_probes_used: cb.half_open_probes_used,
            total_requests: reqs,
            total_allowed: cb.total_allowed,
            total_rejected: saturating_inc(cb.total_rejected),
            total_successes: cb.total_successes,
            total_errors: cb.total_errors,
            total_trips: cb.total_trips,
        }
        return DbAllowDecision { breaker: next, allowed: false }
    }
    if cb.half_open_probes_used < cb.config.half_open_max_probes {
        let next = DbCircuitBreaker {
            state: 2,
            config: cb.config,
            consecutive_failures: cb.consecutive_failures,
            consecutive_successes: cb.consecutive_successes,
            opened_at_ms: cb.opened_at_ms,
            half_open_probes_used: saturating_inc(cb.half_open_probes_used),
            total_requests: reqs,
            total_allowed: saturating_inc(cb.total_allowed),
            total_rejected: cb.total_rejected,
            total_successes: cb.total_successes,
            total_errors: cb.total_errors,
            total_trips: cb.total_trips,
        }
        return DbAllowDecision { breaker: next, allowed: true }
    }
    let next = DbCircuitBreaker {
        state: 2,
        config: cb.config,
        consecutive_failures: cb.consecutive_failures,
        consecutive_successes: cb.consecutive_successes,
        opened_at_ms: cb.opened_at_ms,
        half_open_probes_used: cb.half_open_probes_used,
        total_requests: reqs,
        total_allowed: cb.total_allowed,
        total_rejected: saturating_inc(cb.total_rejected),
        total_successes: cb.total_successes,
        total_errors: cb.total_errors,
        total_trips: cb.total_trips,
    }
    return DbAllowDecision { breaker: next, allowed: false }
}

// Records a successful DB operation.
// In Closed, resets consecutive_failures.
// In HalfOpen, closes the breaker once half_open_success_threshold is reached.
// In Open, records total_successes but stays Open (ignores stale completions).
pub fn db_circuit_record_success(cb: DbCircuitBreaker) -> DbCircuitBreaker {
    let succ_total = saturating_inc(cb.total_successes)
    let code = cb.state
    if code == 0 {
        return DbCircuitBreaker {
            state: 0,
            config: cb.config,
            consecutive_failures: 0,
            consecutive_successes: 0,
            opened_at_ms: cb.opened_at_ms,
            half_open_probes_used: 0,
            total_requests: cb.total_requests,
            total_allowed: cb.total_allowed,
            total_rejected: cb.total_rejected,
            total_successes: succ_total,
            total_errors: cb.total_errors,
            total_trips: cb.total_trips,
        }
    }
    if code == 2 {
        let next_succ = saturating_inc(cb.consecutive_successes)
        if next_succ >= cb.config.half_open_success_threshold {
            return DbCircuitBreaker {
                state: 0,
                config: cb.config,
                consecutive_failures: 0,
                consecutive_successes: 0,
                opened_at_ms: 0,
                half_open_probes_used: 0,
                total_requests: cb.total_requests,
                total_allowed: cb.total_allowed,
                total_rejected: cb.total_rejected,
                total_successes: succ_total,
                total_errors: cb.total_errors,
                total_trips: cb.total_trips,
            }
        }
        return DbCircuitBreaker {
            state: 2,
            config: cb.config,
            consecutive_failures: cb.consecutive_failures,
            consecutive_successes: next_succ,
            opened_at_ms: cb.opened_at_ms,
            half_open_probes_used: cb.half_open_probes_used,
            total_requests: cb.total_requests,
            total_allowed: cb.total_allowed,
            total_rejected: cb.total_rejected,
            total_successes: succ_total,
            total_errors: cb.total_errors,
            total_trips: cb.total_trips,
        }
    }
    return DbCircuitBreaker {
        state: 1,
        config: cb.config,
        consecutive_failures: cb.consecutive_failures,
        consecutive_successes: 0,
        opened_at_ms: cb.opened_at_ms,
        half_open_probes_used: cb.half_open_probes_used,
        total_requests: cb.total_requests,
        total_allowed: cb.total_allowed,
        total_rejected: cb.total_rejected,
        total_successes: succ_total,
        total_errors: cb.total_errors,
        total_trips: cb.total_trips,
    }
}

// Records a failed DB operation at `now_ms`.
// In Closed, trips to Open when consecutive_failures reaches failure_threshold.
// In HalfOpen, immediately re-trips to Open and resets probe budget.
// In Open, increments failure counters while preserving opened_at_ms.
pub fn db_circuit_record_failure(cb: DbCircuitBreaker, now_ms: i64) -> DbCircuitBreaker {
    let err_total = saturating_inc(cb.total_errors)
    let next_fail = saturating_inc(cb.consecutive_failures)
    let code = cb.state
    if code == 0 {
        if next_fail >= cb.config.failure_threshold {
            return DbCircuitBreaker {
                state: 1,
                config: cb.config,
                consecutive_failures: next_fail,
                consecutive_successes: 0,
                opened_at_ms: now_ms,
                half_open_probes_used: 0,
                total_requests: cb.total_requests,
                total_allowed: cb.total_allowed,
                total_rejected: cb.total_rejected,
                total_successes: cb.total_successes,
                total_errors: err_total,
                total_trips: saturating_inc(cb.total_trips),
            }
        }
        return DbCircuitBreaker {
            state: 0,
            config: cb.config,
            consecutive_failures: next_fail,
            consecutive_successes: 0,
            opened_at_ms: cb.opened_at_ms,
            half_open_probes_used: 0,
            total_requests: cb.total_requests,
            total_allowed: cb.total_allowed,
            total_rejected: cb.total_rejected,
            total_successes: cb.total_successes,
            total_errors: err_total,
            total_trips: cb.total_trips,
        }
    }
    if code == 2 {
        return DbCircuitBreaker {
            state: 1,
            config: cb.config,
            consecutive_failures: next_fail,
            consecutive_successes: 0,
            opened_at_ms: now_ms,
            half_open_probes_used: 0,
            total_requests: cb.total_requests,
            total_allowed: cb.total_allowed,
            total_rejected: cb.total_rejected,
            total_successes: cb.total_successes,
            total_errors: err_total,
            total_trips: saturating_inc(cb.total_trips),
        }
    }
    return DbCircuitBreaker {
        state: 1,
        config: cb.config,
        consecutive_failures: next_fail,
        consecutive_successes: 0,
        opened_at_ms: cb.opened_at_ms,
        half_open_probes_used: 0,
        total_requests: cb.total_requests,
        total_allowed: cb.total_allowed,
        total_rejected: cb.total_rejected,
        total_successes: cb.total_successes,
        total_errors: err_total,
        total_trips: cb.total_trips,
    }
}

fn prom_escape_label_value(value: str) -> str {
    let s1 = str_replace(value, "\\", "\\\\")
    let s2 = str_replace(s1, "\n", "\\n")
    return str_replace(s2, "\"", "\\\"")
}

fn prom_db_label(db_name: str) -> str {
    if str_len(db_name) == 0 {
        return ""
    }
    let esc = prom_escape_label_value(db_name)
    return str_concat(str_concat("db=\"", esc), "\"")
}

fn prom_metric_block(
    name: str,
    help_text: str,
    metric_type: str,
    labels: str,
    value: i64,
) -> str {
    let h = str_concat(str_concat("# HELP ", name), str_concat(" ", help_text))
    let t = str_concat(str_concat("# TYPE ", name), str_concat(" ", metric_type))
    let v = i64_to_str(value)
    let mut sample = str_concat(str_concat(name, " "), v)
    if str_len(labels) > 0 {
        let labeled = str_concat(str_concat(name, "{"), str_concat(labels, "}"))
        sample = str_concat(str_concat(labeled, " "), v)
    }
    return str_concat(str_concat(h, "\n"), str_concat(str_concat(t, "\n"), str_concat(sample, "\n")))
}

// Formats DB circuit breaker and connection pool metrics in Prometheus text exposition format.
// Emits: db_circuit_state, db_pool_active, db_pool_idle, db_query_errors_total.
pub fn format_db_health_metrics(
    cb: DbCircuitBreaker,
    pool_active: i64,
    pool_idle: i64,
    db_name: str,
) -> str {
    let labels = prom_db_label(db_name)
    let b1 = prom_metric_block(
        "db_circuit_state",
        "Database circuit breaker state (0=closed, 1=open, 2=half_open)",
        "gauge",
        labels,
        cb.state,
    )
    let b2 = prom_metric_block(
        "db_pool_active",
        "Number of active database pool connections",
        "gauge",
        labels,
        clamp_non_neg(pool_active),
    )
    let b3 = prom_metric_block(
        "db_pool_idle",
        "Number of idle database pool connections",
        "gauge",
        labels,
        clamp_non_neg(pool_idle),
    )
    let b4 = prom_metric_block(
        "db_query_errors_total",
        "Total database query errors recorded by the circuit breaker",
        "counter",
        labels,
        cb.total_errors,
    )
    return str_concat(str_concat(b1, b2), str_concat(b3, b4))
}
