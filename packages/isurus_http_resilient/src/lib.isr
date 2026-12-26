mod isurus_http_resilient

#[derive(Json)]
pub struct CircuitState {
    phase: str,
    consecutive_failures: i64,
    failure_threshold: i64,
    opened_at_ms: i64,
    cooldown_ms: i64,
}

pub fn is_retryable_status(status: i64) -> bool {
    return status == 429 || status == 502 || status == 503 || status == 504
}

pub fn compute_backoff_ms(attempt: i64, base_ms: i64, max_ms: i64) -> i64
    pre attempt >= 0 && base_ms > 0 && max_ms >= base_ms
    post (delay) => delay >= base_ms && delay <= max_ms
{
    let mut d: i64 = base_ms
    let mut i: i64 = 0
    while i < attempt && d < max_ms {
        if d > max_ms / 2 {
            d = max_ms
        } else {
            d = d * 2
        }
        i = i + 1
    }
    if d > max_ms {
        return max_ms
    }
    return d
}

pub fn circuit_new(failure_threshold: i64, cooldown_ms: i64) -> CircuitState
    pre failure_threshold > 0 && cooldown_ms > 0
{
    return CircuitState {
        phase: "Closed",
        consecutive_failures: 0,
        failure_threshold: failure_threshold,
        opened_at_ms: 0,
        cooldown_ms: cooldown_ms,
    }
}

pub fn circuit_allow_request(st: CircuitState, now_ms: i64) -> bool {
    if str_eq(st.phase, "Closed") || str_eq(st.phase, "HalfOpen") {
        return true
    }
    return now_ms >= st.opened_at_ms + st.cooldown_ms
}

pub fn circuit_record_failure(st: CircuitState, now_ms: i64) -> CircuitState {
    let fails: i64 = st.consecutive_failures + 1
    if fails >= st.failure_threshold {
        return CircuitState {
            phase: "Open",
            consecutive_failures: fails,
            failure_threshold: st.failure_threshold,
            opened_at_ms: now_ms,
            cooldown_ms: st.cooldown_ms,
        }
    }
    return CircuitState {
        phase: st.phase,
        consecutive_failures: fails,
        failure_threshold: st.failure_threshold,
        opened_at_ms: st.opened_at_ms,
        cooldown_ms: st.cooldown_ms,
    }
}

pub fn circuit_record_success(st: CircuitState) -> CircuitState {
    return CircuitState {
        phase: "Closed",
        consecutive_failures: 0,
        failure_threshold: st.failure_threshold,
        opened_at_ms: 0,
        cooldown_ms: st.cooldown_ms,
    }
}

pub fn is_safe_header_value(val: str) -> bool {
    return !val.contains("\r") && !val.contains("\n") && !val.is_empty()
}

pub fn validate_idempotency_key(key: str) -> res[str, str] {
    if key.is_empty() || str_len(key) > 128 {
        return Err("idempotency key length must be 1..=128")
    }
    if key.contains("\r") || key.contains("\n") || key.contains(" ") {
        return Err("idempotency key contains forbidden characters")
    }
    return Ok(key)
}

pub fn test_retryable_status_and_backoff() {
    assert(is_retryable_status(429))
    assert(is_retryable_status(503))
    assert(!is_retryable_status(400))
    assert(!is_retryable_status(200))
    assert_eq(compute_backoff_ms(0, 100, 5000), 100)
    assert_eq(compute_backoff_ms(1, 100, 5000), 200)
    assert_eq(compute_backoff_ms(3, 100, 5000), 800)
    assert_eq(compute_backoff_ms(10, 100, 5000), 5000)
}

pub fn test_circuit_breaker_lifecycle() {
    let c0 = circuit_new(2, 5000)
    assert(circuit_allow_request(c0, 1000))
    let c1 = circuit_record_failure(c0, 1000)
    assert_str_eq(c1.phase, "Closed")
    let c2 = circuit_record_failure(c1, 1100)
    assert_str_eq(c2.phase, "Open")
    assert(!circuit_allow_request(c2, 3000))
    assert(circuit_allow_request(c2, 6100))
    let c3 = circuit_record_success(c2)
    assert_str_eq(c3.phase, "Closed")
    assert_eq(c3.consecutive_failures, 0)
}

pub fn test_header_and_idempotency_guards() {
    assert(is_safe_header_value("application/json"))
    assert(!is_safe_header_value("bad\r\nX-Inject: 1"))
    assert(!is_safe_header_value(""))
    assert(validate_idempotency_key("idem-order-101").is_ok())
    assert(validate_idempotency_key("bad key").is_err())
    assert(validate_idempotency_key("").is_err())
}

pub fn test_circuit_json_roundtrip() {
    let c = circuit_new(3, 2000)
    let j = CircuitState_to_json(c)
    assert(j.contains("\"phase\":\"Closed\""))
    assert(j.contains("\"failure_threshold\":3"))
}
