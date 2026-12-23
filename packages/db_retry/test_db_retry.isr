mod test_db_retry

import db_retry

pub fn test_classify_transient_sqlstates() -> bool {
    let c_ser = classify_sqlstate("40001")
    let c_dl = classify_sqlstate("40P01")
    let c_dl_lower = classify_sqlstate("40p01")
    let c_conn0 = classify_sqlstate("08000")
    let c_conn6 = classify_sqlstate("08006")
    let c_conn_ws = classify_sqlstate("  08006  ")
    let c_busy = classify_sqlstate("BUSY")
    let c_busy_ext = classify_sqlstate("SQLITE_BUSY_SNAPSHOT")
    let c_locked = classify_sqlstate("LOCKED")
    let c_locked_ext = classify_sqlstate("SQLITE_LOCKED_SHAREDCACHE")
    let c_busy_num = classify_sqlstate("5")
    let c_locked_num = classify_sqlstate("6")

    return str_eq(error_class_name(c_ser), "transient_serialization")
        && str_eq(error_class_name(c_dl), "transient_deadlock")
        && str_eq(error_class_name(c_dl_lower), "transient_deadlock")
        && str_eq(error_class_name(c_conn0), "transient_connection")
        && str_eq(error_class_name(c_conn6), "transient_connection")
        && str_eq(error_class_name(c_conn_ws), "transient_connection")
        && str_eq(error_class_name(c_busy), "transient_lock")
        && str_eq(error_class_name(c_busy_ext), "transient_lock")
        && str_eq(error_class_name(c_locked), "transient_lock")
        && str_eq(error_class_name(c_locked_ext), "transient_lock")
        && str_eq(error_class_name(c_busy_num), "transient_lock")
        && str_eq(error_class_name(c_locked_num), "transient_lock")
        && is_retryable_sqlstate("40001")
        && is_retryable_sqlstate("40P01")
        && is_retryable_sqlstate("08000")
        && is_retryable_sqlstate("08006")
        && is_retryable_sqlstate("BUSY")
        && is_retryable_sqlstate("LOCKED")
}

pub fn test_classify_fatal_and_unknown_sqlstates() -> bool {
    let c_syntax = classify_sqlstate("42601")
    let c_undef_table = classify_sqlstate("42P01")
    let c_unique = classify_sqlstate("23505")
    let c_fk = classify_sqlstate("23503")
    let c_sqlite_constraint = classify_sqlstate("SQLITE_CONSTRAINT_UNIQUE")
    let c_sqlite_err = classify_sqlstate("SQLITE_ERROR")
    let c_unknown = classify_sqlstate("99999")
    let c_empty = classify_sqlstate("")

    return str_eq(error_class_name(c_syntax), "fatal_syntax")
        && str_eq(error_class_name(c_undef_table), "fatal_syntax")
        && str_eq(error_class_name(c_unique), "fatal_constraint")
        && str_eq(error_class_name(c_fk), "fatal_constraint")
        && str_eq(error_class_name(c_sqlite_constraint), "fatal_constraint")
        && str_eq(error_class_name(c_sqlite_err), "fatal_syntax")
        && str_eq(error_class_name(c_unknown), "fatal_unknown")
        && str_eq(error_class_name(c_empty), "fatal_unknown")
        && !is_retryable_sqlstate("42601")
        && !is_retryable_sqlstate("23505")
        && !is_retryable_sqlstate("SQLITE_CONSTRAINT")
        && !is_retryable_sqlstate("99999")
        && !is_retryable_sqlstate("")
}

pub fn test_backoff_exponential_and_bounded() -> bool {
    let p_no_jitter = retry_policy_new(5, 100, 500, 0, true)
    let d1 = compute_backoff_ms(p_no_jitter, 1, 42)
    let d2 = compute_backoff_ms(p_no_jitter, 2, 42)
    let d3 = compute_backoff_ms(p_no_jitter, 3, 42)
    let d4 = compute_backoff_ms(p_no_jitter, 4, 42)
    let d5 = compute_backoff_ms(p_no_jitter, 100, 42)

    // Overflow safety with huge attempt count.
    let p_large = retry_policy_new(10, 100, 1000, 50, true)
    let d_large = compute_backoff_ms(p_large, 1000, -987654321)

    return d1 == 100
        && d2 == 200
        && d3 == 400
        && d4 == 500
        && d5 == 500
        && d_large >= 0
        && d_large <= 1000
}

pub fn test_backoff_deterministic_jitter() -> bool {
    let p = retry_policy_new(5, 100, 2000, 25, true)
    let j1a = compute_backoff_ms(p, 2, 1337)
    let j1b = compute_backoff_ms(p, 2, 1337)
    let bucket_a = deterministic_jitter_bucket(1337, 2)
    let bucket_b = deterministic_jitter_bucket(1337, 2)
    let bucket_c = deterministic_jitter_bucket(1338, 2)

    // Base exponential at attempt 2 is 200ms; 25% jitter allows [200, 250].
    return j1a == j1b
        && j1a >= 200
        && j1a <= 250
        && bucket_a == bucket_b
        && bucket_a >= 0
        && bucket_a <= 100
        && bucket_c >= 0
        && bucket_c <= 100
        && bucket_a != bucket_c
}

pub fn test_decide_retry_enforces_attempts_and_idempotency() -> bool {
    let p = retry_policy_new(3, 50, 500, 20, true)

    // Transient + idempotent + attempt < max_attempts -> retry.
    let r1 = decide_retry(p, "40001", 1, true, 77)
    let r2 = decide_retry(p, "40P01", 2, true, 77)
    // Attempt == max_attempts -> stop.
    let r3 = decide_retry(p, "40001", 3, true, 77)
    // Non-idempotent when required -> stop.
    let r_non_idem = decide_retry(p, "08006", 1, false, 77)
    // Fatal error even when idempotent -> stop.
    let r_fatal = decide_retry(p, "23505", 1, true, 77)
    // Invalid attempt -> stop.
    let r_bad_attempt = decide_retry(p, "40001", 0, true, 77)
    // Policy allowing non-idempotent retries explicitly.
    let p_lenient = retry_policy_new(3, 50, 500, 0, false)
    let r_lenient = decide_retry(p_lenient, "BUSY", 1, false, 77)
    // Zero max_attempts fails closed.
    let p_zero = retry_policy_new(0, 50, 500, 0, true)
    let r_zero = decide_retry(p_zero, "40001", 1, true, 77)

    return r1.should_retry
        && r1.next_attempt == 2
        && r1.delay_ms >= 50
        && r1.delay_ms <= 60
        && str_eq(r1.reason, "retry_transient")
        && r2.should_retry
        && r2.next_attempt == 3
        && !r3.should_retry
        && str_eq(r3.reason, "max_attempts_exceeded")
        && !r_non_idem.should_retry
        && str_eq(r_non_idem.reason, "non_idempotent_operation")
        && !r_fatal.should_retry
        && str_eq(r_fatal.reason, "non_transient_error")
        && !r_bad_attempt.should_retry
        && str_eq(r_bad_attempt.reason, "invalid_attempt")
        && r_lenient.should_retry
        && !r_zero.should_retry
        && str_eq(r_zero.reason, "invalid_policy")
}

pub fn test_idempotency_key_validation() -> bool {
    let ok1 = validate_idempotency_key("req-2026-12-23:abc_123.45")
    let ok2 = validate_idempotency_key("12345678")
    let bad_empty = validate_idempotency_key("")
    let bad_short = validate_idempotency_key("abc123")
    let bad_space = validate_idempotency_key("valid key 123")
    let bad_slash = validate_idempotency_key("req/12345678")
    let bad_semi = validate_idempotency_key("req;12345678")
    let bad_nl = validate_idempotency_key("req12345\n678")
    let custom_ok = validate_idempotency_key_bounds("abcd", 4, 8)
    let custom_long = validate_idempotency_key_bounds("abcdefghi", 4, 8)
    let custom_bounds = validate_idempotency_key_bounds("abcd", 8, 4)

    return ok1.valid
        && str_eq(ok1.reason, "ok")
        && ok2.valid
        && is_valid_idempotency_key("order:9f8e7d6c-5b4a")
        && !bad_empty.valid
        && str_eq(bad_empty.reason, "empty_key")
        && !bad_short.valid
        && str_eq(bad_short.reason, "key_too_short")
        && !bad_space.valid
        && str_eq(bad_space.reason, "invalid_character")
        && !bad_slash.valid
        && !bad_semi.valid
        && !bad_nl.valid
        && custom_ok.valid
        && !custom_long.valid
        && str_eq(custom_long.reason, "key_too_long")
        && !custom_bounds.valid
        && str_eq(custom_bounds.reason, "invalid_bounds")
}

pub fn test_decide_retry_with_key() -> bool {
    let p = default_retry_policy()
    let r_ok = decide_retry_with_key(p, "40001", 1, true, "idem_key_0001", 99)
    let r_bad_key = decide_retry_with_key(p, "40001", 1, true, "bad!", 99)
    let r_fatal = decide_retry_with_key(p, "42601", 1, true, "idem_key_0001", 99)

    return r_ok.should_retry
        && str_eq(r_ok.reason, "retry_transient")
        && !r_bad_key.should_retry
        && str_eq(r_bad_key.reason, "invalid_idempotency_key")
        && !r_fatal.should_retry
        && str_eq(r_fatal.reason, "non_transient_error")
}
