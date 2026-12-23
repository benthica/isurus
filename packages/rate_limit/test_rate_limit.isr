mod test_rate_limit

import lib

pub fn test_token_bucket_basic_consume_and_exhaust() -> bool {
    let b0 = token_bucket_new(5, 2, 1000)
    let r1 = token_bucket_consume(b0, 1000, 3)
    if !r1.allowed || r1.remaining != 2 || r1.retry_after_ms != 0 || !str_eq(r1.err, "") {
        return false
    }
    let r2 = token_bucket_consume(r1.bucket, 1000, 2)
    if !r2.allowed || r2.remaining != 0 {
        return false
    }
    let r3 = token_bucket_consume(r2.bucket, 1000, 1)
    return !r3.allowed
        && r3.remaining == 0
        && r3.bucket.tokens == 0
        && r3.retry_after_ms == 500
        && str_eq(r3.err, "rate_limited")
}

pub fn test_token_bucket_fractional_refill_precision() -> bool {
    let b0 = token_bucket_with_tokens(10, 0, 2, 1000)
    // 2 tokens/sec = 1 token per 500ms.
    let r1 = token_bucket_refill(b0, 1250)
    if !r1.allowed || r1.remaining != 0 || r1.bucket.rem_num != 500 {
        return false
    }
    // Another 250ms completes the 1st token.
    let r2 = token_bucket_refill(r1.bucket, 1500)
    if !r2.allowed || r2.remaining != 1 || r2.bucket.rem_num != 0 {
        return false
    }
    // Retry-after for 1 token when partially accumulated (250ms into 500ms).
    let r3 = token_bucket_consume(r2.bucket, 1750, 2)
    return !r3.allowed
        && r3.remaining == 1
        && r3.retry_after_ms == 250
        && str_eq(r3.err, "rate_limited")
}

pub fn test_token_bucket_refill_caps_at_capacity() -> bool {
    let b0 = token_bucket_with_tokens(4, 1, 10, 0)
    let r1 = token_bucket_refill(b0, 60000)
    return r1.allowed
        && r1.remaining == 4
        && r1.bucket.tokens == 4
        && r1.bucket.rem_num == 0
}

pub fn test_token_bucket_overflow_safety() -> bool {
    let huge_rate: i64 = 9000000000000000000
    let huge_elapsed: i64 = 1000000000000
    let b0 = token_bucket_with_tokens(100, 0, huge_rate, 0)
    let r1 = token_bucket_refill(b0, huge_elapsed)
    if !r1.allowed || r1.remaining != 100 || r1.bucket.tokens != 100 {
        return false
    }
    // Also test sub-second overflow path with huge rate.
    let b1 = token_bucket_with_tokens(100, 0, huge_rate, 0)
    let r2 = token_bucket_refill(b1, 1)
    if !r2.allowed || r2.remaining != 100 || r2.bucket.tokens != 100 {
        return false
    }
    // Huge capacity with small elapsed should not overflow.
    let b2 = token_bucket_with_tokens(9000000000000000000, 0, 10, 0)
    let r3 = token_bucket_refill(b2, 5000)
    return r3.allowed && r3.remaining == 50
}

pub fn test_token_bucket_clock_regression_fail_closed() -> bool {
    let b0 = token_bucket_with_tokens(5, 2, 10, 10000)
    let r_refill = token_bucket_refill(b0, 9999)
    let r_consume = token_bucket_consume(b0, 5000, 1)
    return !r_refill.allowed
        && str_eq(r_refill.err, "clock_regression")
        && r_refill.bucket.last_refill_ms == 10000
        && r_refill.bucket.tokens == 2
        && !r_consume.allowed
        && str_eq(r_consume.err, "clock_regression")
        && r_consume.bucket.last_refill_ms == 10000
        && r_consume.bucket.tokens == 2
}

pub fn test_token_bucket_invalid_inputs_and_zero_rate() -> bool {
    let b_zero_cap = token_bucket_new(0, 5, 100)
    let r_cap = token_bucket_consume(b_zero_cap, 100, 1)

    let b_norm = token_bucket_new(5, 0, 100)
    let r_neg_cost = token_bucket_consume(b_norm, 100, -1)
    let r_too_big = token_bucket_consume(b_norm, 100, 6)
    let r_zero_cost = token_bucket_consume(b_norm, 100, 0)
    let r_exhaust = token_bucket_consume(b_norm, 100, 5)
    let r_no_refill = token_bucket_consume(r_exhaust.bucket, 5000, 1)

    return !r_cap.allowed && str_eq(r_cap.err, "invalid_capacity")
        && !r_neg_cost.allowed && str_eq(r_neg_cost.err, "invalid_cost")
        && !r_too_big.allowed && str_eq(r_too_big.err, "cost_exceeds_capacity")
        && r_zero_cost.allowed && r_zero_cost.remaining == 5
        && r_exhaust.allowed && r_exhaust.remaining == 0
        && !r_no_refill.allowed && r_no_refill.retry_after_ms == -1 && str_eq(r_no_refill.err, "rate_limited")
}

pub fn test_fixed_window_consume_rollover_and_reset() -> bool {
    let w0 = fixed_window_new(3, 1000, 100)
    let r1 = fixed_window_consume(w0, 100, 1)
    let r2 = fixed_window_consume(r1.window, 500, 2)
    let r3 = fixed_window_consume(r2.window, 900, 1)
    if !r1.allowed || r1.remaining != 2 {
        return false
    }
    if !r2.allowed || r2.remaining != 0 || r2.reset_at_ms != 1100 {
        return false
    }
    if r3.allowed || r3.remaining != 0 || r3.retry_after_ms != 200 || !str_eq(r3.err, "rate_limited") {
        return false
    }
    // Window expires at 1100 (elapsed == 1000 >= window_ms).
    let r4 = fixed_window_consume(r3.window, 1100, 1)
    if !r4.allowed || r4.remaining != 2 || r4.window.window_start_ms != 1100 {
        return false
    }
    // Explicit reset clears counter.
    let w_reset = fixed_window_reset(r4.window, 1200)
    let r5 = fixed_window_consume(w_reset, 1200, 3)
    return w_reset.count == 0
        && w_reset.window_start_ms == 1200
        && r5.allowed
        && r5.remaining == 0
}

pub fn test_fixed_window_clock_regression_and_invalid_config() -> bool {
    let w0 = fixed_window_new(2, 1000, 5000)
    let r1 = fixed_window_consume(w0, 5100, 1)
    let r_back = fixed_window_consume(r1.window, 4999, 1)
    let w_bad = fixed_window_new(0, 1000, 0)
    let r_bad = fixed_window_consume(w_bad, 10, 1)
    let r_neg_cost = fixed_window_consume(r1.window, 5200, -2)
    return !r_back.allowed
        && str_eq(r_back.err, "clock_regression")
        && r_back.window.count == 1
        && r_back.window.window_start_ms == 5000
        && !r_bad.allowed
        && str_eq(r_bad.err, "invalid_config")
        && !r_neg_cost.allowed
        && str_eq(r_neg_cost.err, "invalid_cost")
}

pub fn test_header_formatters_and_ceil_seconds() -> bool {
    let ceil_ok = ceil_ms_to_sec(-50) == 0
        && ceil_ms_to_sec(0) == 0
        && ceil_ms_to_sec(1) == 1
        && ceil_ms_to_sec(1000) == 1
        && ceil_ms_to_sec(1001) == 2
        && ceil_ms_to_sec(9223372036854775807) == 9223372036854776

    let single_ok = str_eq(format_retry_after_header(1500), "Retry-After: 2")
        && str_eq(format_retry_after_header(-1), "Retry-After: 0")
        && str_eq(format_ratelimit_limit_header(100), "RateLimit-Limit: 100")
        && str_eq(format_ratelimit_remaining_header(-3), "RateLimit-Remaining: 0")
        && str_eq(format_ratelimit_reset_header(2001), "RateLimit-Reset: 3")
        && str_eq(format_x_ratelimit_limit_header(60), "X-RateLimit-Limit: 60")
        && str_eq(format_x_ratelimit_remaining_header(12), "X-RateLimit-Remaining: 12")
        && str_eq(format_x_ratelimit_reset_header(1700000060), "X-RateLimit-Reset: 1700000060")

    let allow_hdrs = format_rate_limit_headers(10, 7, 0, true)
    let deny_hdrs = format_rate_limit_headers(10, 0, 1200, false)
    let x_deny_hdrs = format_x_rate_limit_headers(10, 0, 500, false)

    let vec_ok = allow_hdrs.len() == 2
        && str_eq(allow_hdrs[0], "RateLimit-Limit: 10")
        && str_eq(allow_hdrs[1], "RateLimit-Remaining: 7")
        && deny_hdrs.len() == 3
        && str_eq(deny_hdrs[2], "Retry-After: 2")
        && x_deny_hdrs.len() == 3
        && str_eq(x_deny_hdrs[0], "X-RateLimit-Limit: 10")
        && str_eq(x_deny_hdrs[1], "X-RateLimit-Remaining: 0")
        && str_eq(x_deny_hdrs[2], "Retry-After: 1")

    return ceil_ok && single_ok && vec_ok
}
