mod test_retry_budget

import lib

pub fn test_budget_allowed_and_ratio_check() -> bool {
    let cfg = budget_config_new(10000, 10, 20)
    // 10 + floor(20% * 100) = 30
    let a1 = budget_allowed_retries(cfg, 100)
    // 10 + floor(20% * 0) = 10
    let a0 = budget_allowed_retries(cfg, 0)
    // 10 + floor(20% * 1) = 10
    let a_small = budget_allowed_retries(cfg, 1)

    let ok = budget_check_ratio(cfg, 100, 30)
    let over = budget_check_ratio(cfg, 100, 31)

    // Clamping checks: negative min_retries -> 0, pct > 100 -> 100
    let clamped = budget_config_new(5000, -5, 150)
    let a_clamped = budget_allowed_retries(clamped, 50)

    return a1 == 30
        && a0 == 10
        && a_small == 10
        && ok.within_budget
        && ok.allowed_retries == 30
        && ok.remaining_retries == 0
        && str_eq(ok.reason, "within_budget")
        && !over.within_budget
        && over.remaining_retries == 0
        && str_eq(over.reason, "budget_exceeded")
        && a_clamped == 50
}

pub fn test_budget_epoch_consume_and_exhaust() -> bool {
    let cfg = budget_config_new(10000, 2, 10)
    let mut s = budget_state_new(1000)

    // 10 requests -> allowed = 2 + floor(10% * 10) = 3
    let mut i = 0
    while i < 10 {
        s = budget_record_request(cfg, s, 1000)
        i = i + 1
    }

    let r1 = budget_try_consume_retry(cfg, s, 1500)
    let r2 = budget_try_consume_retry(cfg, r1.state, 1500)
    let r3 = budget_try_consume_retry(cfg, r2.state, 1500)
    let r4 = budget_try_consume_retry(cfg, r3.state, 1500)

    return r1.allowed
        && r1.allowed_retries == 3
        && r1.remaining_retries == 2
        && r2.allowed
        && r2.remaining_retries == 1
        && r3.allowed
        && r3.remaining_retries == 0
        && !r4.allowed
        && str_eq(r4.reason, "budget_exhausted")
        && r4.state.retries == 3
}

pub fn test_budget_sliding_window_rollover() -> bool {
    let cfg = budget_config_new(10000, 0, 50)
    let mut s = budget_state_new(0)

    // 100 requests in epoch [0, 10000)
    let mut i = 0
    while i < 100 {
        s = budget_record_request(cfg, s, 5000)
        i = i + 1
    }

    // Halfway into next epoch (t = 15000): prev weight is 50%, so eff_req = 50
    let eff_half = budget_effective_requests(cfg, s, 15000)
    let r_half = budget_try_consume_retry(cfg, s, 15000)

    // Past 2 full epochs (t = 25000): previous epoch fully expired -> eff_req = 0
    let eff_reset = budget_effective_requests(cfg, s, 25000)
    let r_reset = budget_try_consume_retry(cfg, s, 25000)

    // Invalid window fails closed
    let bad_cfg = budget_config_new(0, 10, 20)
    let r_bad = budget_try_consume_retry(bad_cfg, s, 5000)

    return eff_half == 50
        && r_half.allowed
        && r_half.allowed_retries == 25
        && eff_reset == 0
        && !r_reset.allowed
        && str_eq(r_reset.reason, "budget_exhausted")
        && !r_bad.allowed
        && str_eq(r_bad.reason, "invalid_window")
}

pub fn test_deadline_propagation_checks() -> bool {
    // remaining = 500 > 200 -> allowed
    let d_ok = check_deadline(2000, 1500, 200)
    // remaining = 200 == 200 -> denied (must be strictly >)
    let d_eq = check_deadline(2000, 1800, 200)
    // remaining = 100 < 200 -> denied
    let d_low = check_deadline(2000, 1900, 200)
    // expired
    let d_exp = check_deadline(2000, 2000, 200)
    let d_past = check_deadline(2000, 2500, 200)
    // invalid min_attempt_ms
    let d_neg_min = check_deadline(2000, 1500, -1)

    // With backoff: 2000 - 1500 = 500; minus 100 backoff = 400 > 200 -> allowed
    let b_ok = check_deadline_with_backoff(2000, 1500, 100, 200)
    // minus 300 backoff = 200 == 200 -> denied
    let b_eq = check_deadline_with_backoff(2000, 1500, 300, 200)
    // backoff >= remaining -> denied
    let b_over = check_deadline_with_backoff(2000, 1500, 600, 200)
    // negative backoff -> denied
    let b_neg = check_deadline_with_backoff(2000, 1500, -10, 200)

    return d_ok.allowed
        && d_ok.remaining_ms == 500
        && str_eq(d_ok.reason, "ok")
        && !d_eq.allowed
        && str_eq(d_eq.reason, "deadline_insufficient")
        && !d_low.allowed
        && str_eq(d_low.reason, "deadline_insufficient")
        && !d_exp.allowed
        && str_eq(d_exp.reason, "deadline_expired")
        && !d_past.allowed
        && str_eq(d_past.reason, "deadline_expired")
        && !d_neg_min.allowed
        && str_eq(d_neg_min.reason, "invalid_min_attempt_ms")
        && b_ok.allowed
        && b_ok.remaining_ms == 400
        && !b_eq.allowed
        && str_eq(b_eq.reason, "backoff_exceeds_deadline")
        && !b_over.allowed
        && str_eq(b_over.reason, "backoff_exceeds_deadline")
        && !b_neg.allowed
        && str_eq(b_neg.reason, "invalid_backoff_ms")
}

pub fn test_http_method_idempotency_policy() -> bool {
    let m_get = check_method_idempotency("GET", "")
    let m_get_ci = check_method_idempotency("  get ", "")
    let m_head = check_method_idempotency("HEAD", "")
    let m_opt = check_method_idempotency("OPTIONS", "")
    let m_put = check_method_idempotency("PUT", "")
    let m_del = check_method_idempotency("DELETE", "")

    let m_post_no_key = check_method_idempotency("POST", "")
    let m_post_bad_key = check_method_idempotency("POST", "bad!")
    let m_post_short_key = check_method_idempotency("POST", "abc")
    let m_post_ok = check_method_idempotency("POST", "req-2026:abc_123.45")

    let m_patch = check_method_idempotency("PATCH", "req-2026:abc_123.45")
    let m_empty = check_method_idempotency("   ", "")

    return m_get.allowed
        && m_get.idempotent_by_method
        && !m_get.requires_key
        && m_get_ci.allowed
        && str_eq(m_get_ci.method, "GET")
        && m_head.allowed
        && m_opt.allowed
        && m_put.allowed
        && m_del.allowed
        && !m_post_no_key.allowed
        && m_post_no_key.requires_key
        && str_eq(m_post_no_key.reason, "post_missing_or_invalid_idempotency_key")
        && !m_post_bad_key.allowed
        && !m_post_short_key.allowed
        && m_post_ok.allowed
        && m_post_ok.requires_key
        && str_eq(m_post_ok.reason, "post_with_idempotency_key")
        && !m_patch.allowed
        && str_eq(m_patch.reason, "method_not_retryable")
        && !m_empty.allowed
        && str_eq(m_empty.reason, "empty_method")
}

pub fn test_http_status_classifier() -> bool {
    return is_retryable_status(429)
        && is_retryable_status(502)
        && is_retryable_status(503)
        && is_retryable_status(504)
        && str_eq(status_class_name(classify_http_status(429)), "retryable_rate_limit")
        && str_eq(status_class_name(classify_http_status(503)), "retryable_upstream")
        && !is_retryable_status(400)
        && !is_retryable_status(401)
        && !is_retryable_status(403)
        && !is_retryable_status(404)
        && !is_retryable_status(200)
        && !is_retryable_status(302)
        && !is_retryable_status(500)
        && !is_retryable_status(0)
        && str_eq(status_class_name(classify_http_status(400)), "fatal_client_error")
        && str_eq(status_class_name(classify_http_status(404)), "fatal_client_error")
        && str_eq(status_class_name(classify_http_status(500)), "fatal_server_other")
        && str_eq(status_class_name(classify_http_status(99)), "fatal_unknown")
}

pub fn test_evaluate_retry_combined_guard() -> bool {
    let cfg = budget_config_new(10000, 1, 0)
    let s0 = budget_state_new(1000)

    // Denied by status (404) -> state unchanged
    let d_status = evaluate_retry(cfg, s0, "GET", "", 404, 1000, 5000, 100, 200)
    // Denied by POST without Idempotency-Key -> state unchanged
    let d_post = evaluate_retry(cfg, s0, "POST", "", 503, 1000, 5000, 100, 200)
    // Denied by deadline -> state unchanged
    let d_dead = evaluate_retry(cfg, s0, "GET", "", 503, 1000, 1250, 100, 200)
    // Allowed POST with valid Idempotency-Key -> consumes 1 budget token
    let d_ok = evaluate_retry(cfg, s0, "POST", "idem-key-0001", 503, 1000, 5000, 100, 200)
    // Second retry denied by budget exhaustion
    let d_budget = evaluate_retry(cfg, d_ok.state, "GET", "", 429, 1000, 5000, 100, 200)

    return !d_status.should_retry
        && str_eq(d_status.reason, "non_retryable_status")
        && d_status.state.retries == 0
        && !d_post.should_retry
        && str_eq(d_post.reason, "post_missing_or_invalid_idempotency_key")
        && d_post.state.retries == 0
        && !d_dead.should_retry
        && str_eq(d_dead.reason, "backoff_exceeds_deadline")
        && d_dead.state.retries == 0
        && d_ok.should_retry
        && str_eq(d_ok.reason, "retry_allowed")
        && str_eq(d_ok.status_class, "retryable_upstream")
        && d_ok.state.retries == 1
        && d_ok.remaining_ms == 3900
        && !d_budget.should_retry
        && str_eq(d_budget.reason, "budget_exhausted")
}
