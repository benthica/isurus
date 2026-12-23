mod test_rate_limit_key

import lib

pub fn test_canonical_key_happy_path() -> bool uses [] {
    let r1 = build_rate_limit_key_default("Acme_Prod", "User-42", "/v1/orders", "post")
    let r2 = build_rate_limit_key_default("acme_prod", "user-42", "v1/orders", "POST")
    let r3 = build_key_from_input(
        KeyInput {
            tenant: "  Acme_Prod ",
            actor_or_ip: " 203.0.113.7 ",
            route: "v1/items",
            method: " get ",
        },
        256,
    )
    return r1.ok
        && str_eq(r1.key, "rl:acme_prod:POST:/v1/orders:user-42")
        && str_eq(r1.err, "")
        && r2.ok
        && str_eq(r1.key, r2.key)
        && r3.ok
        && str_eq(r3.key, "rl:acme_prod:GET:/v1/items:203.0.113.7")
}

pub fn test_key_sanitizes_crlf_and_separators() -> bool uses [] {
    let r = build_rate_limit_key_default(
        "acme\r\nadmin:evil",
        "10.0.0.1|forged:2",
        "/api/v1\nX-Bypass: 1",
        "get\r\n",
    )
    return r.ok
        && !has_crlf(r.key)
        && str_eq(r.key, "rl:acme__admin_evil:GET:/api/v1_X-Bypass__1:10.0.0.1_forged_2")
        && str_eq(sanitize_component("a\rb\nc:d|e f"), "a_b_c_d_e_f")
}

pub fn test_key_strict_rejects_crlf_and_separators() -> bool uses [] {
    let r_crlf = build_rate_limit_key_strict("acme\n", "user1", "/v1/x", "GET", 128)
    let r_sep = build_rate_limit_key_strict("acme", "user:1", "/v1/x", "GET", 128)
    let r_pipe = build_rate_limit_key_strict("acme", "user1", "/v1|x", "GET", 128)
    let r_ok = build_rate_limit_key_strict("acme", "user1", "/v1/x", "GET", 128)
    return !r_crlf.ok && str_eq(r_crlf.err, "crlf_detected")
        && !r_sep.ok && str_eq(r_sep.err, "separator_detected")
        && !r_pipe.ok && str_eq(r_pipe.err, "separator_detected")
        && r_ok.ok && str_eq(r_ok.key, "rl:acme:GET:/v1/x:user1")
}

pub fn test_key_empty_and_max_len_cap() -> bool uses [] {
    let r_bad_max = build_rate_limit_key("acme", "u1", "/a", "GET", 0)
    let r_empty_t = build_rate_limit_key("   ", "u1", "/a", "GET", 64)
    let r_empty_a = build_rate_limit_key("acme", "", "/a", "GET", 64)
    let r_empty_r = build_rate_limit_key("acme", "u1", " ", "GET", 64)
    let r_empty_m = build_rate_limit_key("acme", "u1", "/a", "\t", 64)
    let exact = "rl:acme:GET:/a:u1"
    let r_exact = build_rate_limit_key("acme", "u1", "/a", "GET", str_len(exact))
    let r_over = build_rate_limit_key("acme", "u1", "/a", "GET", str_len(exact) - 1)
    return !r_bad_max.ok && str_eq(r_bad_max.err, "invalid_max_len")
        && !r_empty_t.ok && str_eq(r_empty_t.err, "empty_tenant")
        && !r_empty_a.ok && str_eq(r_empty_a.err, "empty_actor_or_ip")
        && !r_empty_r.ok && str_eq(r_empty_r.err, "empty_route")
        && !r_empty_m.ok && str_eq(r_empty_m.err, "empty_method")
        && r_exact.ok && str_eq(r_exact.key, exact)
        && !r_over.ok && str_eq(r_over.err, "key_too_long") && str_eq(r_over.key, "")
}

pub fn test_token_bucket_consume_and_refill() -> bool uses [] {
    let b0 = bucket_new(5, 2, 1000)
    let d1 = bucket_consume(b0, 1000, 3)
    let d2 = bucket_consume(d1.bucket, 1000, 3)
    let d3 = bucket_consume(d2.bucket, 1500, 2)
    let d4 = bucket_consume(d3.bucket, 2000, 1)
    let d5 = bucket_consume(d4.bucket, 10000, 1)
    return d1.allowed && d1.remaining == 2 && d1.retry_after_ms == 0
        && !d2.allowed && d2.remaining == 2 && d2.retry_after_ms == 500 && str_eq(d2.err, "rate_limited")
        && d3.allowed && d3.remaining == 1 && d3.retry_after_ms == 0
        && d4.allowed && d4.remaining == 1 && d4.retry_after_ms == 0
        && d5.allowed && d5.remaining == 4 && d5.retry_after_ms == 0
}

pub fn test_token_bucket_subsecond_fractional_progress() -> bool uses [] {
    let b0 = bucket_with_tokens(4, 0, 2, 0)
    // 250ms at 2 tok/s => 500 token-ms (0 whole tokens, rem_num = 500)
    let r1 = bucket_refill(b0, 250)
    // Another 250ms => 1000 token-ms (1 whole token, rem_num = 0)
    let r2 = bucket_refill(r1.bucket, 500)
    // Check retry_after_ms with rem_num = 500 for 1 token at 2 tok/s => 250ms
    let d_wait = bucket_consume(r1.bucket, 250, 1)
    return r1.allowed && r1.remaining == 0 && r1.bucket.rem_num == 500
        && r2.allowed && r2.remaining == 1 && r2.bucket.rem_num == 0
        && !d_wait.allowed && d_wait.retry_after_ms == 250 && str_eq(d_wait.err, "rate_limited")
}

pub fn test_token_bucket_fail_closed_negative_inputs() -> bool uses [] {
    let neg_cap = bucket_consume(bucket_new(-5, 2, 100), 200, 1)
    let zero_cap = bucket_consume(bucket_new(0, 2, 100), 200, 1)
    let neg_refill = bucket_consume(bucket_new(5, -1, 100), 200, 1)
    let neg_tokens = bucket_consume(bucket_with_tokens(5, -2, 2, 100), 200, 1)
    let neg_cost = bucket_consume(bucket_new(5, 2, 100), 200, -1)
    let over_cap = bucket_consume(bucket_new(5, 2, 100), 200, 6)
    return !neg_cap.allowed && str_eq(neg_cap.err, "negative_capacity") && neg_cap.retry_after_ms == -1
        && !zero_cap.allowed && str_eq(zero_cap.err, "invalid_capacity") && zero_cap.retry_after_ms == -1
        && !neg_refill.allowed && str_eq(neg_refill.err, "negative_refill_rate") && neg_refill.retry_after_ms == -1
        && !neg_tokens.allowed && str_eq(neg_tokens.err, "negative_tokens") && neg_tokens.retry_after_ms == -1
        && !neg_cost.allowed && str_eq(neg_cost.err, "negative_cost") && neg_cost.retry_after_ms == -1
        && !over_cap.allowed && str_eq(over_cap.err, "cost_exceeds_capacity") && over_cap.retry_after_ms == -1
}

pub fn test_token_bucket_clock_regression_and_key_compose() -> bool uses [] {
    let b0 = bucket_with_tokens(5, 3, 2, 1000)
    let reg_refill = bucket_refill(b0, 999)
    let reg_consume = bucket_consume(b0, 500, 1)
    let bad_key = build_rate_limit_key("", "u1", "/x", "GET", 64)
    let good_key = build_rate_limit_key("acme", "u1", "/x", "GET", 64)
    let d_bad = evaluate_key_quota(bad_key, b0, 1000, 1)
    let d_good = evaluate_key_quota(good_key, b0, 1000, 2)
    let d_zero_refill = bucket_consume(bucket_with_tokens(5, 0, 0, 1000), 5000, 1)
    return !reg_refill.allowed
        && str_eq(reg_refill.err, "clock_regression")
        && reg_refill.remaining == 3
        && reg_refill.retry_after_ms == -1
        && reg_refill.bucket.last_refill_ms == 1000
        && !reg_consume.allowed
        && str_eq(reg_consume.err, "clock_regression")
        && !d_bad.allowed && str_eq(d_bad.err, "empty_tenant")
        && d_good.allowed && d_good.remaining == 1 && d_good.retry_after_ms == 0
        && !d_zero_refill.allowed && d_zero_refill.retry_after_ms == -1 && str_eq(d_zero_refill.err, "rate_limited")
}
