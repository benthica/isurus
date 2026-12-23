mod test_webhook_sig

import lib

fn sample_digest() -> str {
    return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}

fn sample_digest_upper() -> str {
    return "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
}

fn sample_digest_wrong() -> str {
    return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee"
}

pub fn test_parse_valid_header_and_order() -> bool {
    let h1 = parse_sig_header(str_concat("t=1700000000,v1=", sample_digest()))
    let h2 = parse_sig_header(str_concat(str_concat("v1=", sample_digest()), ", t=1700000001"))
    let h3 = parse_sig_header("t=0,v1=a0b1")
    return h1.ok && str_eq(h1.err, "") && h1.timestamp == 1700000000 && str_eq(h1.signature_hex, sample_digest())
        && h2.ok && h2.timestamp == 1700000001 && str_eq(h2.signature_hex, sample_digest())
        && h3.ok && h3.timestamp == 0 && str_eq(h3.signature_hex, "a0b1")
}

pub fn test_parse_rejects_missing_and_empty() -> bool {
    let r_empty = parse_sig_header("")
    let r_no_t = parse_sig_header(str_concat("v1=", sample_digest()))
    let r_no_v1 = parse_sig_header("t=1700000000")
    let r_empty_v1 = parse_sig_header("t=1700000000,v1=")
    let r_empty_t = parse_sig_header("t=,v1=abcd")
    return !r_empty.ok && str_eq(r_empty.err, "empty_header")
        && !r_no_t.ok && str_eq(r_no_t.err, "missing_timestamp")
        && !r_no_v1.ok && str_eq(r_no_v1.err, "missing_signature")
        && !r_empty_v1.ok && str_eq(r_empty_v1.err, "empty_signature")
        && !r_empty_t.ok && str_eq(r_empty_t.err, "invalid_timestamp")
}

pub fn test_parse_rejects_duplicates_and_unknown_fields() -> bool {
    let r_dup_t = parse_sig_header("t=100,t=101,v1=abcd")
    let r_dup_v1 = parse_sig_header("t=100,v1=abcd,v1=ef01")
    let r_unknown = parse_sig_header("t=100,v1=abcd,v2=ef01")
    return !r_dup_t.ok && str_eq(r_dup_t.err, "duplicate_timestamp")
        && !r_dup_v1.ok && str_eq(r_dup_v1.err, "duplicate_signature")
        && !r_unknown.ok && str_eq(r_unknown.err, "unknown_header_field")
}

pub fn test_parse_rejects_crlf_and_tab_injection() -> bool {
    let r_cr = parse_sig_header("t=100,v1=abcd\r")
    let r_lf = parse_sig_header("t=100\n,v1=abcd")
    let r_crlf = parse_sig_header("t=100,v1=abcd\r\nX-Evil: 1")
    let r_tab = parse_sig_header("t=100,\tv1=abcd")
    return !r_cr.ok && str_eq(r_cr.err, "header_injection")
        && !r_lf.ok && str_eq(r_lf.err, "header_injection")
        && !r_crlf.ok && str_eq(r_crlf.err, "header_injection")
        && !r_tab.ok && str_eq(r_tab.err, "header_injection")
}

pub fn test_parse_rejects_malformed_and_non_hex() -> bool {
    let r_trailing = parse_sig_header("t=100,v1=abcd,")
    let r_double_comma = parse_sig_header("t=100,,v1=abcd")
    let r_extra_eq = parse_sig_header("t=100,v1=ab=cd")
    let r_no_eq = parse_sig_header("t=100,v1abcd")
    let r_non_hex = parse_sig_header("t=100,v1=abzz")
    let r_odd_hex = parse_sig_header("t=100,v1=abc")
    let r_space_key = parse_sig_header("t =100,v1=abcd")
    let r_space_val = parse_sig_header("t=100,v1=ab cd")
    let r_leading_zero = parse_sig_header("t=0100,v1=abcd")
    let r_neg_ts = parse_sig_header("t=-100,v1=abcd")
    let r_plus_ts = parse_sig_header("t=+100,v1=abcd")
    let r_alpha_ts = parse_sig_header("t=10a,v1=abcd")
    return !r_trailing.ok && str_eq(r_trailing.err, "malformed_segment")
        && !r_double_comma.ok && str_eq(r_double_comma.err, "malformed_segment")
        && !r_extra_eq.ok && str_eq(r_extra_eq.err, "malformed_segment")
        && !r_no_eq.ok && str_eq(r_no_eq.err, "malformed_segment")
        && !r_non_hex.ok && str_eq(r_non_hex.err, "invalid_signature_hex")
        && !r_odd_hex.ok && str_eq(r_odd_hex.err, "invalid_signature_hex")
        && !r_space_key.ok && str_eq(r_space_key.err, "unknown_header_field")
        && !r_space_val.ok && str_eq(r_space_val.err, "invalid_signature_hex")
        && !r_leading_zero.ok && str_eq(r_leading_zero.err, "invalid_timestamp")
        && !r_neg_ts.ok && str_eq(r_neg_ts.err, "invalid_timestamp")
        && !r_plus_ts.ok && str_eq(r_plus_ts.err, "invalid_timestamp")
        && !r_alpha_ts.ok && str_eq(r_alpha_ts.err, "invalid_timestamp")
}

pub fn test_parse_timestamp_i64_max_and_overflow() -> bool {
    let r_max = parse_sig_header("t=9223372036854775807,v1=abcd")
    let r_over_by_1 = parse_sig_header("t=9223372036854775808,v1=abcd")
    let r_over_len = parse_sig_header("t=99999999999999999999999,v1=abcd")
    return r_max.ok && r_max.timestamp == 9223372036854775807
        && !r_over_by_1.ok && str_eq(r_over_by_1.err, "invalid_timestamp")
        && !r_over_len.ok && str_eq(r_over_len.err, "invalid_timestamp")
}

pub fn test_timestamp_window_replay_and_skew() -> bool {
    let r_exact = check_timestamp_window(1000, 1000, 300, 30)
    let r_old_ok = check_timestamp_window(700, 1000, 300, 30)
    let r_old_bad = check_timestamp_window(699, 1000, 300, 30)
    let r_fut_ok = check_timestamp_window(1030, 1000, 300, 30)
    let r_fut_bad = check_timestamp_window(1031, 1000, 300, 30)
    // Overflow-safe extreme boundary checks
    let r_extreme_fut = check_timestamp_window(9223372036854775807, 0, 300, 30)
    let r_extreme_old = check_timestamp_window(0, 9223372036854775807, 300, 30)
    let r_extreme_same = check_timestamp_window(9223372036854775807, 9223372036854775807, 0, 0)
    let r_neg_now = check_timestamp_window(100, -1, 300, 30)
    let r_neg_ts = check_timestamp_window(-1, 100, 300, 30)
    let r_neg_age = check_timestamp_window(100, 100, -1, 30)
    let r_neg_skew = check_timestamp_window(100, 100, 300, -1)
    return r_exact.ok
        && r_old_ok.ok
        && !r_old_bad.ok && str_eq(r_old_bad.err, "timestamp_expired")
        && r_fut_ok.ok
        && !r_fut_bad.ok && str_eq(r_fut_bad.err, "timestamp_in_future")
        && !r_extreme_fut.ok && str_eq(r_extreme_fut.err, "timestamp_in_future")
        && !r_extreme_old.ok && str_eq(r_extreme_old.err, "timestamp_expired")
        && r_extreme_same.ok
        && !r_neg_now.ok && str_eq(r_neg_now.err, "invalid_now")
        && !r_neg_ts.ok && str_eq(r_neg_ts.err, "invalid_timestamp")
        && !r_neg_age.ok && str_eq(r_neg_age.err, "invalid_max_age")
        && !r_neg_skew.ok && str_eq(r_neg_skew.err, "invalid_future_skew")
}

pub fn test_payload_size_cap() -> bool {
    let r_ok = check_payload_size("hello", 5)
    let r_empty = check_payload_size("", 0)
    let r_too_big = check_payload_size("hello!", 5)
    let r_neg_cap = check_payload_size("hello", -1)
    return r_ok.ok
        && r_empty.ok
        && !r_too_big.ok && str_eq(r_too_big.err, "payload_too_large")
        && !r_neg_cap.ok && str_eq(r_neg_cap.err, "invalid_max_payload_bytes")
}

pub fn test_digest_ct_eq() -> bool {
    let same = digest_ct_eq(sample_digest(), sample_digest())
    let same_ci = digest_ct_eq(sample_digest(), sample_digest_upper())
    let diff = !digest_ct_eq(sample_digest(), sample_digest_wrong())
    let diff_len = !digest_ct_eq(sample_digest(), "abcd")
    let empty_exp = !digest_ct_eq("", "") && !digest_ct_eq("", "abcd")
    let invalid_hex = !digest_ct_eq("zzzz", "zzzz") && !digest_ct_eq(sample_digest(), "zz")
    return same && same_ci && diff && diff_len && empty_exp && invalid_hex
}

pub fn test_verify_webhook_signature_end_to_end() -> bool {
    let p = policy_default_sha256()
    let hdr_ok = str_concat("t=1700000000,v1=", sample_digest())
    let hdr_upper = str_concat("t=1700000000,v1=", sample_digest_upper())
    let hdr_bad_sig = str_concat("t=1700000000,v1=", sample_digest_wrong())
    let hdr_short_sig = "t=1700000000,v1=abcd"
    let payload = "{\"event\":\"invoice.paid\"}"

    let r_ok = verify_webhook_signature(hdr_ok, payload, sample_digest(), 1700000120, p)
    let r_upper = verify_webhook_signature(hdr_upper, payload, sample_digest(), 1700000120, p)
    let r_bad_sig = verify_webhook_signature(hdr_bad_sig, payload, sample_digest(), 1700000120, p)
    let r_short_sig = verify_webhook_signature(hdr_short_sig, payload, sample_digest(), 1700000120, p)
    let r_expired = verify_webhook_signature(hdr_ok, payload, sample_digest(), 1700000301, p)
    let r_future = verify_webhook_signature(hdr_ok, payload, sample_digest(), 1699999969, p)
    let r_small_cap = verify_webhook_signature(hdr_ok, payload, sample_digest(), 1700000120, policy_new(300, 30, 10, 64))
    let r_bad_exp = verify_webhook_signature(hdr_ok, payload, "abcd", 1700000120, p)
    let r_bad_pol = verify_webhook_signature(hdr_ok, payload, sample_digest(), 1700000120, policy_new(300, 30, 100, 63))

    return r_ok.ok && r_ok.timestamp == 1700000000
        && is_webhook_valid(hdr_ok, payload, sample_digest(), 1700000120, p)
        && r_upper.ok
        && !r_bad_sig.ok && str_eq(r_bad_sig.err, "signature_mismatch")
        && !r_short_sig.ok && str_eq(r_short_sig.err, "signature_length_mismatch")
        && !r_expired.ok && str_eq(r_expired.err, "timestamp_expired")
        && !r_future.ok && str_eq(r_future.err, "timestamp_in_future")
        && !r_small_cap.ok && str_eq(r_small_cap.err, "payload_too_large")
        && !r_bad_exp.ok && str_eq(r_bad_exp.err, "invalid_expected_digest")
        && !r_bad_pol.ok && str_eq(r_bad_pol.err, "invalid_expected_hex_len")
}
