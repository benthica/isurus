mod test_webhook_hmac_policy

import lib

fn sample_digest_a() -> str
    uses []
{
    return str_concat("0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef")
}

fn sample_digest_b() -> str
    uses []
{
    return str_concat("0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdee")
}

fn make_header(ts: str, sig: str) -> str
    uses []
{
    let t_part = str_concat("t=", ts)
    let v_part = str_concat(",v1=", sig)
    return str_concat(t_part, v_part)
}

pub fn test_parse_valid_header() -> bool
    uses []
{
    let sig = sample_digest_a()
    let hdr = make_header("1700000000", sig)
    let parsed = parse_sig_header(hdr)
    let spaced = parse_sig_header(str_concat(str_concat("t=1700000000, v1=", sig), ""))
    return parsed.ok
        && str_eq(parsed.err, "")
        && parsed.timestamp == 1700000000
        && str_eq(parsed.signature_hex, sig)
        && spaced.ok
        && spaced.timestamp == 1700000000
}

pub fn test_parse_header_rejects_malformed_and_duplicates() -> bool
    uses []
{
    let sig = sample_digest_a()
    let empty = parse_sig_header("")
    let missing_t = parse_sig_header(str_concat("v1=", sig))
    let missing_v1 = parse_sig_header("t=1700000000")
    let dup_t = parse_sig_header(str_concat("t=1,t=2,v1=", sig))
    let dup_v1 = parse_sig_header(str_concat(make_header("1", sig), str_concat(",v1=", sig)))
    let unknown = parse_sig_header(str_concat(make_header("1", sig), ",v2=deadbeef"))
    let trailing = parse_sig_header(str_concat(make_header("1", sig), ","))
    let bad_ts = parse_sig_header(make_header("-5", sig))
    let leading_zero = parse_sig_header(make_header("0123", sig))
    let overflow_ts = parse_sig_header(make_header("9223372036854775808", sig))

    return !empty.ok && str_eq(empty.err, "empty_header")
        && !missing_t.ok && str_eq(missing_t.err, "missing_timestamp")
        && !missing_v1.ok && str_eq(missing_v1.err, "missing_signature")
        && !dup_t.ok && str_eq(dup_t.err, "duplicate_timestamp")
        && !dup_v1.ok && str_eq(dup_v1.err, "duplicate_signature")
        && !unknown.ok && str_eq(unknown.err, "unknown_header_field")
        && !trailing.ok && str_eq(trailing.err, "malformed_segment")
        && !bad_ts.ok && str_eq(bad_ts.err, "invalid_timestamp")
        && !leading_zero.ok && str_eq(leading_zero.err, "invalid_timestamp")
        && !overflow_ts.ok && str_eq(overflow_ts.err, "invalid_timestamp")
}

pub fn test_strict_hex_lower_64() -> bool
    uses []
{
    let ok = sample_digest_a()
    let upper = str_concat("0123456789ABCDEF0123456789abcdef", "0123456789abcdef0123456789abcdef")
    let short_63 = str_slice(ok, 0, 63)
    let long_65 = str_concat(ok, "0")
    let non_hex = str_concat(str_slice(ok, 0, 63), "g")
    let with_lf = str_concat(str_slice(ok, 0, 63), "\n")

    return is_valid_hex_lower_64(ok)
        && !is_valid_hex_lower_64(upper)
        && !is_valid_hex_lower_64(short_63)
        && !is_valid_hex_lower_64(long_65)
        && !is_valid_hex_lower_64(non_hex)
        && !is_valid_hex_lower_64(with_lf)
        && !is_valid_hex_lower_64("")
}

pub fn test_header_rejects_uppercase_and_short_digest() -> bool
    uses []
{
    let upper = str_concat("0123456789ABCDEF0123456789abcdef", "0123456789abcdef0123456789abcdef")
    let r_upper = parse_sig_header(make_header("1700000000", upper))
    let r_short = parse_sig_header(make_header("1700000000", "abcdef"))
    return !r_upper.ok && str_eq(r_upper.err, "invalid_signature_hex")
        && !r_short.ok && str_eq(r_short.err, "invalid_signature_hex")
}

pub fn test_timestamp_skew_symmetric_and_bounds() -> bool
    uses []
{
    let now: i64 = 1700000000
    let ok_exact = check_timestamp_skew(now, now, 300)
    let ok_past = check_timestamp_skew(now - 300, now, 300)
    let ok_future = check_timestamp_skew(now + 300, now, 300)
    let expired = check_timestamp_skew(now - 301, now, 300)
    let future = check_timestamp_skew(now + 301, now, 300)
    let neg_ts = check_timestamp_skew(-1, now, 300)
    let neg_now = check_timestamp_skew(now, -1, 300)
    let neg_skew = check_timestamp_skew(now, now, -1)
    // Near i64::MAX check must not overflow
    let max_ts: i64 = 9223372036854775807
    let far_future = check_timestamp_skew(max_ts, now, 300)

    return ok_exact.allowed
        && ok_past.allowed
        && ok_future.allowed
        && !expired.allowed && str_eq(expired.err, "timestamp_expired")
        && !future.allowed && str_eq(future.err, "timestamp_in_future")
        && !neg_ts.allowed && str_eq(neg_ts.err, "invalid_timestamp")
        && !neg_now.allowed && str_eq(neg_now.err, "invalid_now")
        && !neg_skew.allowed && str_eq(neg_skew.err, "invalid_max_skew")
        && !far_future.allowed && str_eq(far_future.err, "timestamp_in_future")
}

pub fn test_replay_window_dedup() -> bool
    uses []
{
    let seen = ["evt_1001", "evt_1002", "nonce_abc"]
    let fresh = check_replay_id("evt_1003", seen, 64)
    let dup = check_replay_id("evt_1002", seen, 64)
    let empty = check_replay_id("", seen, 64)
    let too_long = check_replay_id("evt_1234567890", seen, 8)
    let bad_seen = ["evt_1001", "evt_\r\nbad"]
    let crlf_seen = check_replay_id("evt_2000", bad_seen, 64)

    return fresh.allowed && str_eq(fresh.event_id, "evt_1003")
        && !dup.allowed && str_eq(dup.err, "replay_detected")
        && !empty.allowed && str_eq(empty.err, "empty_event_id")
        && !too_long.allowed && str_eq(too_long.err, "event_id_too_long")
        && !crlf_seen.allowed && str_eq(crlf_seen.err, "crlf_detected")
}

pub fn test_constant_time_compare() -> bool
    uses []
{
    let a = sample_digest_a()
    let b = sample_digest_b()
    let upper = str_concat("0123456789ABCDEF0123456789abcdef", "0123456789abcdef0123456789abcdef")
    return digest_ct_eq(a, a)
        && !digest_ct_eq(a, b)
        && !digest_ct_eq(a, upper)
        && !digest_ct_eq("", "")
        && !digest_ct_eq(a, str_concat(str_slice(a, 0, 63), "\n"))
}

pub fn test_crlf_rejection_everywhere() -> bool
    uses []
{
    let pol = policy_default()
    let sig = sample_digest_a()
    let seen = ["evt_1"]
    let hdr_crlf = str_concat(make_header("1700000000", sig), "\r\nX-Inject: 1")
    let hdr_cr = str_concat(make_header("1700000000", sig), "\r")
    let hdr_lf = str_concat(make_header("1700000000", sig), "\n")
    let hdr_ok = make_header("1700000000", sig)

    let v_hdr_crlf = verify_webhook_hmac(hdr_crlf, sig, "evt_2", seen, 1700000000, pol)
    let v_hdr_cr = verify_webhook_hmac(hdr_cr, sig, "evt_2", seen, 1700000000, pol)
    let v_hdr_lf = verify_webhook_hmac(hdr_lf, sig, "evt_2", seen, 1700000000, pol)
    let v_exp_crlf = verify_webhook_hmac(hdr_ok, str_concat(sig, "\n"), "evt_2", seen, 1700000000, pol)
    let v_id_crlf = verify_webhook_hmac(hdr_ok, sig, "evt_2\r\n", seen, 1700000000, pol)

    return has_crlf("a\rb")
        && has_crlf("a\nb")
        && !has_crlf("clean")
        && !v_hdr_crlf.allowed && str_eq(v_hdr_crlf.err, "crlf_detected")
        && !v_hdr_cr.allowed && str_eq(v_hdr_cr.err, "crlf_detected")
        && !v_hdr_lf.allowed && str_eq(v_hdr_lf.err, "crlf_detected")
        && !v_exp_crlf.allowed && str_eq(v_exp_crlf.err, "crlf_detected")
        && !v_id_crlf.allowed && str_eq(v_id_crlf.err, "crlf_detected")
}

pub fn test_full_pipeline_allow_and_deny() -> bool
    uses []
{
    let pol = policy_default()
    let sig_a = sample_digest_a()
    let sig_b = sample_digest_b()
    let seen = ["evt_seen_1"]
    let hdr_a = make_header("1700000050", sig_a)
    let hdr_b = make_header("1700000050", sig_b)
    let hdr_old = make_header("1699999000", sig_a)

    let ok = verify_webhook_hmac(hdr_a, sig_a, "evt_new_2", seen, 1700000000, pol)
    let bad_sig = verify_webhook_hmac(hdr_b, sig_a, "evt_new_2", seen, 1700000000, pol)
    let replayed = verify_webhook_hmac(hdr_a, sig_a, "evt_seen_1", seen, 1700000000, pol)
    let expired = verify_webhook_hmac(hdr_old, sig_a, "evt_new_2", seen, 1700000000, pol)
    let no_id_pol = policy_new(300, 4096, 256, false)
    let ok_no_id = verify_webhook_hmac(hdr_a, sig_a, "", seen, 1700000000, no_id_pol)

    return ok.allowed
        && ok.timestamp == 1700000050
        && str_eq(ok.event_id, "evt_new_2")
        && is_webhook_allowed(hdr_a, sig_a, "evt_new_2", seen, 1700000000, pol)
        && !bad_sig.allowed && str_eq(bad_sig.err, "signature_mismatch")
        && !replayed.allowed && str_eq(replayed.err, "replay_detected")
        && !expired.allowed && str_eq(expired.err, "timestamp_expired")
        && ok_no_id.allowed
}
