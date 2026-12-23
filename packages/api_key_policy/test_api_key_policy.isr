mod test_api_key_policy

import lib

pub fn test_valid_live_and_test_keys() -> bool
    uses []
{
    let live_key = str_concat("sk_", "live_AbCdEfGhIjKlMnOpQrSt1234")
    let test_key = str_concat("sk_", "test_0123456789abcdef_-AB9876")
    let d_live = validate_live_key(live_key)
    let d_test = validate_test_key(test_key)
    return d_live.allowed
        && str_eq(d_live.err, "")
        && str_eq(d_live.env, "prod")
        && str_eq(d_live.prefix, str_concat("sk_", "live_"))
        && d_test.allowed
        && str_eq(d_test.err, "")
        && str_eq(d_test.env, "test")
        && str_eq(d_test.prefix, str_concat("sk_", "test_"))
        && is_valid_api_key(live_key, policy_live_default())
        && is_valid_api_key(test_key, policy_test_default())
}

pub fn test_custom_prefix_validation() -> bool
    uses []
{
    let pol = policy_custom("ak_stage_", "staging", 16, 40)
    let ok_key = "ak_stage_AbCdEf123456_-xy"
    let bad_prefix = "sk_stage_AbCdEf123456_-xy"
    let d_ok = validate_api_key(ok_key, pol)
    let d_bad = validate_api_key(bad_prefix, pol)
    return d_ok.allowed
        && str_eq(d_ok.env, "staging")
        && str_eq(d_ok.prefix, "ak_stage_")
        && !d_bad.allowed
        && str_eq(d_bad.err, "invalid_prefix")
}

pub fn test_env_mismatch_fail_closed() -> bool
    uses []
{
    let live_key = str_concat("sk_", "live_AbCdEfGhIjKlMnOpQrSt1234")
    let test_key = str_concat("sk_", "test_AbCdEfGhIjKlMnOpQrSt1234")
    let custom_pol = policy_custom("ak_svc_", "staging", 16, 64)

    let d_test_in_prod = validate_live_key(test_key)
    let d_live_in_test = validate_test_key(live_key)
    let d_test_in_custom = validate_api_key(test_key, custom_pol)
    let d_live_in_custom = validate_api_key(live_key, custom_pol)

    return !d_test_in_prod.allowed
        && str_eq(d_test_in_prod.err, "env_mismatch_test_in_prod")
        && !d_live_in_test.allowed
        && str_eq(d_live_in_test.err, "env_mismatch_live_in_test")
        && !d_test_in_custom.allowed
        && str_eq(d_test_in_custom.err, "env_mismatch")
        && !d_live_in_custom.allowed
        && str_eq(d_live_in_custom.err, "env_mismatch")
        && str_eq(detect_key_env(live_key), "prod")
        && str_eq(detect_key_env(test_key), "test")
        && str_eq(detect_key_env("ak_other_1234"), "unknown")
}

pub fn test_length_bounds_and_policy_guards() -> bool
    uses []
{
    let pol = api_key_policy_new(str_concat("sk_", "live_"), "prod", 8, 12, 16, 20)
    let d_short = validate_api_key(str_concat("sk_", "live_1234567"), pol)
    let d_min_ok = validate_api_key(str_concat("sk_", "live_12345678"), pol)
    let d_max_ok = validate_api_key(str_concat("sk_", "live_123456789012"), pol)
    let d_long = validate_api_key(str_concat("sk_", "live_1234567890123"), pol)
    let d_empty = validate_api_key("", pol)

    let bad_bounds = api_key_policy_new(str_concat("sk_", "live_"), "prod", 16, 8, 24, 32)
    let bad_prefix = api_key_policy_new("bad:prefix!", "prod", 8, 16, 19, 27)
    let bad_env = api_key_policy_new(str_concat("sk_", "live_"), "prod\n", 8, 16, 16, 24)
    let body_short_pol = api_key_policy_new(str_concat("sk_", "live_"), "prod", 12, 20, 16, 28)

    let d_bad_bounds = validate_api_key(str_concat("sk_", "live_12345678"), bad_bounds)
    let d_bad_prefix = validate_api_key(str_concat("sk_", "live_12345678"), bad_prefix)
    let d_bad_env = validate_api_key(str_concat("sk_", "live_12345678"), bad_env)
    let d_body_short = validate_api_key(str_concat("sk_", "live_12345678"), body_short_pol)

    return !d_short.allowed && str_eq(d_short.err, "key_too_short")
        && d_min_ok.allowed
        && d_max_ok.allowed
        && !d_long.allowed && str_eq(d_long.err, "key_too_long")
        && !d_empty.allowed && str_eq(d_empty.err, "empty_api_key")
        && !d_bad_bounds.allowed && str_eq(d_bad_bounds.err, "invalid_policy_bounds")
        && !d_bad_prefix.allowed && str_eq(d_bad_prefix.err, "invalid_policy_prefix")
        && !d_bad_env.allowed && str_eq(d_bad_env.err, "invalid_policy_env")
        && !d_body_short.allowed && str_eq(d_body_short.err, "body_too_short")
}

pub fn test_body_charset_validation() -> bool
    uses []
{
    let pol = policy_custom(str_concat("sk_", "live_"), "prod", 8, 32)
    let d_ok = validate_api_key(str_concat("sk_", "live_AZaz09_-"), pol)
    let d_space = validate_api_key(str_concat("sk_", "live_abc defg"), pol)
    let d_slash = validate_api_key(str_concat("sk_", "live_abc/defg"), pol)
    let d_dot = validate_api_key(str_concat("sk_", "live_abc.defg"), pol)
    let d_plus = validate_api_key(str_concat("sk_", "live_abc+defg"), pol)
    let d_bang = validate_api_key(str_concat("sk_", "live_abc!defg"), pol)
    let d_non_ascii = validate_api_key(str_concat("sk_", "live_abcüdefg"), pol)

    return d_ok.allowed
        && validate_body_charset("AZaz09_-")
        && !validate_body_charset("abc.def")
        && !validate_body_charset("")
        && !d_space.allowed && str_eq(d_space.err, "invalid_body_char")
        && !d_slash.allowed && str_eq(d_slash.err, "invalid_body_char")
        && !d_dot.allowed && str_eq(d_dot.err, "invalid_body_char")
        && !d_plus.allowed && str_eq(d_plus.err, "invalid_body_char")
        && !d_bang.allowed && str_eq(d_bang.err, "invalid_body_char")
        && !d_non_ascii.allowed && str_eq(d_non_ascii.err, "invalid_body_char")
}

pub fn test_crlf_rejection_everywhere() -> bool
    uses []
{
    let pol = policy_live_default()
    let d_crlf = validate_api_key(str_concat("sk_", "live_AbCdEfGhIjKlMnOpQrSt1234\r\nX-Inject: 1"), pol)
    let d_cr = validate_api_key(str_concat("sk_", "live_AbCdEfGhIjKl\rMnOpQrSt1234"), pol)
    let d_lf = validate_api_key(str_concat("sk_", "live_AbCdEfGhIjKl\nMnOpQrSt1234"), pol)
    let m_crlf = mask_api_key(str_concat("sk_", "live_AbCdEfGhIjKlMnOpQrSt1234\r\n"), str_concat("sk_", "live_"))
    return has_crlf("a\rb")
        && has_crlf("a\nb")
        && !has_crlf("abcdef")
        && !d_crlf.allowed && str_eq(d_crlf.err, "crlf_detected")
        && !d_cr.allowed && str_eq(d_cr.err, "crlf_detected")
        && !d_lf.allowed && str_eq(d_lf.err, "crlf_detected")
        && !api_key_ct_eq(str_concat("sk_", "live_abc\n"), str_concat("sk_", "live_abc\n"))
        && !m_crlf.ok && str_eq(m_crlf.err, "crlf_detected")
        && str_eq(m_crlf.masked, "****")
        && str_eq(detect_key_env(str_concat("sk_", "live_abc\r\n")), "unknown")
}

pub fn test_constant_time_compare_and_verify() -> bool
    uses []
{
    let pol = policy_live_default()
    let expected = str_concat("sk_", "live_AbCdEfGhIjKlMnOpQrSt9aBc")
    let same = str_concat("sk_", "live_AbCdEfGhIjKlMnOpQrSt9aBc")
    let diff = str_concat("sk_", "live_AbCdEfGhIjKlMnOpQrSt9aBd")
    let test_k = str_concat("sk_", "test_AbCdEfGhIjKlMnOpQrSt9aBc")

    let v_ok = verify_api_key(expected, same, pol)
    let v_mismatch = verify_api_key(expected, diff, pol)
    let v_env = verify_api_key(expected, test_k, pol)
    let v_bad_exp = verify_api_key("short", same, pol)

    return api_key_ct_eq(expected, same)
        && !api_key_ct_eq(expected, diff)
        && !api_key_ct_eq("", "")
        && !api_key_ct_eq(expected, "")
        && !api_key_ct_eq("", same)
        && v_ok.allowed && str_eq(v_ok.env, "prod")
        && !v_mismatch.allowed && str_eq(v_mismatch.err, "key_mismatch")
        && !v_env.allowed && str_eq(v_env.err, "env_mismatch_test_in_prod")
        && !v_bad_exp.allowed && str_eq(v_bad_exp.err, "invalid_expected_key")
}

pub fn test_safe_masked_display() -> bool
    uses []
{
    let live_key = str_concat("sk_", "live_AbCdEfGhIjKlMnOpQrSt9aBc")
    let test_key = str_concat("sk_", "test_0123456789abcdefXYZ9")
    let custom_key = "ak_stage_1234567890wxyz"
    let short_key = str_concat("sk_", "live_12345")

    let m_live = mask_api_key(live_key, str_concat("sk_", "live_"))
    let m_auto_live = mask_api_key(live_key, "")
    let m_auto_test = mask_api_key(test_key, "")
    let m_custom = mask_api_key(custom_key, "ak_stage_")
    let m_short = mask_api_key(short_key, str_concat("sk_", "live_"))
    let m_mismatch = mask_api_key(test_key, str_concat("sk_", "live_"))
    let m_empty = mask_api_key("", str_concat("sk_", "live_"))
    let m_unknown = mask_api_key("opaque_secret_token_9999", "")

    return m_live.ok && str_eq(m_live.masked, str_concat("sk_", "live_****9aBc"))
        && m_auto_live.ok && str_eq(m_auto_live.masked, str_concat("sk_", "live_****9aBc"))
        && m_auto_test.ok && str_eq(m_auto_test.masked, str_concat("sk_", "test_****XYZ9"))
        && m_custom.ok && str_eq(m_custom.masked, "ak_stage_****wxyz")
        && m_short.ok && str_eq(m_short.masked, str_concat("sk_", "live_****"))
        && !m_mismatch.ok && str_eq(m_mismatch.masked, "****")
        && !m_empty.ok && str_eq(m_empty.masked, "****")
        && !m_unknown.ok && str_eq(m_unknown.masked, "****")
        && str_eq(mask_api_key_str(live_key, str_concat("sk_", "live_")), str_concat("sk_", "live_****9aBc"))
        && str_eq(mask_api_key_str("opaque_secret_token_9999", ""), "****")
}
