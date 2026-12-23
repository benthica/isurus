mod test_secrets_env_guard

import lib

pub fn test_required_non_empty_key_check() -> bool uses [] {
    let ok = check_required("APP_ENV", "production")
    let empty_val = check_required("APP_ENV", "")
    let blank_val = check_required("APP_ENV", "   \t  ")
    let empty_key = check_required("", "value")
    let blank_key = check_required("   ", "value")

    return ok.ok
        && str_eq(ok.reason, "ok")
        && !ok.is_secret
        && !empty_val.ok
        && str_eq(empty_val.reason, "empty_value")
        && !blank_val.ok
        && str_eq(blank_val.reason, "empty_value")
        && !empty_key.ok
        && str_eq(empty_key.reason, "invalid_key")
        && !blank_key.ok
        && str_eq(blank_key.reason, "invalid_key")
}

pub fn test_reject_placeholder_values_case_insensitive() -> bool uses [] {
    let p1 = check_required("DB_PASSWORD", "changeme")
    let p2 = check_required("DB_PASSWORD", "CHANGEME")
    let p3 = check_secret("API_KEY", "ToDo_replace_this_later_123456", 16)
    let p4 = check_required("SERVICE_URL", "https://example.internal")
    let p5 = check_secret("JWT_SECRET", "YOUR_KEY_HERE", 8)
    let p6 = check_secret("SIGNING_SECRET", "xxx-not-a-real-secret", 8)
    let valid = check_secret("SIGNING_SECRET", "k9Lm2pQ7rT4vW8zB3nF6", 16)

    return is_placeholder_value("ChangeMe")
        && is_placeholder_value(" TODO ")
        && is_placeholder_value("EXAMPLE")
        && is_placeholder_value("your_key_here")
        && is_placeholder_value("XxX")
        && !is_placeholder_value("k9Lm2pQ7rT4vW8zB3nF6")
        && !is_placeholder_value("")
        && !p1.ok && str_eq(p1.reason, "placeholder_value") && p1.is_secret
        && !p2.ok && str_eq(p2.reason, "placeholder_value")
        && !p3.ok && str_eq(p3.reason, "placeholder_value")
        && !p4.ok && str_eq(p4.reason, "placeholder_value")
        && !p5.ok && str_eq(p5.reason, "placeholder_value")
        && !p6.ok && str_eq(p6.reason, "placeholder_value")
        && valid.ok && str_eq(valid.reason, "ok")
}

pub fn test_secret_minimum_length_floor() -> bool uses [] {
    let too_short = check_secret("API_SECRET", "Ab1Cd2Ef3Gh4Ij5", 16)
    let exact_min = check_secret("API_SECRET", "Ab1Cd2Ef3Gh4Ij5K", 16)
    let default_floor_short = check_secret("API_SECRET", "short-val-123", 0)
    let default_floor_ok = check_secret("API_SECRET", "0123456789abcdef", 0)
    let empty_secret = check_secret("API_SECRET", "   ", 16)

    return default_secret_min_len() == 16
        && !too_short.ok
        && str_eq(too_short.reason, "below_min_length")
        && too_short.is_secret
        && exact_min.ok
        && str_eq(exact_min.reason, "ok")
        && !default_floor_short.ok
        && str_eq(default_floor_short.reason, "below_min_length")
        && default_floor_ok.ok
        && !empty_secret.ok
        && str_eq(empty_secret.reason, "empty_value")
}

pub fn test_port_validation_bounds_and_format() -> bool uses [] {
    let p_min = check_port("PORT", "1")
    let p_std = check_port("PORT", " 8080 ")
    let p_max = check_port("PORT", "65535")
    let p_zero = check_port("PORT", "0")
    let p_over = check_port("PORT", "65536")
    let p_neg = check_port("PORT", "-443")
    let p_plus = check_port("PORT", "+443")
    let p_alpha = check_port("PORT", "http")
    let p_empty = check_port("PORT", "")

    return parse_port("443") == 443
        && parse_port("0") == -1
        && parse_port("65536") == -1
        && parse_port("80a") == -1
        && p_min.ok
        && p_std.ok
        && p_max.ok
        && !p_zero.ok && str_eq(p_zero.reason, "invalid_port")
        && !p_over.ok && str_eq(p_over.reason, "invalid_port")
        && !p_neg.ok && str_eq(p_neg.reason, "invalid_port")
        && !p_plus.ok && str_eq(p_plus.reason, "invalid_port")
        && !p_alpha.ok && str_eq(p_alpha.reason, "invalid_port")
        && !p_empty.ok && str_eq(p_empty.reason, "empty_value")
}

pub fn test_positive_timeout_validation() -> bool uses [] {
    let t_one = check_timeout("TIMEOUT_MS", "1")
    let t_ok = check_timeout("TIMEOUT_MS", " 30000 ")
    let t_zero = check_timeout("TIMEOUT_MS", "0")
    let t_neg = check_timeout("TIMEOUT_MS", "-10")
    let t_unit = check_timeout("TIMEOUT_MS", "500ms")
    let t_float = check_timeout("TIMEOUT_MS", "1.5")
    let t_empty = check_timeout("TIMEOUT_MS", "  ")
    let t_overflow = check_timeout("TIMEOUT_MS", "999999999999999999999")

    return is_valid_timeout("1")
        && is_valid_timeout("5000")
        && !is_valid_timeout("0")
        && !is_valid_timeout("-1")
        && !is_valid_timeout("abc")
        && t_one.ok
        && t_ok.ok
        && !t_zero.ok && str_eq(t_zero.reason, "invalid_timeout")
        && !t_neg.ok && str_eq(t_neg.reason, "invalid_timeout")
        && !t_unit.ok && str_eq(t_unit.reason, "invalid_timeout")
        && !t_float.ok && str_eq(t_float.reason, "invalid_timeout")
        && !t_empty.ok && str_eq(t_empty.reason, "empty_value")
        && !t_overflow.ok && str_eq(t_overflow.reason, "invalid_timeout")
}

pub fn test_crlf_rejection_on_keys_and_values() -> bool uses [] {
    let req_cr = check_required("APP_ENV", "prod\rINJECTED=1")
    let req_lf = check_required("APP_ENV", "prod\nINJECTED=1")
    let sec_crlf = check_secret("API_SECRET", "Ab1Cd2Ef3Gh4Ij5K\r\nEXTRA=1", 16)
    let port_crlf = check_port("PORT", "8080\n")
    let timeout_crlf = check_timeout("TIMEOUT_MS", "5000\r\n")
    let key_crlf = check_required("APP\r\nENV", "prod")

    return has_crlf("a\rb")
        && has_crlf("a\nb")
        && !has_crlf("clean")
        && !req_cr.ok && str_eq(req_cr.reason, "crlf_rejected")
        && !req_lf.ok && str_eq(req_lf.reason, "crlf_rejected")
        && !sec_crlf.ok && str_eq(sec_crlf.reason, "crlf_rejected")
        && !port_crlf.ok && str_eq(port_crlf.reason, "crlf_rejected")
        && !timeout_crlf.ok && str_eq(timeout_crlf.reason, "crlf_rejected")
        && !key_crlf.ok && str_eq(key_crlf.reason, "crlf_in_key")
}

pub fn test_redacted_summary_never_echoes_secrets() -> bool uses [] {
    let secret_good = "s3cr3t_live_value_998877"
    let secret_bad = "tiny_pw_77"
    let mut r = report_new()
    r = report_add_required(r, "APP_ENV", "production")
    r = report_add_secret(r, "API_SECRET", secret_good, 16)
    r = report_add_secret(r, "DB_PASSWORD", secret_bad, 16)
    r = report_add_port(r, "PORT", "8443")
    r = report_add_timeout(r, "TIMEOUT_MS", "1500")
    let summary = format_report(r)

    return !report_is_ok(r)
        && r.checked_count == 5
        && r.passed_count == 4
        && r.failed_count == 1
        && r.secret_count == 2
        && r.redacted_count == 2
        && str_contains(summary, "status=FAIL checked=5 passed=4 failed=1 redacted=2")
        && str_contains(summary, "PASS APP_ENV (required) value=<checked> reason=ok")
        && str_contains(summary, "PASS API_SECRET (secret) value=[REDACTED] reason=ok")
        && str_contains(summary, "FAIL DB_PASSWORD (secret) value=[REDACTED] reason=below_min_length")
        && str_contains(summary, "PASS PORT (port) value=<checked> reason=ok")
        && str_contains(summary, "PASS TIMEOUT_MS (timeout) value=<checked> reason=ok")
        && !str_contains(summary, secret_good)
        && !str_contains(summary, secret_bad)
}

pub fn test_report_all_pass_and_empty_fail_closed() -> bool uses [] {
    let empty_report = report_new()
    let mut ok_report = report_new()
    ok_report = report_add_required(ok_report, "APP_NAME", "billing-svc")
    ok_report = report_add_secret(ok_report, "JWT_TOKEN", "zX9vB8nM7kL6jH5gF4dS", 16)
    ok_report = report_add_port(ok_report, "PORT", "443")
    ok_report = report_add_timeout(ok_report, "REQUEST_TIMEOUT_MS", "2000")
    let summary = format_report(ok_report)

    return !report_is_ok(empty_report)
        && report_is_ok(ok_report)
        && ok_report.checked_count == 4
        && ok_report.passed_count == 4
        && ok_report.failed_count == 0
        && ok_report.redacted_count == 1
        && str_contains(summary, "status=PASS checked=4 passed=4 failed=0 redacted=1")
        && !str_contains(summary, "zX9vB8nM7kL6jH5gF4dS")
}
