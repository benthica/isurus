mod test_structured_log

import lib

pub fn test_log_levels_and_parsing() -> bool {
    return level_code(LogLevel.Debug) == 0
        && level_code(LogLevel.Info) == 1
        && level_code(LogLevel.Warn) == 2
        && level_code(LogLevel.Error) == 3
        && level_code(LogLevel.Fatal) == 4
        && str_eq(level_name(LogLevel.Debug), "DEBUG")
        && str_eq(level_name(LogLevel.Info), "INFO")
        && str_eq(level_name(LogLevel.Warn), "WARN")
        && str_eq(level_name(LogLevel.Error), "ERROR")
        && str_eq(level_name(LogLevel.Fatal), "FATAL")
        && str_eq(level_code_name(-5), "DEBUG")
        && str_eq(level_code_name(99), "FATAL")
        && parse_level("debug") == 0
        && parse_level(" INFO ") == 1
        && parse_level("WaRn") == 2
        && parse_level("WARNING") == 2
        && parse_level("error") == 3
        && parse_level("FATAL") == 4
        && parse_level("trace") == -1
        && parse_level_or_default("unknown", LogLevel.Warn) == 2
}

pub fn test_threshold_filtering() -> bool {
    let cfg = logger_config_new("api", LogLevel.Warn)
    let d = log_debug(cfg, 1000, "verbose")
    let i = log_info(cfg, 1001, "started")
    let w = log_warn(cfg, 1002, "slow query")
    let e = log_error(cfg, 1003, "db timeout")
    let f = log_fatal(cfg, 1004, "panic")

    let strict = with_min_level(cfg, LogLevel.Fatal)
    return str_eq(d, "")
        && str_eq(i, "")
        && str_contains(w, "\"level\":\"WARN\"")
        && str_contains(e, "\"level\":\"ERROR\"")
        && str_contains(f, "\"level\":\"FATAL\"")
        && !should_log(LogLevel.Warn, LogLevel.Info)
        && should_log(LogLevel.Warn, LogLevel.Warn)
        && should_log(LogLevel.Warn, LogLevel.Fatal)
        && str_eq(log_error(strict, 1005, "suppressed"), "")
        && str_contains(log_fatal(strict, 1006, "crash"), "\"level\":\"FATAL\"")
}

pub fn test_default_logger_config_is_info() -> bool {
    let cfg = logger_config_default("worker")
    return cfg.min_level == 1
        && cfg.redact_sensitive
        && cfg.sanitize_controls
        && str_eq(log_debug(cfg, 10, "drop me"), "")
        && str_contains(log_info(cfg, 11, "keep me"), "\"msg\":\"keep me\"")
}

pub fn test_sensitive_key_redaction_all_required_keys() -> bool {
    return is_sensitive_key("authorization")
        && is_sensitive_key("Authorization")
        && is_sensitive_key(" AUTHORIZATION ")
        && is_sensitive_key("cookie")
        && is_sensitive_key("Cookie")
        && is_sensitive_key("set-cookie")
        && is_sensitive_key("Set-Cookie")
        && is_sensitive_key("password")
        && is_sensitive_key("PASSWORD")
        && is_sensitive_key("token")
        && is_sensitive_key("Token")
        && is_sensitive_key("secret")
        && is_sensitive_key("SECRET")
        && is_sensitive_key("api_key")
        && is_sensitive_key("API_KEY")
        && is_sensitive_key("x-api-key")
        && is_sensitive_key("X-API-Key")
        && !is_sensitive_key("user_id")
        && !is_sensitive_key("request_path")
        && str_eq(redact_value("Authorization", "Bearer abc"), "[REDACTED]")
        && str_eq(redact_value("path", "/healthz"), "/healthz")
}

pub fn test_entry_redacts_str_i64_and_bool_sensitive_fields() -> bool {
    let mut e = log_entry_new(2000, LogLevel.Info, "auth", "login")
    e = log_add_str(e, "Authorization", "Bearer super-secret-jwt")
    e = log_add_str(e, "Set-Cookie", "sid=xyz")
    e = log_add_str(e, "api_key", "sk_live_123")
    e = log_add_str(e, "X-API-Key", "k_999")
    e = log_add_i64(e, "token", 424242)
    e = log_add_bool(e, "secret", true)
    e = log_add_str(e, "user", "alice")
    e = log_add_i64(e, "status", 200)
    e = log_add_bool(e, "cached", false)
    let json = format_entry_json(e)

    return e.field_count == 9
        && e.redacted_count == 6
        && str_contains(json, "\"Authorization\":\"[REDACTED]\"")
        && str_contains(json, "\"Set-Cookie\":\"[REDACTED]\"")
        && str_contains(json, "\"api_key\":\"[REDACTED]\"")
        && str_contains(json, "\"X-API-Key\":\"[REDACTED]\"")
        && str_contains(json, "\"token\":\"[REDACTED]\"")
        && str_contains(json, "\"secret\":\"[REDACTED]\"")
        && !str_contains(json, "super-secret-jwt")
        && !str_contains(json, "sid=xyz")
        && !str_contains(json, "sk_live_123")
        && !str_contains(json, "424242")
        && str_contains(json, "\"user\":\"alice\"")
        && str_contains(json, "\"status\":200")
        && str_contains(json, "\"cached\":false")
}

pub fn test_crlf_and_control_char_sanitization() -> bool {
    let injected = "ok\r\nFAKE_LEVEL=ERROR\rline2\nline3\tend\x1b[31m\x07\x7f"
    let clean = sanitize_log_text(injected)

    let mut e = log_entry_new(3000, LogLevel.Info, "svc\r\nfake", injected)
    e = log_add_str(e, "note\nkey", "val\r\nwith\x1bansi")
    let json = format_entry_json(e)

    return has_crlf(injected)
        && has_control_chars(injected)
        && !has_crlf(clean)
        && !has_control_chars(clean)
        && str_eq(clean, "ok FAKE_LEVEL=ERROR line2 line3 end[31m")
        && !has_crlf(json)
        && !has_control_chars(json)
        && str_contains(json, "\"service\":\"svc fake\"")
        && str_contains(json, "\"note key\":\"val withansi\"")
}

pub fn test_json_escaping_safety() -> bool {
    let tricky = "say \"hi\" \\ path"
    let esc = escape_json(tricky)
    let mut e = log_entry_new(4000, LogLevel.Error, "gateway", tricky)
    e = log_add_str(e, "err\"k", "bad\\quote\"")
    let json = format_entry_json(e)

    return str_contains(esc, "\\\"hi\\\"")
        && str_contains(esc, "\\\\")
        && str_contains(json, "\"msg\":\"say \\\"hi\\\" \\\\ path\"")
        && str_contains(json, "\"err\\\"k\":\"bad\\\\quote\\\"\"")
}

pub fn test_config_flags_override_redaction_and_sanitization() -> bool {
    let mut cfg = logger_config_default("debug-svc")
    cfg = with_redact_sensitive(cfg, false)
    cfg = with_sanitize_controls(cfg, false)
    let e0 = log_entry_new(5000, LogLevel.Info, "debug-svc", "raw")
    let e1 = log_add_str_with_config(cfg, e0, "token", "visible-in-dev")
    let e2 = log_add_str_with_config(cfg, e1, "line", "a\nb")
    let json = format_entry_json(e2)

    return str_contains(json, "\"token\":\"visible-in-dev\"")
        && str_contains(json, "\"line\":\"a\\nb\"")
}

pub fn test_to_lower_ascii() -> bool {
    return str_eq(to_lower_ascii("X-API-KEY_123!"), "x-api-key_123!")
        && str_eq(to_lower_ascii("Authorization"), "authorization")
        && str_eq(to_lower_ascii(""), "")
}

pub fn test_emit_log_structure_and_empty_extra_fields() -> bool {
    let cfg = logger_config_new("billing", LogLevel.Info)
    let entry = log_entry_new(1700000000000, LogLevel.Info, "billing", "invoice paid")
    let json = emit_log(cfg, entry)
    return str_eq(json, "{\"ts_ms\":1700000000000,\"level\":\"INFO\",\"service\":\"billing\",\"msg\":\"invoice paid\"}")
}
