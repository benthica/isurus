mod test_log_redaction

import lib

pub fn test_sensitive_key_detection_case_insensitive() -> bool
    uses []
{
    return is_sensitive_key("password")
        && is_sensitive_key("PASSWORD")
        && is_sensitive_key(" Password ")
        && is_sensitive_key("db_password")
        && is_sensitive_key("token")
        && is_sensitive_key("ACCESS_TOKEN")
        && is_sensitive_key("secret")
        && is_sensitive_key("Client_Secret")
        && is_sensitive_key("authorization")
        && is_sensitive_key("Authorization")
        && is_sensitive_key("cookie")
        && is_sensitive_key("Set-Cookie")
        && is_sensitive_key("api_key")
        && is_sensitive_key("API_KEY")
        && is_sensitive_key("X-API-Key")
        && is_sensitive_key("private_key")
        && is_sensitive_key("PRIVATE_KEY")
        && is_sensitive_key("rsa-private-key")
        && !is_sensitive_key("")
        && !is_sensitive_key("   ")
        && !is_sensitive_key("user_id")
        && !is_sensitive_key("request_path")
        && !is_sensitive_key("status_code")
        && !is_sensitive_key("latency_ms")
}

pub fn test_redact_kv_sensitive_and_safe_fields() -> bool
    uses []
{
    let fake_key = str_concat(str_concat("sk", "_test_"), "9999xxxx")
    let fake_tok = str_concat(str_concat("tok", "_demo_"), "abcdef12")
    let fake_pem = str_concat("BEGIN_", "PRIVATE_BODY")

    return str_eq(redact_kv("password", "hunter2"), "[REDACTED]")
        && str_eq(redact_kv("Token", fake_tok), "[REDACTED]")
        && str_eq(redact_kv("SECRET", "topsecret"), "[REDACTED]")
        && str_eq(redact_kv("Authorization", str_concat("Bearer ", fake_tok)), "[REDACTED]")
        && str_eq(redact_kv("cookie", "sid=abc123"), "[REDACTED]")
        && str_eq(redact_kv("api_key", fake_key), "[REDACTED]")
        && str_eq(redact_kv("private_key", fake_pem), "[REDACTED]")
        && str_eq(redact_kv("route", "/v1/health"), "/v1/health")
        && str_eq(redact_kv("method", "GET"), "GET")
}

pub fn test_redact_bearer_header() -> bool
    uses []
{
    let fake_jwt = str_concat("aaa.bbb.", "ccc")
    let h1 = str_concat("Bearer ", fake_jwt)
    let h2 = str_concat("bearer ", fake_jwt)
    let h3 = str_concat("  BEARER   ", fake_jwt)
    let h4 = str_concat("Authorization: Bearer ", fake_jwt)
    let h5 = "Authorization: Basic dXNlcjpwYXNz"
    let h6 = "bearer"

    return str_eq(redact_bearer_header(h1), "Bearer [REDACTED]")
        && str_eq(redact_bearer_header(h2), "Bearer [REDACTED]")
        && str_eq(redact_bearer_header(h3), "Bearer [REDACTED]")
        && str_eq(redact_bearer_header(h4), "Authorization: Bearer [REDACTED]")
        && str_eq(redact_bearer_header(h5), h5)
        && str_eq(redact_bearer_header(h6), "Bearer [REDACTED]")
        && str_eq(redact_bearer_header("no-auth-here"), "no-auth-here")
}

pub fn test_mask_email_variants() -> bool
    uses []
{
    return str_eq(mask_email("alice@example.com"), "a***@example.com")
        && str_eq(mask_email("  bob.smith@sub.domain.org  "), "b***@sub.domain.org")
        && str_eq(mask_email("x@example.io"), "x***@example.io")
        && str_eq(mask_email(""), "")
        && str_eq(mask_email("   "), "")
        && str_eq(mask_email("not-an-email"), "[REDACTED]")
        && str_eq(mask_email("@example.com"), "[REDACTED]")
        && str_eq(mask_email("alice@"), "[REDACTED]")
}

pub fn test_strip_crlf_log_injection_defense() -> bool
    uses []
{
    let injected = "ok\r\nFAKE=ERROR\rline2\nline3"
    let clean = strip_crlf(injected)

    return has_crlf(injected)
        && !has_crlf(clean)
        && str_eq(clean, "ok FAKE=ERROR line2 line3")
        && str_eq(strip_crlf("plain message"), "plain message")
        && str_eq(strip_crlf(""), "")
}

pub fn test_truncate_safe_caps_length() -> bool
    uses []
{
    let short_s = "hello"
    let long_s = "abcdefghijklmnopqrstuvwxyz0123456789"
    let capped = truncate_safe(long_s, 20)
    let tiny = truncate_safe(long_s, 5)
    let exact = truncate_safe(short_s, 5)

    return str_eq(truncate_safe(long_s, 0), "")
        && str_eq(truncate_safe(long_s, -4), "")
        && str_eq(exact, "hello")
        && str_eq(truncate_safe(short_s, 10), "hello")
        && str_len(capped) == 20
        && str_eq(capped, "abcdef...[truncated]")
        && str_len(tiny) == 5
        && str_eq(tiny, "abcde")
}

pub fn test_sanitize_log_value_and_format_kv_safe() -> bool
    uses []
{
    let fake_sec = str_concat("sec_", "value_123")
    let raw_msg = "hello\r\nworld with a very long payload that gets clipped"
    let safe_val = sanitize_log_value("msg", raw_msg, 24)
    let redacted_val = sanitize_log_value("API_KEY", fake_sec, 24)
    let kv_safe = format_kv_safe("note\nkey", "a\r\nb", 16)
    let kv_redacted = format_kv_safe("password", "secret-val", 16)

    return str_eq(redacted_val, "[REDACTED]")
        && !has_crlf(safe_val)
        && str_len(safe_val) == 24
        && str_eq(safe_val, "hello worl...[truncated]")
        && str_eq(kv_safe, "note key=a b")
        && str_eq(kv_redacted, "password=[REDACTED]")
}
