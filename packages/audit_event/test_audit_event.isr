mod test_audit_event

import lib

pub fn test_outcome_enum_codes_and_parsing() -> bool uses [] {
    return outcome_code(AuditOutcome.Allow) == 0
        && outcome_code(AuditOutcome.Deny) == 1
        && outcome_code(AuditOutcome.Error) == 2
        && is_valid_outcome_code(0)
        && is_valid_outcome_code(1)
        && is_valid_outcome_code(2)
        && !is_valid_outcome_code(-1)
        && !is_valid_outcome_code(3)
        && str_eq(outcome_name(AuditOutcome.Allow), "ALLOW")
        && str_eq(outcome_name(AuditOutcome.Deny), "DENY")
        && str_eq(outcome_name(AuditOutcome.Error), "ERROR")
        && str_eq(outcome_code_name(0), "ALLOW")
        && str_eq(outcome_code_name(1), "DENY")
        && str_eq(outcome_code_name(2), "ERROR")
        && str_eq(outcome_code_name(99), "")
        && parse_outcome("allow") == 0
        && parse_outcome(" DENY ") == 1
        && parse_outcome("ErRoR") == 2
        && parse_outcome("unknown") == -1
}

pub fn test_canonical_json_serialization_field_order() -> bool uses [] {
    let ev = audit_event_new("evt-001", "user:alice", "read", "doc:42", AuditOutcome.Allow, 1700000000000)
    let json = serialize_audit_event(ev)
    let expected = "{\"event_id\":\"evt-001\",\"ts_ms\":1700000000000,\"actor\":\"user:alice\",\"action\":\"read\",\"resource\":\"doc:42\",\"outcome\":\"ALLOW\"}"
    return audit_event_is_valid(ev)
        && str_eq(json, expected)
}

pub fn test_fail_closed_missing_required_fields() -> bool uses [] {
    let missing_id = audit_event_new("", "alice", "write", "res", AuditOutcome.Allow, 100)
    let blank_id = audit_event_new("   \r\n\t ", "alice", "write", "res", AuditOutcome.Allow, 100)
    let missing_actor = audit_event_new("e1", "", "write", "res", AuditOutcome.Allow, 100)
    let missing_action = audit_event_new("e2", "alice", "", "res", AuditOutcome.Deny, 100)
    let missing_resource = audit_event_new("e3", "alice", "write", "", AuditOutcome.Error, 100)
    let bad_outcome = audit_event_new_raw("e4", "alice", "write", "res", 99, 100)
    let bad_ts = audit_event_new("e5", "alice", "write", "res", AuditOutcome.Allow, -1)

    let r_bad_outcome = serialize_audit_event_result(bad_outcome)
    let r_bad_ts = serialize_audit_event_result(bad_ts)

    return str_eq(validate_audit_event(missing_id), "missing:event_id")
        && str_eq(serialize_audit_event(missing_id), "")
        && str_eq(validate_audit_event(blank_id), "missing:event_id")
        && str_eq(serialize_audit_event(blank_id), "")
        && str_eq(validate_audit_event(missing_actor), "missing:actor")
        && str_eq(serialize_audit_event(missing_actor), "")
        && str_eq(validate_audit_event(missing_action), "missing:action")
        && str_eq(serialize_audit_event(missing_action), "")
        && str_eq(validate_audit_event(missing_resource), "missing:resource")
        && str_eq(serialize_audit_event(missing_resource), "")
        && !r_bad_outcome.ok
        && str_eq(r_bad_outcome.json, "")
        && str_eq(r_bad_outcome.error, "invalid:outcome")
        && !r_bad_ts.ok
        && str_eq(r_bad_ts.json, "")
        && str_eq(r_bad_ts.error, "invalid:ts_ms")
}

pub fn test_sensitive_key_redaction_all_required_keys() -> bool uses [] {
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
        && !is_sensitive_key("actor_role")
        && !is_sensitive_key("request_id")
        && str_eq(redact_value("Authorization", "Bearer top-secret"), "[REDACTED]")
        && str_eq(redact_value("request_id", "req-99"), "req-99")
}

pub fn test_event_redacts_str_i64_and_bool_sensitive_fields() -> bool uses [] {
    let mut ev = audit_event_new("evt-002", "svc:auth", "login", "session", AuditOutcome.Deny, 2000)
    ev = audit_add_str(ev, "Authorization", "Bearer jwt-12345")
    ev = audit_add_str(ev, "cookie", "sid=abc")
    ev = audit_add_str(ev, "password", "hunter2")
    ev = audit_add_str(ev, "api_key", "sk_live_secret")
    ev = audit_add_i64(ev, "token", 987654)
    ev = audit_add_bool(ev, "secret", true)
    ev = audit_add_str(ev, "reason", "invalid_creds")
    ev = audit_add_i64(ev, "status", 401)
    ev = audit_add_bool(ev, "mfa", false)
    let json = serialize_audit_event(ev)

    return ev.field_count == 9
        && ev.redacted_count == 6
        && str_contains(json, "\"Authorization\":\"[REDACTED]\"")
        && str_contains(json, "\"cookie\":\"[REDACTED]\"")
        && str_contains(json, "\"password\":\"[REDACTED]\"")
        && str_contains(json, "\"api_key\":\"[REDACTED]\"")
        && str_contains(json, "\"token\":\"[REDACTED]\"")
        && str_contains(json, "\"secret\":\"[REDACTED]\"")
        && !str_contains(json, "jwt-12345")
        && !str_contains(json, "sid=abc")
        && !str_contains(json, "hunter2")
        && !str_contains(json, "sk_live_secret")
        && !str_contains(json, "987654")
        && str_contains(json, "\"reason\":\"invalid_creds\"")
        && str_contains(json, "\"status\":401")
        && str_contains(json, "\"mfa\":false")
}

pub fn test_crlf_and_control_char_sanitization() -> bool uses [] {
    let injected = "allow\r\nFAKE=1\rline2\nline3\tend\x1b[31m\x07\x7f"
    let clean = sanitize_text(injected)
    let mut ev = audit_event_new("evt\r\n003", "alice\nadmin", "read\titem", "res\x1b[0m", AuditOutcome.Allow, 3000)
    ev = audit_add_str(ev, "note\nkey", "val\r\nwith\x1bansi")
    let json = serialize_audit_event(ev)

    return has_crlf(injected)
        && has_control_chars(injected)
        && !has_crlf(clean)
        && !has_control_chars(clean)
        && str_eq(clean, "allow FAKE=1 line2 line3 end[31m")
        && !has_crlf(json)
        && !has_control_chars(json)
        && str_contains(json, "\"event_id\":\"evt 003\"")
        && str_contains(json, "\"actor\":\"alice admin\"")
        && str_contains(json, "\"action\":\"read item\"")
        && str_contains(json, "\"resource\":\"res[0m\"")
        && str_contains(json, "\"note key\":\"val withansi\"")
}

pub fn test_json_escaping_safety() -> bool uses [] {
    let tricky = "path\\to\\\"file\""
    let esc = escape_json(tricky)
    let mut ev = audit_event_new("evt-\"004\"", "user\\bob", "delete", tricky, AuditOutcome.Error, 4000)
    ev = audit_add_str(ev, "err\"k", "bad\\quote\"")
    let json = serialize_audit_event(ev)

    return str_contains(esc, "\\\\")
        && str_contains(esc, "\\\"file\\\"")
        && str_contains(json, "\"event_id\":\"evt-\\\"004\\\"\"")
        && str_contains(json, "\"actor\":\"user\\\\bob\"")
        && str_contains(json, "\"err\\\"k\":\"bad\\\\quote\\\"\"")
}

pub fn test_serialize_result_ok_shape() -> bool uses [] {
    let ev = audit_event_new("evt-005", "svc:billing", "charge", "inv:7", AuditOutcome.Allow, 0)
    let res = serialize_audit_event_result(ev)
    return res.ok
        && str_eq(res.error, "")
        && str_contains(res.json, "\"event_id\":\"evt-005\"")
        && str_contains(res.json, "\"ts_ms\":0")
        && str_contains(res.json, "\"outcome\":\"ALLOW\"")
}

pub fn test_to_lower_ascii() -> bool uses [] {
    return str_eq(to_lower_ascii("X-API-KEY_123!"), "x-api-key_123!")
        && str_eq(to_lower_ascii("Authorization"), "authorization")
        && str_eq(to_lower_ascii(""), "")
}
