mod appsec_pipeline_kit_test

import lib

fn dummy_live_key() -> str
    uses []
{
    let pfx = str_concat("sk_", "live_")
    let body = "0123456789abcdef0123456789abcdef"
    return str_concat(pfx, body)
}

fn dummy_test_key() -> str
    uses []
{
    let pfx = str_concat("sk_", "test_")
    let body = "0123456789abcdef0123456789abcdef"
    return str_concat(pfx, body)
}

fn make_config(flag: FeatureFlag) -> AppSecConfig
    uses []
{
    let hosts: vec[str] = ["app.example.com"]
    return AppSecConfig {
        flag: flag,
        basic_policy: basic_auth_policy_default(),
        api_key_policy: policy_live_default(),
        expected_user: "alice",
        expected_pass: "s3cret",
        expected_api_key: dummy_live_key(),
        pw_policy: policy_default(),
        sql_policy: default_policy(),
        redirect_policy: redirect_policy_with_hosts(hosts),
        instance_base: "/requests",
    }
}

fn make_valid_basic_req() -> AppSecRequest
    uses []
{
    // Base64("alice:s3cret") = "YWxpY2U6czNjcmV0"
    return AppSecRequest {
        request_id: "req-1",
        subject_id: "user-42",
        auth_mode: "basic",
        auth_header: "Basic YWxpY2U6czNjcmV0",
        api_key: "",
        username: "alice",
        email: "alice@example.com",
        new_password: "Correct!HorseBattery99",
        require_password_check: true,
        sql_query: "SELECT id, name FROM users WHERE id = 42",
        redirect_target: "/dashboard?tab=security",
    }
}

fn make_valid_apikey_req() -> AppSecRequest
    uses []
{
    return AppSecRequest {
        request_id: "req-2",
        subject_id: "svc-billing",
        auth_mode: "api_key",
        auth_header: "",
        api_key: dummy_live_key(),
        username: "svc",
        email: "svc@example.com",
        new_password: "",
        require_password_check: false,
        sql_query: "SELECT id FROM invoices WHERE tenant = 'acme'",
        redirect_target: "https://app.example.com/done",
    }
}

fn test_startup_pass_redacts_secret() -> bool
    uses []
{
    let secret = "super-long-production-signing-key-9999"
    let cfg = StartupConfig {
        app_env: "prod",
        port: "8443",
        timeout_ms: "3000",
        signing_secret: secret,
        min_secret_len: 16,
        instance_base: "/startup",
    }
    let res = check_startup(cfg)
    if !res.ok || res.status != 200 {
        return false
    }
    if !str_contains(res.report, "[REDACTED]") {
        return false
    }
    return !str_contains(res.report, secret)
}

fn test_startup_rejects_placeholder_and_bad_port() -> bool
    uses []
{
    let cfg = StartupConfig {
        app_env: "prod",
        port: "99999",
        timeout_ms: "3000",
        signing_secret: "changeme_please_12345",
        min_secret_len: 16,
        instance_base: "/startup",
    }
    let res = check_startup(cfg)
    if res.ok || res.status != 500 {
        return false
    }
    if !str_contains(res.problem_json, "\"status\":500") {
        return false
    }
    return str_contains(res.http_response, "application/problem+json")
}

fn test_full_pipeline_basic_auth_allow() -> bool
    uses []
{
    let cfg = make_config(flag_rollout("appsec_v1", 100))
    let req = make_valid_basic_req()
    let dec = evaluate_request(cfg, req)
    return dec.allowed
        && dec.status == 200
        && str_eq(dec.stage, "ok")
        && str_eq(dec.principal, "alice")
        && str_eq(dec.pw_tier, "Strong")
        && str_eq(dec.safe_redirect, "/dashboard?tab=security")
}

fn test_full_pipeline_api_key_allow_and_mask() -> bool
    uses []
{
    let cfg = make_config(flag_rollout("appsec_v1", 100))
    let req = make_valid_apikey_req()
    let dec = evaluate_request(cfg, req)
    let expected_mask = str_concat(str_concat("sk_", "live_"), "****cdef")
    return dec.allowed
        && dec.status == 200
        && str_eq(dec.principal, "prod")
        && str_eq(dec.masked_key, expected_mask)
}

fn test_feature_flag_kill_switch_returns_503() -> bool
    uses []
{
    let cfg = make_config(flag_kill_switch("appsec_v1"))
    let req = make_valid_basic_req()
    let dec = evaluate_request(cfg, req)
    return !dec.allowed
        && dec.status == 503
        && str_eq(dec.stage, "feature_flags")
        && str_eq(dec.reason, "kill_switch_off")
        && str_eq(dec.content_type, "application/problem+json")
}

fn test_feature_flag_denylist_overrides_allowlist() -> bool
    uses []
{
    let deny: vec[str] = ["user-42"]
    let allow: vec[str] = ["user-42"]
    let flag = flag_new("appsec_v1", true, 100, deny, allow)
    let cfg = make_config(flag)
    let req = make_valid_basic_req()
    let dec = evaluate_request(cfg, req)
    return !dec.allowed
        && dec.status == 403
        && str_eq(dec.reason, "denylist_match")
}

fn test_basic_auth_wrong_password_returns_401() -> bool
    uses []
{
    let cfg = make_config(flag_rollout("appsec_v1", 100))
    let mut req = make_valid_basic_req()
    // Base64("alice:wrong!") = "YWxpY2U6d3Jvbmch"
    req.auth_header = "Basic YWxpY2U6d3Jvbmch"
    let dec = evaluate_request(cfg, req)
    return !dec.allowed
        && dec.status == 401
        && str_eq(dec.stage, "http_basic_auth")
        && str_contains(dec.problem_json, "\"status\":401")
}

fn test_api_key_test_in_prod_returns_401() -> bool
    uses []
{
    let cfg = make_config(flag_rollout("appsec_v1", 100))
    let mut req = make_valid_apikey_req()
    req.api_key = dummy_test_key()
    let dec = evaluate_request(cfg, req)
    return !dec.allowed
        && dec.status == 401
        && str_eq(dec.stage, "api_key_policy")
        && str_eq(dec.reason, "env_mismatch_test_in_prod")
}

fn test_unsupported_auth_mode_fails_closed() -> bool
    uses []
{
    let cfg = make_config(flag_rollout("appsec_v1", 100))
    let mut req = make_valid_basic_req()
    req.auth_mode = "none"
    let dec = evaluate_request(cfg, req)
    return !dec.allowed
        && dec.status == 401
        && str_eq(dec.reason, "unsupported_auth_mode")
}

fn test_password_policy_rejects_username_and_common() -> bool
    uses []
{
    let cfg = make_config(flag_rollout("appsec_v1", 100))
    let mut req1 = make_valid_basic_req()
    req1.new_password = "MySuperAlicePassword!99"
    let d1 = evaluate_request(cfg, req1)

    let mut req2 = make_valid_basic_req()
    req2.new_password = "Password1234"
    let d2 = evaluate_request(cfg, req2)

    return !d1.allowed
        && d1.status == 422
        && str_eq(d1.reason, "contains_username")
        && !d2.allowed
        && d2.status == 422
        && str_eq(d2.reason, "common_weak_password")
}

fn test_sql_guard_rejects_write_and_comment() -> bool
    uses []
{
    let cfg = make_config(flag_rollout("appsec_v1", 100))
    let mut req1 = make_valid_basic_req()
    req1.sql_query = "DROP TABLE users"
    let d1 = evaluate_request(cfg, req1)

    let mut req2 = make_valid_basic_req()
    req2.sql_query = "SELECT 1 -- bypass"
    let d2 = evaluate_request(cfg, req2)

    return !d1.allowed
        && d1.status == 400
        && str_eq(d1.stage, "sql_guard")
        && str_eq(d1.reason, "write_keyword_disallowed")
        && !d2.allowed
        && d2.status == 400
        && str_eq(d2.reason, "comment_disallowed")
}

fn test_redirect_guard_rejects_protocol_relative_and_evil_host() -> bool
    uses []
{
    let cfg = make_config(flag_rollout("appsec_v1", 100))
    let mut req1 = make_valid_basic_req()
    req1.redirect_target = "//evil.example/phish"
    let d1 = evaluate_request(cfg, req1)

    let mut req2 = make_valid_basic_req()
    req2.redirect_target = "https://evil.example/phish"
    let d2 = evaluate_request(cfg, req2)

    return !d1.allowed
        && d1.status == 400
        && str_eq(d1.stage, "http_redirect_guard")
        && str_eq(d1.reason, "protocol_relative")
        && !d2.allowed
        && d2.status == 400
        && str_eq(d2.reason, "disallowed_host")
}
