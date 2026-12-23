mod appsec_pipeline_kit

import http_basic_auth
import api_key_policy
import sql_guard
import http_redirect_guard
import feature_flags
import secrets_env_guard
import http_problem
import password_policy

// Pure 0-cap (`[policy] allow = []`) AppSec startup + request gate composing:
//   Startup:
//     secrets_env_guard (required env, secret min-length, port, timeout, redacted report)
//   Request pipeline:
//     1. feature_flags        (rollout bucketing, kill-switch, denylist/allowlist)
//     2. http_basic_auth      (RFC 7617 Basic Auth + constant-time ct_eq)
//        / api_key_policy     (prefix/env guard + constant-time ct_eq + safe masking)
//     3. password_policy      (NIST SP 800-63B-aligned password validation & tiering)
//     4. sql_guard            (single-quoted string-aware SQL safety & read-only guard)
//     5. http_redirect_guard  (open-redirect & backslash/CRLF bypass prevention)
//     6. http_problem         (RFC 9457 application/problem+json error formatting)

// ── Startup environment validation gate ──────────────────────────────────────

pub struct StartupConfig {
    app_env: str,
    port: str,
    timeout_ms: str,
    signing_secret: str,
    min_secret_len: i64,
    instance_base: str,
}

pub struct StartupResult {
    ok: bool,
    status: i64,
    report: str,
    problem_json: str,
    http_response: str,
}

pub fn check_startup(cfg: StartupConfig) -> StartupResult
    uses []
{
    let mut rep = report_new()
    rep = report_add_required(rep, "APP_ENV", cfg.app_env)
    rep = report_add_port(rep, "PORT", cfg.port)
    rep = report_add_timeout(rep, "REQUEST_TIMEOUT_MS", cfg.timeout_ms)
    rep = report_add_secret(rep, "SIGNING_SECRET", cfg.signing_secret, cfg.min_secret_len)
    let formatted = format_report(rep)

    if report_is_ok(rep) {
        return StartupResult {
            ok: true,
            status: 200,
            report: formatted,
            problem_json: "",
            http_response: "",
        }
    }

    let prob = problem_new(
        "https://errors.example.invalid/appsec/startup-config",
        "Internal Server Error",
        500,
        "startup environment validation failed; inspect redacted report",
        cfg.instance_base,
    )
    return StartupResult {
        ok: false,
        status: 500,
        report: formatted,
        problem_json: to_json(prob),
        http_response: to_http_response(prob),
    }
}

// ── Request gate types & pipeline ────────────────────────────────────────────

pub struct AppSecConfig {
    flag: FeatureFlag,
    basic_policy: BasicAuthPolicy,
    api_key_policy: ApiKeyPolicy,
    expected_user: str,
    expected_pass: str,
    expected_api_key: str,
    pw_policy: PasswordPolicy,
    sql_policy: GuardPolicy,
    redirect_policy: RedirectPolicy,
    instance_base: str,
}

pub struct AppSecRequest {
    request_id: str,
    subject_id: str,
    auth_mode: str,
    auth_header: str,
    api_key: str,
    username: str,
    email: str,
    new_password: str,
    require_password_check: bool,
    sql_query: str,
    redirect_target: str,
}

pub struct AppSecDecision {
    allowed: bool,
    status: i64,
    stage: str,
    reason: str,
    principal: str,
    masked_key: str,
    pw_tier: str,
    safe_redirect: str,
    flag_bucket: i64,
    content_type: str,
    problem_json: str,
    http_response: str,
}

fn make_deny(
    status: i64,
    stage: str,
    reason: str,
    instance: str,
    masked_key: str,
    flag_bucket: i64,
) -> AppSecDecision
    uses []
{
    let type_uri = str_concat("https://errors.example.invalid/appsec/", stage)
    let prob = problem_new(
        type_uri,
        "",
        status,
        str_concat(str_concat(stage, ": "), reason),
        instance,
    )
    return AppSecDecision {
        allowed: false,
        status: status,
        stage: stage,
        reason: reason,
        principal: "",
        masked_key: masked_key,
        pw_tier: "",
        safe_redirect: "",
        flag_bucket: flag_bucket,
        content_type: content_type_problem_json(),
        problem_json: to_json(prob),
        http_response: to_http_response(prob),
    }
}

pub fn evaluate_request(cfg: AppSecConfig, req: AppSecRequest) -> AppSecDecision
    uses []
{
    let instance = str_concat(str_concat(cfg.instance_base, "/"), req.request_id)

    // 1. Feature flag rollout gate (fail closed)
    let flag_dec = evaluate_flag(cfg.flag, req.subject_id)
    if !flag_dec.enabled {
        let mut flag_status = 403
        if str_eq(flag_dec.reason, "kill_switch_off") {
            flag_status = 503
        } else if str_eq(flag_dec.err, "crlf_detected")
            || str_eq(flag_dec.err, "empty_flag_name")
            || str_eq(flag_dec.err, "empty_subject_id")
            || str_eq(flag_dec.err, "invalid_rollout_pct")
        {
            flag_status = 400
        }
        return make_deny(flag_status, "feature_flags", flag_dec.reason, instance, "", flag_dec.bucket)
    }

    // 2. Credential gate (http_basic_auth OR api_key_policy)
    let mut principal = ""
    let mut masked_key = ""
    if str_eq(req.auth_mode, "basic") {
        let auth_dec = validate_basic_auth(
            cfg.basic_policy,
            req.auth_header,
            cfg.expected_user,
            cfg.expected_pass,
        )
        if !auth_dec.allowed {
            return make_deny(auth_dec.status, "http_basic_auth", auth_dec.reason, instance, "", flag_dec.bucket)
        }
        principal = auth_dec.username
    } else if str_eq(req.auth_mode, "api_key") {
        masked_key = mask_api_key_str(req.api_key, cfg.api_key_policy.expected_prefix)
        let key_dec = verify_api_key(cfg.expected_api_key, req.api_key, cfg.api_key_policy)
        if !key_dec.allowed {
            return make_deny(401, "api_key_policy", key_dec.err, instance, masked_key, flag_dec.bucket)
        }
        principal = key_dec.env
    } else {
        return make_deny(401, "auth", "unsupported_auth_mode", instance, "", flag_dec.bucket)
    }

    // 3. Password policy gate (password_policy)
    let mut pw_tier = ""
    if req.require_password_check || str_len(req.new_password) > 0 {
        let pw_dec = validate_password(
            req.new_password,
            context_new(req.username, req.email),
            cfg.pw_policy,
        )
        if !pw_dec.allowed {
            return make_deny(422, "password_policy", pw_dec.err, instance, masked_key, flag_dec.bucket)
        }
        pw_tier = pw_dec.tier
    }

    // 4. SQL safety gate
    let sql_res = validate_query(req.sql_query, cfg.sql_policy)
    if !sql_res.ok {
        return make_deny(400, "sql_guard", sql_res.err, instance, masked_key, flag_dec.bucket)
    }

    // 5. Redirect safety gate
    let redir_res = validate_redirect_target_with_policy(req.redirect_target, cfg.redirect_policy)
    if !redir_res.ok {
        return make_deny(400, "http_redirect_guard", redir_res.error, instance, masked_key, flag_dec.bucket)
    }

    return AppSecDecision {
        allowed: true,
        status: 200,
        stage: "ok",
        reason: "",
        principal: principal,
        masked_key: masked_key,
        pw_tier: pw_tier,
        safe_redirect: redir_res.target,
        flag_bucket: flag_dec.bucket,
        content_type: "application/json",
        problem_json: "",
        http_response: "",
    }
}
