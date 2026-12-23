mod test_security_gateway_kit

import lib

fn valid_hex_64() -> str {
    return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}

fn other_hex_64() -> str {
    return "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
}

fn valid_nonce() -> str {
    return "a1b2c3d4e5f60718"
}

fn default_cfg() -> SecurityConfig {
    return default_security_config("https://app.example.com", valid_nonce())
}

fn base_post_req() -> SecurityRequest {
    return SecurityRequest {
        method: "POST",
        origin: "https://app.example.com",
        request_method: "",
        request_headers: "",
        request_path: "/webhooks/orders",
        sig_header: str_concat("t=1000,v1=", valid_hex_64()),
        payload: "{\"order_id\":\"ord-42\"}",
        expected_sig_hex: valid_hex_64(),
        idempotency_key: "idem-order-42",
        request_hash: "sha256_abc123def456",
        now_secs: 1010,
        now_ms: 1010000,
    }
}

pub fn test_happy_path_execute_and_headers() -> bool {
    let cfg = default_cfg()
    let store = store_new(60000, 100)
    let req = base_post_req()
    let res = guard_webhook_request(req, cfg, store)
    return res.allowed
        && res.status == 200
        && str_eq(res.stage, "ok")
        && str_eq(res.action, "Execute")
        && store_len(res.store) == 1
        && str_contains(res.response_headers, "Access-Control-Allow-Origin: https://app.example.com\r\n")
        && str_contains(res.response_headers, "Vary: Origin\r\n")
        && str_contains(res.response_headers, "Content-Security-Policy: default-src 'none'")
        && str_contains(res.response_headers, "'nonce-a1b2c3d4e5f60718'")
        && str_contains(res.response_headers, "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\r\n")
        && str_contains(res.response_headers, "X-Content-Type-Options: nosniff\r\n")
        && str_contains(res.response_headers, "Referrer-Policy: no-referrer\r\n")
        && str_contains(res.response_headers, "X-Frame-Options: DENY\r\n")
        && str_eq(res.problem_json, "")
}

pub fn test_preflight_allow() -> bool {
    let cfg = default_cfg()
    let store = store_new(60000, 100)
    let ok_req = SecurityRequest {
        method: "OPTIONS",
        origin: "https://app.example.com",
        request_method: "POST",
        request_headers: "content-type, idempotency-key",
        request_path: "/webhooks/orders",
        sig_header: "",
        payload: "",
        expected_sig_hex: "",
        idempotency_key: "",
        request_hash: "",
        now_secs: 1010,
        now_ms: 1010000,
    }
    let ok_res = guard_webhook_request(ok_req, cfg, store)
    return ok_res.allowed
        && ok_res.status == 204
        && str_eq(ok_res.stage, "preflight")
        && str_eq(ok_res.action, "Preflight")
        && str_contains(ok_res.http_response, "HTTP/1.1 204 No Content\r\n")
        && str_contains(ok_res.response_headers, "Access-Control-Allow-Origin: https://app.example.com\r\n")
        && str_contains(ok_res.response_headers, "Strict-Transport-Security: max-age=31536000")
}

pub fn test_preflight_deny_returns_403_problem() -> bool {
    let cfg = default_cfg()
    let store = store_new(60000, 100)
    let bad_req = SecurityRequest {
        method: "OPTIONS",
        origin: "https://evil.example.com",
        request_method: "POST",
        request_headers: "content-type",
        request_path: "/webhooks/orders",
        sig_header: "",
        payload: "",
        expected_sig_hex: "",
        idempotency_key: "",
        request_hash: "",
        now_secs: 1010,
        now_ms: 1010000,
    }
    let bad_res = guard_webhook_request(bad_req, cfg, store)
    return !bad_res.allowed
        && bad_res.status == 403
        && str_eq(bad_res.stage, "cors")
        && str_eq(bad_res.err, "origin_not_allowed")
        && str_contains(bad_res.problem_json, "\"status\":403")
        && str_contains(bad_res.problem_json, "\"instance\":\"/webhooks/orders\"")
        && str_contains(bad_res.http_response, "Content-Type: application/problem+json\r\n")
        && !str_contains(bad_res.response_headers, "Access-Control-Allow-Origin")
}

pub fn test_cors_wildcard_with_credentials_fails_closed() -> bool {
    let unsafe_cors = cors_policy_new("*", "POST,OPTIONS", "Content-Type", true, 300)
    let cfg = SecurityConfig {
        cors: unsafe_cors,
        webhook_policy: policy_default_sha256(),
        csp_nonce: valid_nonce(),
        hsts: hsts_strict_options(),
    }
    let store = store_new(60000, 100)
    let res = guard_webhook_request(base_post_req(), cfg, store)
    return !res.allowed
        && res.status == 403
        && str_eq(res.stage, "cors")
        && str_eq(res.err, "wildcard_with_credentials")
        && str_contains(res.http_response, "application/problem+json")
}

pub fn test_webhook_bad_signature_returns_401() -> bool {
    let cfg = default_cfg()
    let store = store_new(60000, 100)
    let bad_sig_req = SecurityRequest {
        method: "POST",
        origin: "https://app.example.com",
        request_method: "",
        request_headers: "",
        request_path: "/webhooks/orders",
        sig_header: str_concat("t=1000,v1=", other_hex_64()),
        payload: "{\"order_id\":\"ord-42\"}",
        expected_sig_hex: valid_hex_64(),
        idempotency_key: "idem-order-42",
        request_hash: "sha256_abc123def456",
        now_secs: 1010,
        now_ms: 1010000,
    }
    let bad_sig = guard_webhook_request(bad_sig_req, cfg, store)
    return !bad_sig.allowed
        && bad_sig.status == 401
        && str_eq(bad_sig.stage, "webhook_sig")
        && str_eq(bad_sig.err, "signature_mismatch")
        && store_len(bad_sig.store) == 0
        && str_contains(bad_sig.problem_json, "\"status\":401")
}

pub fn test_webhook_replay_expired_returns_401() -> bool {
    let cfg = default_cfg()
    let store = store_new(60000, 100)
    let expired_req = SecurityRequest {
        method: "POST",
        origin: "https://app.example.com",
        request_method: "",
        request_headers: "",
        request_path: "/webhooks/orders",
        sig_header: str_concat("t=1000,v1=", valid_hex_64()),
        payload: "{\"order_id\":\"ord-42\"}",
        expected_sig_hex: valid_hex_64(),
        idempotency_key: "idem-order-42",
        request_hash: "sha256_abc123def456",
        now_secs: 1400,
        now_ms: 1400000,
    }
    let expired = guard_webhook_request(expired_req, cfg, store)
    return !expired.allowed
        && expired.status == 401
        && str_eq(expired.stage, "webhook_sig")
        && str_eq(expired.err, "timestamp_expired")
        && store_len(expired.store) == 0
}

pub fn test_malformed_webhook_header_returns_400() -> bool {
    let cfg = default_cfg()
    let store = store_new(60000, 100)
    let bad_hdr_req = SecurityRequest {
        method: "POST",
        origin: "https://app.example.com",
        request_method: "",
        request_headers: "",
        request_path: "/webhooks/orders",
        sig_header: "t=1000\r\nX-Injected: 1",
        payload: "{\"order_id\":\"ord-42\"}",
        expected_sig_hex: valid_hex_64(),
        idempotency_key: "idem-order-42",
        request_hash: "sha256_abc123def456",
        now_secs: 1010,
        now_ms: 1010000,
    }
    let res = guard_webhook_request(bad_hdr_req, cfg, store)
    return !res.allowed
        && res.status == 400
        && str_eq(res.stage, "webhook_sig")
        && str_eq(res.err, "header_injection")
        && str_contains(res.http_response, "Content-Type: application/problem+json\r\n")
}

pub fn test_idempotency_execute_inflight_conflict_replay() -> bool {
    let cfg = default_cfg()
    let s0 = store_new(60000, 100)
    let req = base_post_req()

    // 1. First request -> Execute
    let r1 = guard_webhook_request(req, cfg, s0)

    // 2. Duplicate while InFlight -> 409 InFlight
    let r_inflight = guard_webhook_request(req, cfg, r1.store)

    // 3. Same key with different payload hash -> 409 Conflict
    let conflict_req = SecurityRequest {
        method: "POST",
        origin: "https://app.example.com",
        request_method: "",
        request_headers: "",
        request_path: "/webhooks/orders",
        sig_header: str_concat("t=1000,v1=", valid_hex_64()),
        payload: "{\"order_id\":\"ord-99\"}",
        expected_sig_hex: valid_hex_64(),
        idempotency_key: "idem-order-42",
        request_hash: "sha256_different_hash",
        now_secs: 1015,
        now_ms: 1015000,
    }
    let r_conflict = guard_webhook_request(conflict_req, cfg, r1.store)

    // 4. Complete request, then same key & hash -> Replay
    let done = complete_webhook_request(
        r1.store,
        "idem-order-42",
        201,
        "{\"accepted\":true}",
        1020000,
    )
    let r_replay = guard_webhook_request(req, cfg, done.store)

    return r1.allowed
        && str_eq(r1.action, "Execute")
        && !r_inflight.allowed
        && r_inflight.status == 409
        && str_eq(r_inflight.stage, "idempotency")
        && str_eq(r_inflight.action, "InFlight")
        && str_contains(r_inflight.problem_json, "\"status\":409")
        && str_contains(r_inflight.http_response, "Content-Type: application/problem+json\r\n")
        && !r_conflict.allowed
        && r_conflict.status == 409
        && str_eq(r_conflict.stage, "idempotency")
        && str_eq(r_conflict.action, "Conflict")
        && done.ok
        && r_replay.allowed
        && r_replay.status == 201
        && str_eq(r_replay.stage, "replay")
        && str_eq(r_replay.action, "Replay")
        && r_replay.replay_status == 201
        && str_eq(r_replay.replay_body, "{\"accepted\":true}")
        && str_contains(r_replay.http_response, "HTTP/1.1 201 OK\r\n")
        && str_contains(r_replay.http_response, "Strict-Transport-Security: max-age=31536000")
        && str_contains(r_replay.http_response, "{\"accepted\":true}")
}

pub fn test_idempotency_abort_and_store_full_503() -> bool {
    let cfg = default_cfg()
    let s0 = store_new(60000, 1)
    let req = base_post_req()

    let r1 = guard_webhook_request(req, cfg, s0)

    let req2 = SecurityRequest {
        method: "POST",
        origin: "https://app.example.com",
        request_method: "",
        request_headers: "",
        request_path: "/webhooks/orders",
        sig_header: str_concat("t=1000,v1=", valid_hex_64()),
        payload: "{\"order_id\":\"ord-43\"}",
        expected_sig_hex: valid_hex_64(),
        idempotency_key: "idem-order-43",
        request_hash: "sha256_other_key",
        now_secs: 1012,
        now_ms: 1012000,
    }
    let full = guard_webhook_request(req2, cfg, r1.store)

    let ab = abort_webhook_request(r1.store, "idem-order-42")
    let r_retry = guard_webhook_request(req, cfg, ab.store)

    return r1.allowed
        && str_eq(r1.action, "Execute")
        && !full.allowed
        && full.status == 503
        && str_eq(full.stage, "idempotency")
        && str_eq(full.action, "Invalid")
        && str_eq(full.err, "store_full")
        && str_contains(full.problem_json, "\"status\":503")
        && ab.ok
        && r_retry.allowed
        && str_eq(r_retry.action, "Execute")
}

pub fn test_invalid_csp_nonce_and_hsts_fail_closed() -> bool {
    let store = store_new(60000, 100)
    let req = base_post_req()

    let bad_nonce_cfg = default_security_config("https://app.example.com", "short")
    let r_csp = guard_webhook_request(req, bad_nonce_cfg, store)

    let bad_hsts_cfg = SecurityConfig {
        cors: cors_policy_new("https://app.example.com", "POST,OPTIONS", "Content-Type", false, 600),
        webhook_policy: policy_default_sha256(),
        csp_nonce: valid_nonce(),
        hsts: hsts_options_new(3600, true, true),
    }
    let r_hsts = guard_webhook_request(req, bad_hsts_cfg, store)

    return !r_csp.allowed
        && r_csp.status == 500
        && str_eq(r_csp.stage, "csp")
        && str_eq(r_csp.err, "invalid_nonce")
        && store_len(r_csp.store) == 0
        && !r_hsts.allowed
        && r_hsts.status == 500
        && str_eq(r_hsts.stage, "hsts")
        && str_eq(r_hsts.err, "preload_requires_min_max_age")
        && store_len(r_hsts.store) == 0
}
