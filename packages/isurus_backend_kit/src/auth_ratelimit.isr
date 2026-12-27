mod auth_ratelimit

// JWT/OIDC Bearer Auth Middleware (constant-time signature verification + exp/iss/claim_scope checks)
// and deterministic per-IP fixed-window Rate Limiter.

pub struct AuthPolicy {
    issuer: str,
    audience: str,
    required_scope: str,
    signing_key: secret[str],
}

pub struct AuthDecision {
    ok: bool,
    status_code: i64,
    subject: str,
    reason: str,
}

pub fn new_auth_policy(issuer: str, audience: str, required_scope: str, signing_key: secret[str]) -> AuthPolicy {
    return AuthPolicy {
        issuer: issuer,
        audience: audience,
        required_scope: required_scope,
        signing_key: signing_key,
    }
}

fn sign_token_body(signing_key: secret[str], body: str) -> str {
    let raw_key: str = declassify(signing_key)
    let mac_input: str = str_concat(raw_key, str_concat("|jwt-v1|", body))
    return str_slice(crypto_bytes_to_hex(crypto_blake2b(mac_input)), 0, 32)
}

// Mints a deterministic 3-segment token: "v1.<iss|aud|sub|claim_scope|exp>.<sig32>"
pub fn mint_bearer_token(
    policy: AuthPolicy,
    subject: str,
    claim_scope: str,
    exp_s: i64,
) -> str {
    let payload: str = str_concat(
        policy.issuer,
        str_concat(
            "|",
            str_concat(
                policy.audience,
                str_concat(
                    "|",
                    str_concat(
                        subject,
                        str_concat("|", str_concat(claim_scope, str_concat("|", i64_to_str(exp_s)))),
                    ),
                ),
            ),
        ),
    )
    let body: str = str_concat("v1.", payload)
    let sig: str = sign_token_body(policy.signing_key, body)
    return str_concat(body, str_concat(".", sig))
}

fn parse_pos_i64(s: str) -> i64 {
    let n: i64 = str_len(s)
    if n == 0 {
        return -1
    }
    let mut acc: i64 = 0
    let mut i: i64 = 0
    while i < n {
        let ch: str = str_slice(s, i, i + 1)
        let d: i64 = if str_eq(ch, "0") { 0 }
            else if str_eq(ch, "1") { 1 }
            else if str_eq(ch, "2") { 2 }
            else if str_eq(ch, "3") { 3 }
            else if str_eq(ch, "4") { 4 }
            else if str_eq(ch, "5") { 5 }
            else if str_eq(ch, "6") { 6 }
            else if str_eq(ch, "7") { 7 }
            else if str_eq(ch, "8") { 8 }
            else if str_eq(ch, "9") { 9 }
            else { -1 }
        if d < 0 {
            return -1
        }
        acc = acc * 10 + d
        i = i + 1
    }
    return acc
}

pub fn verify_bearer_header(policy: AuthPolicy, auth_header: str, now_s: i64) -> AuthDecision {
    if !str_starts_with(auth_header, "Bearer ") {
        return AuthDecision { ok: false, status_code: 401, subject: "", reason: "missing_bearer_token" }
    }
    let token: str = str_trim(str_slice(auth_header, 7, str_len(auth_header)))
    let tlen: i64 = str_len(token)
    if tlen < 37 || !str_starts_with(token, "v1.") {
        return AuthDecision { ok: false, status_code: 401, subject: "", reason: "malformed_token" }
    }
    let dot_pos: i64 = tlen - 33
    if !str_eq(str_slice(token, dot_pos, dot_pos + 1), ".") {
        return AuthDecision { ok: false, status_code: 401, subject: "", reason: "malformed_token" }
    }
    let body: str = str_slice(token, 0, dot_pos)
    let payload: str = str_slice(token, 3, dot_pos)
    let sig: str = str_slice(token, dot_pos + 1, tlen)

    let expected_sig: str = sign_token_body(policy.signing_key, body)
    if !ct_eq(sig, expected_sig) {
        return AuthDecision { ok: false, status_code: 401, subject: "", reason: "invalid_signature" }
    }

    let fields: vec[str] = str_split(payload, "|")
    let mut iss: str = ""
    let mut aud: str = ""
    let mut sub: str = ""
    let mut claim_scope: str = ""
    let mut exp_str: str = ""
    let mut fi: i64 = 0
    for f in fields {
        if fi == 0 {
            iss = f
        } else if fi == 1 {
            aud = f
        } else if fi == 2 {
            sub = f
        } else if fi == 3 {
            claim_scope = f
        } else if fi == 4 {
            exp_str = f
        }
        fi = fi + 1
    }
    if fi != 5 {
        return AuthDecision { ok: false, status_code: 401, subject: "", reason: "invalid_claims" }
    }
    let exp_s: i64 = parse_pos_i64(exp_str)
    if exp_s < 0 || now_s > exp_s {
        return AuthDecision { ok: false, status_code: 401, subject: sub, reason: "token_expired" }
    }
    if !str_eq(iss, policy.issuer) || !str_eq(aud, policy.audience) {
        return AuthDecision { ok: false, status_code: 401, subject: sub, reason: "issuer_or_audience_mismatch" }
    }
    if str_len(policy.required_scope) > 0 && !str_contains(claim_scope, policy.required_scope) {
        return AuthDecision { ok: false, status_code: 403, subject: sub, reason: "insufficient_scope" }
    }
    return AuthDecision { ok: true, status_code: 200, subject: sub, reason: "ok" }
}

// --- Per-IP Fixed-Window Rate Limiter ---

pub struct RateLimiter {
    window_s: i64,
    window_start_s: i64,
    max_per_ip: i64,
    hits_ledger: str,
    total_limited: i64,
}

pub struct RateLimitResult {
    allowed: bool,
    remaining: i64,
    retry_after_s: i64,
    limiter: RateLimiter,
}

pub fn new_rate_limiter(window_s: i64, max_per_ip: i64, now_s: i64) -> RateLimiter {
    let w: i64 = if window_s > 0 { window_s } else { 60 }
    let m: i64 = if max_per_ip > 0 { max_per_ip } else { 60 }
    return RateLimiter {
        window_s: w,
        window_start_s: now_s,
        max_per_ip: m,
        hits_ledger: "|",
        total_limited: 0,
    }
}

fn count_ip_hits(ledger: str, ip: str) -> i64 {
    let items: vec[str] = str_split(ledger, "|")
    let mut hits: i64 = 0
    for item in items {
        if str_eq(item, ip) {
            hits = hits + 1
        }
    }
    return hits
}

pub fn check_rate_limit(rl: RateLimiter, client_ip: str, now_s: i64) -> RateLimitResult {
    let ip: str = if str_len(str_trim(client_ip)) > 0 { str_trim(client_ip) } else { "127.0.0.1" }
    let elapsed: i64 = now_s - rl.window_start_s
    let reset: bool = elapsed >= rl.window_s || elapsed < 0
    let active_ledger: str = if reset { "|" } else { rl.hits_ledger }
    let active_start: i64 = if reset { now_s } else { rl.window_start_s }

    let current_hits: i64 = count_ip_hits(active_ledger, ip)
    if current_hits >= rl.max_per_ip {
        let retry_s: i64 = active_start + rl.window_s - now_s
        let safe_retry: i64 = if retry_s > 0 { retry_s } else { 1 }
        let next_rl: RateLimiter = RateLimiter {
            window_s: rl.window_s,
            window_start_s: active_start,
            max_per_ip: rl.max_per_ip,
            hits_ledger: active_ledger,
            total_limited: rl.total_limited + 1,
        }
        return RateLimitResult {
            allowed: false,
            remaining: 0,
            retry_after_s: safe_retry,
            limiter: next_rl,
        }
    }

    let next_ledger: str = str_concat(active_ledger, str_concat(ip, "|"))
    let next_rl: RateLimiter = RateLimiter {
        window_s: rl.window_s,
        window_start_s: active_start,
        max_per_ip: rl.max_per_ip,
        hits_ledger: next_ledger,
        total_limited: rl.total_limited,
    }
    return RateLimitResult {
        allowed: true,
        remaining: rl.max_per_ip - (current_hits + 1),
        retry_after_s: 0,
        limiter: next_rl,
    }
}
