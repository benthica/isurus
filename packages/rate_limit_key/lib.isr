mod rate_limit_key

// Zero-capability (`allow = []`) canonical rate-limit key builder and pure
// token-bucket quota evaluator. No I/O, network, clock, or ambient state.
//
// Key format: `rl:<tenant>:<method>:<route>:<actor_or_ip>`
// Fail-closed on empty components, invalid/oversized key lengths (never
// silently truncates), negative capacity/refill/tokens/cost, and clock
// regression (`now_ms < last_refill_ms`).

// Input tuple for building a canonical rate-limit key.
pub struct KeyInput {
    tenant: str,
    actor_or_ip: str,
    route: str,
    method: str,
}

// Outcome of canonical rate-limit key construction.
pub struct KeyResult {
    ok: bool,
    key: str,
    err: str,
}

// Pure integer token-bucket state.
// `rem_num` stores fractional refill progress in `[0, 999]` token-milliseconds.
pub struct TokenBucket {
    capacity: i64,
    tokens: i64,
    refill_per_sec: i64,
    last_refill_ms: i64,
    rem_num: i64,
}

// Outcome of a token-bucket refill or consume evaluation.
pub struct QuotaDecision {
    bucket: TokenBucket,
    allowed: bool,
    remaining: i64,
    retry_after_ms: i64,
    err: str,
}

// Default maximum canonical key length in bytes/characters.
pub fn default_max_key_len() -> i64
    uses []
{
    return 256
}

// ── Numeric helpers ──────────────────────────────────────────────────────────

fn i64_max() -> i64
    uses []
{
    return 9223372036854775807
}

fn clamp_non_negative(v: i64) -> i64
    uses []
{
    if v < 0 {
        return 0
    }
    return v
}

fn sat_add_nonneg(a: i64, b: i64) -> i64
    uses []
{
    let x = clamp_non_negative(a)
    let y = clamp_non_negative(b)
    let max_v = i64_max()
    if x > max_v - y {
        return max_v
    }
    return x + y
}

fn ceil_div_pos(a: i64, b: i64) -> i64
    uses []
{
    if a <= 0 {
        return 0
    }
    return ((a - 1) / b) + 1
}

// Overflow-safe elapsed calculation `now_ms - prev_ms`.
// Returns -1 on clock regression (`now_ms < prev_ms`).
fn elapsed_ms_checked(prev_ms: i64, now_ms: i64) -> i64
    uses []
{
    if now_ms < prev_ms {
        return -1
    }
    if prev_ms < 0 && now_ms > 0 {
        let max_v = i64_max()
        let neg_part = 0 - (prev_ms + 1)
        if now_ms > max_v - neg_part - 1 {
            return max_v
        }
        return now_ms + neg_part + 1
    }
    return now_ms - prev_ms
}

// ── Character & sanitization helpers ─────────────────────────────────────────

// Returns true if `s` contains CR (`\r`) or LF (`\n`).
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// Returns true if `s` contains a canonical key separator (`:` or `|`).
pub fn has_key_separator(s: str) -> bool
    uses []
{
    return str_contains(s, ":") || str_contains(s, "|")
}

fn ascii_char_to_lower(ch: str) -> str
    uses []
{
    let upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    let lower = "abcdefghijklmnopqrstuvwxyz"
    let mut i = 0
    while i < 26 {
        if str_eq(ch, str_slice(upper, i, i + 1)) {
            return str_slice(lower, i, i + 1)
        }
        i = i + 1
    }
    return ch
}

fn ascii_char_to_upper(ch: str) -> str
    uses []
{
    let upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    let lower = "abcdefghijklmnopqrstuvwxyz"
    let mut i = 0
    while i < 26 {
        if str_eq(ch, str_slice(lower, i, i + 1)) {
            return str_slice(upper, i, i + 1)
        }
        i = i + 1
    }
    return ch
}

fn is_separator_or_ctrl(ch: str, allow_slash: bool) -> bool
    uses []
{
    if str_eq(ch, "\r")
        || str_eq(ch, "\n")
        || str_eq(ch, "\t")
        || str_eq(ch, " ")
        || str_eq(ch, ":")
        || str_eq(ch, "|")
        || str_eq(ch, ";")
        || str_eq(ch, ",")
        || str_eq(ch, "\\")
    {
        return true
    }
    if !allow_slash && str_eq(ch, "/") {
        return true
    }
    return false
}

// Sanitizes a component string by trimming outer whitespace, replacing CRLF,
// whitespace, and delimiter characters with `_`, and applying optional ASCII
// case folding (`mode`: 0 = preserve, 1 = lower, 2 = upper).
fn sanitize_component_mode(raw: str, allow_slash: bool, case_mode: i64) -> str
    uses []
{
    let trimmed = str_trim(raw)
    let n = str_len(trimmed)
    let mut out = ""
    let mut i = 0
    while i < n {
        let ch = str_slice(trimmed, i, i + 1)
        if is_separator_or_ctrl(ch, allow_slash) {
            out = str_concat(out, "_")
        } else if case_mode == 1 {
            out = str_concat(out, ascii_char_to_lower(ch))
        } else if case_mode == 2 {
            out = str_concat(out, ascii_char_to_upper(ch))
        } else {
            out = str_concat(out, ch)
        }
        i = i + 1
    }
    return out
}

// Public sanitizer replacing CRLF, whitespace, and key delimiters with `_`.
pub fn sanitize_component(raw: str) -> str
    uses []
{
    return sanitize_component_mode(raw, false, 0)
}

fn normalize_route(raw: str) -> str
    uses []
{
    let sanitized = sanitize_component_mode(raw, true, 0)
    if str_len(sanitized) == 0 {
        return ""
    }
    if !str_starts_with(sanitized, "/") {
        return str_concat("/", sanitized)
    }
    return sanitized
}

fn key_ok(k: str) -> KeyResult
    uses []
{
    return KeyResult {
        ok: true,
        key: k,
        err: "",
    }
}

fn key_err(code: str) -> KeyResult
    uses []
{
    return KeyResult {
        ok: false,
        key: "",
        err: code,
    }
}

// ── Canonical key builders ───────────────────────────────────────────────────

// Builds a canonical rate-limit key `rl:<tenant>:<method>:<route>:<actor_or_ip>`.
// Sanitizes CRLF, whitespace, and key delimiters in each component, normalizes
// `tenant`/`actor_or_ip` to lowercase ASCII, `method` to uppercase ASCII, and
// ensures `route` begins with `/`.
// Fails closed with `key_too_long` if the resulting key exceeds `max_len`
// (never silently truncates, preventing cross-key collisions).
pub fn build_rate_limit_key(
    tenant: str,
    actor_or_ip: str,
    route: str,
    method: str,
    max_len: i64,
) -> KeyResult
    uses []
{
    if max_len < 1 {
        return key_err("invalid_max_len")
    }
    let t = sanitize_component_mode(tenant, false, 1)
    if str_len(t) == 0 {
        return key_err("empty_tenant")
    }
    let a = sanitize_component_mode(actor_or_ip, false, 1)
    if str_len(a) == 0 {
        return key_err("empty_actor_or_ip")
    }
    let r = normalize_route(route)
    if str_len(r) == 0 {
        return key_err("empty_route")
    }
    let m = sanitize_component_mode(method, false, 2)
    if str_len(m) == 0 {
        return key_err("empty_method")
    }
    let k = str_concat(
        str_concat(
            str_concat(str_concat("rl:", t), str_concat(":", m)),
            str_concat(":", r),
        ),
        str_concat(":", a),
    )
    if str_len(k) > max_len {
        return key_err("key_too_long")
    }
    return key_ok(k)
}

// Convenience builder using `default_max_key_len()` (256).
pub fn build_rate_limit_key_default(
    tenant: str,
    actor_or_ip: str,
    route: str,
    method: str,
) -> KeyResult
    uses []
{
    return build_rate_limit_key(tenant, actor_or_ip, route, method, default_max_key_len())
}

// Convenience builder accepting a `KeyInput` struct.
pub fn build_key_from_input(input: KeyInput, max_len: i64) -> KeyResult
    uses []
{
    return build_rate_limit_key(
        input.tenant,
        input.actor_or_ip,
        input.route,
        input.method,
        max_len,
    )
}

// Strict builder that rejects CRLF and delimiter injection (`:`, `|`) outright
// instead of sanitizing them, then builds the canonical key.
pub fn build_rate_limit_key_strict(
    tenant: str,
    actor_or_ip: str,
    route: str,
    method: str,
    max_len: i64,
) -> KeyResult
    uses []
{
    if has_crlf(tenant) || has_crlf(actor_or_ip) || has_crlf(route) || has_crlf(method) {
        return key_err("crlf_detected")
    }
    if has_key_separator(tenant)
        || has_key_separator(actor_or_ip)
        || has_key_separator(route)
        || has_key_separator(method)
    {
        return key_err("separator_detected")
    }
    return build_rate_limit_key(tenant, actor_or_ip, route, method, max_len)
}

// ── Token-bucket quota evaluator ─────────────────────────────────────────────

// Creates a full token bucket. Preserves passed `capacity` and `refill_per_sec`
// so negative configs fail closed when evaluated by `bucket_refill` / `bucket_consume`.
pub fn bucket_new(capacity: i64, refill_per_sec: i64, now_ms: i64) -> TokenBucket
    uses []
{
    let initial = clamp_non_negative(capacity)
    return TokenBucket {
        capacity: capacity,
        tokens: initial,
        refill_per_sec: refill_per_sec,
        last_refill_ms: now_ms,
        rem_num: 0,
    }
}

// Creates a token bucket with an explicit initial token count.
pub fn bucket_with_tokens(
    capacity: i64,
    initial_tokens: i64,
    refill_per_sec: i64,
    now_ms: i64,
) -> TokenBucket
    uses []
{
    let mut tok = initial_tokens
    if capacity >= 0 && tok > capacity {
        tok = capacity
    }
    return TokenBucket {
        capacity: capacity,
        tokens: tok,
        refill_per_sec: refill_per_sec,
        last_refill_ms: now_ms,
        rem_num: 0,
    }
}

fn decision_fail(b: TokenBucket, remaining: i64, code: str) -> QuotaDecision
    uses []
{
    return QuotaDecision {
        bucket: b,
        allowed: false,
        remaining: clamp_non_negative(remaining),
        retry_after_ms: -1,
        err: code,
    }
}

// Computes exact milliseconds required to refill `deficit` tokens given
// `refill_per_sec` and fractional remainder `rem_num` in `[0, 999]`.
// Returns -1 when `refill_per_sec <= 0`.
fn compute_retry_after_ms(deficit: i64, refill_per_sec: i64, rem_num: i64) -> i64
    uses []
{
    if deficit <= 0 {
        return 0
    }
    if refill_per_sec <= 0 {
        return -1
    }
    let max_v = i64_max()
    let q_def = deficit / refill_per_sec
    let m_def = deficit % refill_per_sec
    let mut rem = rem_num
    if rem < 0 {
        rem = 0
    }
    if rem >= 1000 {
        rem = 999
    }
    if q_def > max_v / 1000 {
        return max_v
    }
    let full_ms = q_def * 1000
    let mut extra_ms: i64 = 0
    if m_def <= max_v / 1000 {
        let mut need_tm = m_def * 1000
        if need_tm > rem {
            need_tm = need_tm - rem
            extra_ms = ceil_div_pos(need_tm, refill_per_sec)
        }
    } else {
        let rate_per_ms = refill_per_sec / 1000
        if rate_per_ms > 0 {
            extra_ms = ceil_div_pos(m_def, rate_per_ms)
        } else {
            extra_ms = 1000
        }
    }
    return sat_add_nonneg(full_ms, extra_ms)
}

// Pure token-bucket refill up to `now_ms`.
// Fails closed without mutating the bucket on:
// - `capacity < 0` (`negative_capacity`)
// - `capacity == 0` (`invalid_capacity`)
// - `refill_per_sec < 0` (`negative_refill_rate`)
// - `tokens < 0` (`negative_tokens`)
// - `now_ms < last_refill_ms` (`clock_regression`)
pub fn bucket_refill(b: TokenBucket, now_ms: i64) -> QuotaDecision
    uses []
{
    if b.capacity < 0 {
        return decision_fail(b, 0, "negative_capacity")
    }
    if b.capacity == 0 {
        return decision_fail(b, 0, "invalid_capacity")
    }
    if b.refill_per_sec < 0 {
        return decision_fail(b, 0, "negative_refill_rate")
    }
    if b.tokens < 0 {
        return decision_fail(b, 0, "negative_tokens")
    }
    let elapsed = elapsed_ms_checked(b.last_refill_ms, now_ms)
    if elapsed < 0 {
        return decision_fail(b, b.tokens, "clock_regression")
    }

    let mut cur_tok = b.tokens
    if cur_tok > b.capacity {
        cur_tok = b.capacity
    }
    let mut rem = b.rem_num
    if rem < 0 {
        rem = 0
    }
    if rem >= 1000 {
        rem = rem % 1000
    }
    if cur_tok == b.capacity {
        rem = 0
    }

    if elapsed == 0 || b.refill_per_sec == 0 || cur_tok >= b.capacity {
        let mut next_rem = rem
        if cur_tok >= b.capacity {
            next_rem = 0
        }
        return QuotaDecision {
            bucket: TokenBucket {
                capacity: b.capacity,
                tokens: cur_tok,
                refill_per_sec: b.refill_per_sec,
                last_refill_ms: now_ms,
                rem_num: next_rem,
            },
            allowed: true,
            remaining: cur_tok,
            retry_after_ms: 0,
            err: "",
        }
    }

    let rate = b.refill_per_sec
    let need = b.capacity - cur_tok
    let full_secs = elapsed / 1000
    let sub_ms = elapsed % 1000

    if full_secs > need / rate {
        return QuotaDecision {
            bucket: TokenBucket {
                capacity: b.capacity,
                tokens: b.capacity,
                refill_per_sec: rate,
                last_refill_ms: now_ms,
                rem_num: 0,
            },
            allowed: true,
            remaining: b.capacity,
            retry_after_ms: 0,
            err: "",
        }
    }
    let mut tok = cur_tok + (full_secs * rate)
    if tok >= b.capacity {
        return QuotaDecision {
            bucket: TokenBucket {
                capacity: b.capacity,
                tokens: b.capacity,
                refill_per_sec: rate,
                last_refill_ms: now_ms,
                rem_num: 0,
            },
            allowed: true,
            remaining: b.capacity,
            retry_after_ms: 0,
            err: "",
        }
    }

    if sub_ms > 0 {
        let need2 = b.capacity - tok
        let q_rate = rate / 1000
        let m_rate = rate % 1000
        if q_rate > need2 / sub_ms {
            return QuotaDecision {
                bucket: TokenBucket {
                    capacity: b.capacity,
                    tokens: b.capacity,
                    refill_per_sec: rate,
                    last_refill_ms: now_ms,
                    rem_num: 0,
                },
                allowed: true,
                remaining: b.capacity,
                retry_after_ms: 0,
                err: "",
            }
        }
        tok = tok + (q_rate * sub_ms)
        if tok >= b.capacity {
            return QuotaDecision {
                bucket: TokenBucket {
                    capacity: b.capacity,
                    tokens: b.capacity,
                    refill_per_sec: rate,
                    last_refill_ms: now_ms,
                    rem_num: 0,
                },
                allowed: true,
                remaining: b.capacity,
                retry_after_ms: 0,
                err: "",
            }
        }
        let sub_num = (m_rate * sub_ms) + rem
        let add_rem = sub_num / 1000
        rem = sub_num % 1000
        if add_rem >= b.capacity - tok {
            tok = b.capacity
            rem = 0
        } else {
            tok = tok + add_rem
        }
    }

    return QuotaDecision {
        bucket: TokenBucket {
            capacity: b.capacity,
            tokens: tok,
            refill_per_sec: rate,
            last_refill_ms: now_ms,
            rem_num: rem,
        },
        allowed: true,
        remaining: tok,
        retry_after_ms: 0,
        err: "",
    }
}

// Refills `b` up to `now_ms` and attempts to consume `cost` tokens.
// Fails closed on negative capacity/refill/tokens/cost, zero capacity,
// clock regression, cost exceeding capacity, or insufficient tokens.
pub fn bucket_consume(b: TokenBucket, now_ms: i64, cost: i64) -> QuotaDecision
    uses []
{
    let refilled = bucket_refill(b, now_ms)
    if !refilled.allowed {
        return refilled
    }
    let cur = refilled.bucket
    if cost < 0 {
        return decision_fail(cur, cur.tokens, "negative_cost")
    }
    if cost == 0 {
        return QuotaDecision {
            bucket: cur,
            allowed: true,
            remaining: cur.tokens,
            retry_after_ms: 0,
            err: "",
        }
    }
    if cost > cur.capacity {
        return decision_fail(cur, cur.tokens, "cost_exceeds_capacity")
    }
    if cur.tokens >= cost {
        let next_tok = cur.tokens - cost
        return QuotaDecision {
            bucket: TokenBucket {
                capacity: cur.capacity,
                tokens: next_tok,
                refill_per_sec: cur.refill_per_sec,
                last_refill_ms: cur.last_refill_ms,
                rem_num: cur.rem_num,
            },
            allowed: true,
            remaining: next_tok,
            retry_after_ms: 0,
            err: "",
        }
    }
    let deficit = cost - cur.tokens
    let retry_ms = compute_retry_after_ms(deficit, cur.refill_per_sec, cur.rem_num)
    return QuotaDecision {
        bucket: cur,
        allowed: false,
        remaining: cur.tokens,
        retry_after_ms: retry_ms,
        err: "rate_limited",
    }
}

// Evaluates a quota decision for an already-built `KeyResult`.
// Fails closed immediately if key construction failed.
pub fn evaluate_key_quota(
    key_res: KeyResult,
    b: TokenBucket,
    now_ms: i64,
    cost: i64,
) -> QuotaDecision
    uses []
{
    if !key_res.ok {
        return decision_fail(b, 0, key_res.err)
    }
    return bucket_consume(b, now_ms, cost)
}
