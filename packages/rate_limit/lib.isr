mod rate_limit

// Safe upper bound below i64::MAX for overflow-guarded arithmetic.
fn i64_max() -> i64
    uses []
{
    return 9223372036854775807
}

fn clamp_non_negative(v: i64) -> i64
    uses []
    post(r) => r >= 0
{
    if v < 0 {
        return 0
    }
    return v
}

// Saturating addition for non-negative i64 values.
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

// Overflow-safe ceiling division of milliseconds to whole seconds.
// Returns 0 for non-positive inputs and never overflows `ms + 999`.
pub fn ceil_ms_to_sec(ms: i64) -> i64
    uses []
    post(r) => r >= 0
{
    if ms <= 0 {
        return 0
    }
    return ((ms - 1) / 1000) + 1
}

// Overflow-safe ceiling division of `a / b` for `a >= 0, b > 0`.
fn ceil_div_pos(a: i64, b: i64) -> i64
    uses []
{
    if a <= 0 {
        return 0
    }
    return ((a - 1) / b) + 1
}

// Overflow-safe elapsed calculation `now_ms - prev_ms` when `now_ms >= prev_ms`.
// Returns -1 on clock regression (`now_ms < prev_ms`).
fn elapsed_ms_checked(prev_ms: i64, now_ms: i64) -> i64
    uses []
{
    if now_ms < prev_ms {
        return -1
    }
    // Both non-negative case or same sign is direct; handle extreme sign spread safely.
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

// Token bucket state using pure integer arithmetic.
// `rem_num` stores fractional progress in `[0, 999]` token-milliseconds.
pub struct TokenBucket {
    capacity: i64,
    tokens: i64,
    refill_per_sec: i64,
    last_refill_ms: i64,
    rem_num: i64,
}

// Outcome of a token bucket refill or consume operation.
pub struct TokenBucketResult {
    bucket: TokenBucket,
    allowed: bool,
    remaining: i64,
    retry_after_ms: i64,
    err: str,
}

// Fixed window counter state using pure integer arithmetic.
pub struct FixedWindow {
    limit: i64,
    window_ms: i64,
    window_start_ms: i64,
    count: i64,
}

// Outcome of a fixed window check/consume operation.
pub struct FixedWindowResult {
    window: FixedWindow,
    allowed: bool,
    limit: i64,
    remaining: i64,
    retry_after_ms: i64,
    reset_at_ms: i64,
    err: str,
}

// Creates a new full token bucket. Invalid negative config values are clamped to 0.
pub fn token_bucket_new(capacity: i64, refill_per_sec: i64, now_ms: i64) -> TokenBucket
    uses []
    post(r) => r.capacity >= 0 && r.tokens >= 0 && r.tokens <= r.capacity && r.rem_num >= 0 && r.rem_num < 1000
{
    let cap = clamp_non_negative(capacity)
    let rate = clamp_non_negative(refill_per_sec)
    return TokenBucket {
        capacity: cap,
        tokens: cap,
        refill_per_sec: rate,
        last_refill_ms: now_ms,
        rem_num: 0,
    }
}

// Creates a token bucket with an explicit starting token count (clamped to `[0, capacity]`).
pub fn token_bucket_with_tokens(capacity: i64, initial_tokens: i64, refill_per_sec: i64, now_ms: i64) -> TokenBucket
    uses []
    post(r) => r.capacity >= 0 && r.tokens >= 0 && r.tokens <= r.capacity && r.rem_num >= 0 && r.rem_num < 1000
{
    let cap = clamp_non_negative(capacity)
    let rate = clamp_non_negative(refill_per_sec)
    let mut tok = clamp_non_negative(initial_tokens)
    if tok > cap {
        tok = cap
    }
    return TokenBucket {
        capacity: cap,
        tokens: tok,
        refill_per_sec: rate,
        last_refill_ms: now_ms,
        rem_num: 0,
    }
}

// Normalizes bucket invariants defensively (never negative, never above capacity).
fn normalize_bucket(b: TokenBucket) -> TokenBucket
    uses []
{
    let cap = clamp_non_negative(b.capacity)
    let rate = clamp_non_negative(b.refill_per_sec)
    let mut tok = clamp_non_negative(b.tokens)
    if tok > cap {
        tok = cap
    }
    let mut rem = b.rem_num
    if rem < 0 {
        rem = 0
    }
    if rem >= 1000 {
        rem = rem % 1000
    }
    if tok == cap {
        rem = 0
    }
    return TokenBucket {
        capacity: cap,
        tokens: tok,
        refill_per_sec: rate,
        last_refill_ms: b.last_refill_ms,
        rem_num: rem,
    }
}

// Computes exact retry-after milliseconds needed to accumulate `deficit` tokens
// given `refill_per_sec` and current fractional remainder `rem_num` in `[0, 999]`.
// Returns -1 if `refill_per_sec <= 0` (bucket will never refill).
fn compute_bucket_retry_ms(deficit: i64, refill_per_sec: i64, rem_num: i64) -> i64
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
    // Remaining token-ms required after `q_def` full seconds.
    // `m_def < refill_per_sec`, so compute without overflowing `m_def * 1000`.
    let mut extra_ms: i64 = 0
    if m_def <= max_v / 1000 {
        let mut need_tm = m_def * 1000
        if need_tm > rem {
            need_tm = need_tm - rem
            extra_ms = ceil_div_pos(need_tm, refill_per_sec)
        }
    } else {
        // Split `m_def = (m_def / rate_k) ...` — use safe upper bound via quotient.
        // Since m_def > max_v / 1000 and m_def < refill_per_sec, refill_per_sec > max_v / 1000.
        // Split into 1000-step safe division: ceil(m_def / (refill_per_sec / 1000)).
        let rate_per_ms = refill_per_sec / 1000
        if rate_per_ms > 0 {
            extra_ms = ceil_div_pos(m_def, rate_per_ms)
        } else {
            extra_ms = 1000
        }
    }
    return sat_add_nonneg(full_ms, extra_ms)
}

// Refills the token bucket up to `now_ms` using overflow-free integer math.
// Fails closed on clock regression (`now_ms < bucket.last_refill_ms`) without
// modifying tokens, remainder, or `last_refill_ms`.
pub fn token_bucket_refill(raw_bucket: TokenBucket, now_ms: i64) -> TokenBucketResult
    uses []
{
    let b = normalize_bucket(raw_bucket)
    if b.capacity <= 0 {
        return TokenBucketResult {
            bucket: b,
            allowed: false,
            remaining: 0,
            retry_after_ms: -1,
            err: "invalid_capacity",
        }
    }
    let elapsed = elapsed_ms_checked(b.last_refill_ms, now_ms)
    if elapsed < 0 {
        return TokenBucketResult {
            bucket: b,
            allowed: false,
            remaining: b.tokens,
            retry_after_ms: -1,
            err: "clock_regression",
        }
    }
    if elapsed == 0 || b.refill_per_sec <= 0 {
        return TokenBucketResult {
            bucket: TokenBucket {
                capacity: b.capacity,
                tokens: b.tokens,
                refill_per_sec: b.refill_per_sec,
                last_refill_ms: now_ms,
                rem_num: b.rem_num,
            },
            allowed: true,
            remaining: b.tokens,
            retry_after_ms: 0,
            err: "",
        }
    }
    if b.tokens >= b.capacity {
        return TokenBucketResult {
            bucket: TokenBucket {
                capacity: b.capacity,
                tokens: b.capacity,
                refill_per_sec: b.refill_per_sec,
                last_refill_ms: now_ms,
                rem_num: 0,
            },
            allowed: true,
            remaining: b.capacity,
            retry_after_ms: 0,
            err: "",
        }
    }

    let rate = b.refill_per_sec
    let need = b.capacity - b.tokens
    let full_secs = elapsed / 1000
    let sub_ms = elapsed % 1000

    // Step 1: full seconds contribution, guarded against multiplication overflow.
    if full_secs > need / rate {
        return TokenBucketResult {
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
    let add_full = full_secs * rate
    let mut tok = b.tokens + add_full
    if tok >= b.capacity {
        return TokenBucketResult {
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

    // Step 2: sub-second milliseconds contribution, decomposed to prevent overflow
    // even when `refill_per_sec` is near `i64::MAX`.
    let mut rem = b.rem_num
    if sub_ms > 0 {
        let need2 = b.capacity - tok
        let q_rate = rate / 1000
        let m_rate = rate % 1000
        if q_rate > need2 / sub_ms {
            return TokenBucketResult {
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
        let add_q = q_rate * sub_ms
        tok = tok + add_q
        if tok >= b.capacity {
            return TokenBucketResult {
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
        // `m_rate <= 999`, `sub_ms <= 999`, `rem <= 999` => max 999000 (never overflows).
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

    let next = TokenBucket {
        capacity: b.capacity,
        tokens: tok,
        refill_per_sec: rate,
        last_refill_ms: now_ms,
        rem_num: rem,
    }
    return TokenBucketResult {
        bucket: next,
        allowed: true,
        remaining: tok,
        retry_after_ms: 0,
        err: "",
    }
}

// Refills up to `now_ms` and attempts to consume `cost` tokens.
// Fails closed on clock regression, invalid capacity, negative cost, or insufficient tokens.
// Tokens are guaranteed never to go negative.
pub fn token_bucket_consume(raw_bucket: TokenBucket, now_ms: i64, cost: i64) -> TokenBucketResult
    uses []
{
    let refilled = token_bucket_refill(raw_bucket, now_ms)
    if !refilled.allowed {
        return refilled
    }
    let b = refilled.bucket
    if cost < 0 {
        return TokenBucketResult {
            bucket: b,
            allowed: false,
            remaining: b.tokens,
            retry_after_ms: -1,
            err: "invalid_cost",
        }
    }
    if cost == 0 {
        return TokenBucketResult {
            bucket: b,
            allowed: true,
            remaining: b.tokens,
            retry_after_ms: 0,
            err: "",
        }
    }
    if cost > b.capacity {
        return TokenBucketResult {
            bucket: b,
            allowed: false,
            remaining: b.tokens,
            retry_after_ms: -1,
            err: "cost_exceeds_capacity",
        }
    }
    if b.tokens >= cost {
        let next_tok = b.tokens - cost
        let next = TokenBucket {
            capacity: b.capacity,
            tokens: next_tok,
            refill_per_sec: b.refill_per_sec,
            last_refill_ms: b.last_refill_ms,
            rem_num: b.rem_num,
        }
        return TokenBucketResult {
            bucket: next,
            allowed: true,
            remaining: next_tok,
            retry_after_ms: 0,
            err: "",
        }
    }
    let deficit = cost - b.tokens
    let retry_ms = compute_bucket_retry_ms(deficit, b.refill_per_sec, b.rem_num)
    return TokenBucketResult {
        bucket: b,
        allowed: false,
        remaining: b.tokens,
        retry_after_ms: retry_ms,
        err: "rate_limited",
    }
}

// Creates a new fixed window counter starting at `now_ms`.
pub fn fixed_window_new(limit: i64, window_ms: i64, now_ms: i64) -> FixedWindow
    uses []
    post(r) => r.limit >= 0 && r.window_ms >= 0 && r.count == 0
{
    return FixedWindow {
        limit: clamp_non_negative(limit),
        window_ms: clamp_non_negative(window_ms),
        window_start_ms: now_ms,
        count: 0,
    }
}

// Resets a fixed window counter to 0 starting at `now_ms`.
pub fn fixed_window_reset(fw: FixedWindow, now_ms: i64) -> FixedWindow
    uses []
    post(r) => r.count == 0
{
    return FixedWindow {
        limit: clamp_non_negative(fw.limit),
        window_ms: clamp_non_negative(fw.window_ms),
        window_start_ms: now_ms,
        count: 0,
    }
}

// Checks whether the window has expired at `now_ms` and attempts to consume `cost`.
// Fails closed on clock regression, invalid config, negative cost, or exhausted window.
pub fn fixed_window_consume(fw: FixedWindow, now_ms: i64, cost: i64) -> FixedWindowResult
    uses []
{
    let lim = clamp_non_negative(fw.limit)
    let win_ms = clamp_non_negative(fw.window_ms)
    let mut cur_count = clamp_non_negative(fw.count)
    if cur_count > lim {
        cur_count = lim
    }
    let base = FixedWindow {
        limit: lim,
        window_ms: win_ms,
        window_start_ms: fw.window_start_ms,
        count: cur_count,
    }
    if lim <= 0 || win_ms <= 0 {
        return FixedWindowResult {
            window: base,
            allowed: false,
            limit: lim,
            remaining: 0,
            retry_after_ms: -1,
            reset_at_ms: base.window_start_ms,
            err: "invalid_config",
        }
    }
    let elapsed = elapsed_ms_checked(base.window_start_ms, now_ms)
    if elapsed < 0 {
        return FixedWindowResult {
            window: base,
            allowed: false,
            limit: lim,
            remaining: lim - cur_count,
            retry_after_ms: -1,
            reset_at_ms: sat_add_nonneg(base.window_start_ms, win_ms),
            err: "clock_regression",
        }
    }

    let mut active = base
    let mut active_elapsed = elapsed
    if elapsed >= win_ms {
        active = FixedWindow {
            limit: lim,
            window_ms: win_ms,
            window_start_ms: now_ms,
            count: 0,
        }
        active_elapsed = 0
    }
    let reset_at = sat_add_nonneg(active.window_start_ms, win_ms)
    let avail = lim - active.count

    if cost < 0 {
        return FixedWindowResult {
            window: active,
            allowed: false,
            limit: lim,
            remaining: avail,
            retry_after_ms: -1,
            reset_at_ms: reset_at,
            err: "invalid_cost",
        }
    }
    if cost > lim {
        return FixedWindowResult {
            window: active,
            allowed: false,
            limit: lim,
            remaining: avail,
            retry_after_ms: -1,
            reset_at_ms: reset_at,
            err: "cost_exceeds_limit",
        }
    }
    if cost <= avail {
        let next_count = active.count + cost
        let next_rem = lim - next_count
        let next = FixedWindow {
            limit: lim,
            window_ms: win_ms,
            window_start_ms: active.window_start_ms,
            count: next_count,
        }
        return FixedWindowResult {
            window: next,
            allowed: true,
            limit: lim,
            remaining: next_rem,
            retry_after_ms: 0,
            reset_at_ms: reset_at,
            err: "",
        }
    }
    let retry_ms = win_ms - active_elapsed
    return FixedWindowResult {
        window: active,
        allowed: false,
        limit: lim,
        remaining: avail,
        retry_after_ms: retry_ms,
        reset_at_ms: reset_at,
        err: "rate_limited",
    }
}

// Header formatters (pure string helpers).

pub fn format_retry_after_header(retry_after_ms: i64) -> str
    uses []
{
    return str_concat("Retry-After: ", i64_to_str(ceil_ms_to_sec(retry_after_ms)))
}

pub fn format_ratelimit_limit_header(limit: i64) -> str
    uses []
{
    return str_concat("RateLimit-Limit: ", i64_to_str(clamp_non_negative(limit)))
}

pub fn format_ratelimit_remaining_header(remaining: i64) -> str
    uses []
{
    return str_concat("RateLimit-Remaining: ", i64_to_str(clamp_non_negative(remaining)))
}

pub fn format_ratelimit_reset_header(reset_after_ms: i64) -> str
    uses []
{
    return str_concat("RateLimit-Reset: ", i64_to_str(ceil_ms_to_sec(reset_after_ms)))
}

pub fn format_x_ratelimit_limit_header(limit: i64) -> str
    uses []
{
    return str_concat("X-RateLimit-Limit: ", i64_to_str(clamp_non_negative(limit)))
}

pub fn format_x_ratelimit_remaining_header(remaining: i64) -> str
    uses []
{
    return str_concat("X-RateLimit-Remaining: ", i64_to_str(clamp_non_negative(remaining)))
}

pub fn format_x_ratelimit_reset_header(reset_epoch_sec: i64) -> str
    uses []
{
    return str_concat("X-RateLimit-Reset: ", i64_to_str(clamp_non_negative(reset_epoch_sec)))
}

// Builds standard `RateLimit-*` headers, appending `Retry-After` when denied.
pub fn format_rate_limit_headers(limit: i64, remaining: i64, retry_after_ms: i64, allowed: bool) -> vec[str]
    uses []
{
    let mut headers: vec[str] = []
    headers.push(format_ratelimit_limit_header(limit))
    headers.push(format_ratelimit_remaining_header(remaining))
    if !allowed {
        headers.push(format_retry_after_header(retry_after_ms))
    }
    return headers
}

// Builds legacy `X-RateLimit-*` headers, appending `Retry-After` when denied.
pub fn format_x_rate_limit_headers(limit: i64, remaining: i64, retry_after_ms: i64, allowed: bool) -> vec[str]
    uses []
{
    let mut headers: vec[str] = []
    headers.push(format_x_ratelimit_limit_header(limit))
    headers.push(format_x_ratelimit_remaining_header(remaining))
    if !allowed {
        headers.push(format_retry_after_header(retry_after_ms))
    }
    return headers
}
