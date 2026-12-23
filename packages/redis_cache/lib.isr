mod redis_cache

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

// TTL policy bounds (in seconds) with percentage jitter in [0, 100].
pub struct TtlPolicy {
    base_seconds: i64,
    min_seconds: i64,
    max_seconds: i64,
    jitter_percent: i64,
}

// Inclusive [lower_seconds, upper_seconds] bounds after clamping and jitter.
pub struct TtlBounds {
    lower_seconds: i64,
    upper_seconds: i64,
}

// Encoded RESP2 commands for an atomic sliding-window rate-limit check.
// Execute in order inside a Redis MULTI/EXEC transaction or Lua script.
pub struct SlidingWindowCommands {
    zremrangebyscore: str,
    zadd: str,
    zcard: str,
    pexpire: str,
}

// Cache-aside lookup decision.
// `state` is one of: "Hit", "Miss", "Stale".
pub struct CacheDecision {
    state: str,
    value: str,
    should_refresh: bool,
    remaining_ttl_ms: i64,
}

// ---------------------------------------------------------------------------
// Validation & Key Builders
// ---------------------------------------------------------------------------

// Returns true if `s` contains CR ('\r') or LF ('\n').
pub fn has_crlf(s: str) -> bool {
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// Returns true if `s` contains ASCII space, tab, CR, or LF.
pub fn has_whitespace(s: str) -> bool {
    return str_contains(s, " ")
        || str_contains(s, "\t")
        || str_contains(s, "\r")
        || str_contains(s, "\n")
}

// Validates a single key segment (namespace, entity, or id).
// Rejects empty strings, whitespace/CR/LF, and ':' delimiter injection.
pub fn is_valid_key_segment(s: str) -> bool {
    if str_len(s) == 0 {
        return false
    }
    if has_whitespace(s) {
        return false
    }
    if str_contains(s, ":") {
        return false
    }
    return true
}

// Validates a full Redis key (non-empty, no whitespace/CR/LF).
pub fn is_valid_key(key: str) -> bool {
    if str_len(key) == 0 {
        return false
    }
    if has_whitespace(key) {
        return false
    }
    return true
}

// Builds a safe `namespace:entity:id` cache key.
// Rejects empty segments, whitespace, CR/LF, and embedded ':' delimiters.
pub fn build_cache_key(namespace: str, entity: str, id: str) -> res[str, str] {
    if !is_valid_key_segment(namespace) {
        return Err("build_cache_key: invalid namespace")
    }
    if !is_valid_key_segment(entity) {
        return Err("build_cache_key: invalid entity")
    }
    if !is_valid_key_segment(id) {
        return Err("build_cache_key: invalid id")
    }
    let p1 = str_concat(namespace, ":")
    let p2 = str_concat(p1, entity)
    let p3 = str_concat(p2, ":")
    return Ok(str_concat(p3, id))
}

// Builds a safe `namespace:lock:resource:id` distributed lock key.
pub fn build_lock_key(namespace: str, resource: str, id: str) -> res[str, str] {
    if !is_valid_key_segment(namespace) {
        return Err("build_lock_key: invalid namespace")
    }
    if !is_valid_key_segment(resource) {
        return Err("build_lock_key: invalid resource")
    }
    if !is_valid_key_segment(id) {
        return Err("build_lock_key: invalid id")
    }
    let p1 = str_concat(namespace, ":lock:")
    let p2 = str_concat(p1, resource)
    let p3 = str_concat(p2, ":")
    return Ok(str_concat(p3, id))
}

// Builds a safe `namespace:rl:scope:id` rate-limit key.
pub fn build_ratelimit_key(namespace: str, bucket: str, id: str) -> res[str, str] {
    if !is_valid_key_segment(namespace) {
        return Err("build_ratelimit_key: invalid namespace")
    }
    if !is_valid_key_segment(bucket) {
        return Err("build_ratelimit_key: invalid bucket")
    }
    if !is_valid_key_segment(id) {
        return Err("build_ratelimit_key: invalid id")
    }
    let p1 = str_concat(namespace, ":rl:")
    let p2 = str_concat(p1, bucket)
    let p3 = str_concat(p2, ":")
    return Ok(str_concat(p3, id))
}

// ---------------------------------------------------------------------------
// Minimal RESP2 Command Encoding (local, zero-dependency)
// ---------------------------------------------------------------------------

fn encode_bulk_string(s: str) -> str {
    let len_str = i64_to_str(str_len(s))
    let p1 = str_concat(str_concat("$", len_str), "\r\n")
    let p2 = str_concat(p1, s)
    return str_concat(p2, "\r\n")
}

// Encodes a Redis command as a RESP2 array of bulk strings.
// Rejects empty command names and CR/LF injection in command or arguments.
pub fn encode_resp_command(cmd: str, args: vec[str]) -> res[str, str] {
    if str_len(cmd) == 0 {
        return Err("encode_resp_command: empty command")
    }
    if has_crlf(cmd) {
        return Err("encode_resp_command: CRLF injection detected in command")
    }
    let total = 1 + args.len()
    let mut out = str_concat(str_concat("*", i64_to_str(total)), "\r\n")
    out = str_concat(out, encode_bulk_string(cmd))
    let mut i = 0
    while i < args.len() {
        let arg = args[i]
        if has_crlf(arg) {
            return Err("encode_resp_command: CRLF injection detected in argument")
        }
        out = str_concat(out, encode_bulk_string(arg))
        i = i + 1
    }
    return Ok(out)
}

// ---------------------------------------------------------------------------
// TTL Policy Helpers (Clamping & Jitter Bounds)
// ---------------------------------------------------------------------------

// Clamps `seconds` into the inclusive range `[min_seconds, max_seconds]`.
pub fn clamp_ttl(seconds: i64, min_seconds: i64, max_seconds: i64) -> res[i64, str] {
    if min_seconds < 0 {
        return Err("clamp_ttl: negative min_seconds")
    }
    if max_seconds < min_seconds {
        return Err("clamp_ttl: max_seconds < min_seconds")
    }
    if seconds < min_seconds {
        return Ok(min_seconds)
    }
    if seconds > max_seconds {
        return Ok(max_seconds)
    }
    return Ok(seconds)
}

// Constructs a validated TTL policy.
pub fn ttl_policy_new(base_seconds: i64, min_seconds: i64, max_seconds: i64, jitter_percent: i64) -> res[TtlPolicy, str] {
    if min_seconds < 0 {
        return Err("ttl_policy_new: negative min_seconds")
    }
    if max_seconds < min_seconds {
        return Err("ttl_policy_new: max_seconds < min_seconds")
    }
    if base_seconds < 0 {
        return Err("ttl_policy_new: negative base_seconds")
    }
    if jitter_percent < 0 || jitter_percent > 100 {
        return Err("ttl_policy_new: jitter_percent must be in 0..100")
    }
    return Ok(TtlPolicy {
        base_seconds: base_seconds,
        min_seconds: min_seconds,
        max_seconds: max_seconds,
        jitter_percent: jitter_percent,
    })
}

// Computes inclusive jitter bounds `[lower, upper]` around clamped `base_seconds`.
pub fn ttl_jitter_bounds(base_seconds: i64, min_seconds: i64, max_seconds: i64, jitter_percent: i64) -> res[TtlBounds, str] {
    if jitter_percent < 0 || jitter_percent > 100 {
        return Err("ttl_jitter_bounds: jitter_percent must be in 0..100")
    }
    match clamp_ttl(base_seconds, min_seconds, max_seconds) {
        Ok(clamped) => {
            let delta = (clamped * jitter_percent) / 100
            let mut lower = clamped - delta
            let mut upper = clamped + delta
            if lower < min_seconds {
                lower = min_seconds
            }
            if upper > max_seconds {
                upper = max_seconds
            }
            return Ok(TtlBounds {
                lower_seconds: lower,
                upper_seconds: upper,
            })
        }
        Err(e) => {
            return Err(e)
        }
    }
}

// Deterministically applies jitter using `sample_permille` in [0, 1000].
// Keeps the helper pure (0-cap, no RNG capability required).
pub fn apply_ttl_jitter(policy: TtlPolicy, sample_permille: i64) -> res[i64, str] {
    if sample_permille < 0 || sample_permille > 1000 {
        return Err("apply_ttl_jitter: sample_permille must be in 0..1000")
    }
    match ttl_jitter_bounds(policy.base_seconds, policy.min_seconds, policy.max_seconds, policy.jitter_percent) {
        Ok(bounds) => {
            let span = bounds.upper_seconds - bounds.lower_seconds
            let offset = (span * sample_permille) / 1000
            return Ok(bounds.lower_seconds + offset)
        }
        Err(e) => {
            return Err(e)
        }
    }
}

// ---------------------------------------------------------------------------
// Sliding-Window Rate-Limit Command Builders
// ---------------------------------------------------------------------------

// Builds the 4 RESP2 commands for a sorted-set sliding-window rate limiter:
//   1. ZREMRANGEBYSCORE key -inf <window_start>
//   2. ZADD key <now_ms> <member>
//   3. ZCARD key
//   4. PEXPIRE key <window_ms>
pub fn build_sliding_window_commands(key: str, window_ms: i64, limit: i64, now_ms: i64, member: str) -> res[SlidingWindowCommands, str] {
    if !is_valid_key(key) {
        return Err("build_sliding_window_commands: invalid key")
    }
    if window_ms <= 0 {
        return Err("build_sliding_window_commands: window_ms must be positive")
    }
    if limit <= 0 {
        return Err("build_sliding_window_commands: limit must be positive")
    }
    if now_ms < 0 {
        return Err("build_sliding_window_commands: negative now_ms")
    }
    if str_len(member) == 0 || has_crlf(member) {
        return Err("build_sliding_window_commands: invalid member")
    }
    let mut window_start = now_ms - window_ms
    if window_start < 0 {
        window_start = 0
    }
    let c1 = encode_resp_command("ZREMRANGEBYSCORE", [key, "-inf", i64_to_str(window_start)])
    let c2 = encode_resp_command("ZADD", [key, i64_to_str(now_ms), member])
    let c3 = encode_resp_command("ZCARD", [key])
    let c4 = encode_resp_command("PEXPIRE", [key, i64_to_str(window_ms)])
    match c1 {
        Ok(zrem) => {
            match c2 {
                Ok(zadd) => {
                    match c3 {
                        Ok(zcard) => {
                            match c4 {
                                Ok(pexp) => {
                                    return Ok(SlidingWindowCommands {
                                        zremrangebyscore: zrem,
                                        zadd: zadd,
                                        zcard: zcard,
                                        pexpire: pexp,
                                    })
                                }
                                Err(e) => { return Err(e) }
                            }
                        }
                        Err(e) => { return Err(e) }
                    }
                }
                Err(e) => { return Err(e) }
            }
        }
        Err(e) => { return Err(e) }
    }
}

// Returns true when `current_count` is within the sliding-window `limit`.
pub fn sliding_window_allowed(current_count: i64, limit: i64) -> bool {
    if limit <= 0 || current_count < 0 {
        return false
    }
    return current_count <= limit
}

// Returns remaining request quota inside the current window, clamped at 0.
pub fn sliding_window_remaining(current_count: i64, limit: i64) -> i64 {
    if limit <= 0 || current_count < 0 {
        return 0
    }
    if current_count >= limit {
        return 0
    }
    return limit - current_count
}

// ---------------------------------------------------------------------------
// Lock-Token Acquire / Release Validation Helpers
// ---------------------------------------------------------------------------

// Validates a distributed lock token: non-empty, no whitespace/CR/LF, >= 16 bytes.
pub fn is_valid_lock_token(token: str) -> bool {
    if str_len(token) < 16 {
        return false
    }
    if has_whitespace(token) {
        return false
    }
    return true
}

// Constant-time lock-token verification using `ct_eq`.
// Rejects invalid/short/empty expected tokens so weak or unset locks cannot match.
pub fn verify_lock_token(expected: str, provided: str) -> bool {
    let same = ct_eq(expected, provided)
    if !is_valid_lock_token(expected) {
        return false
    }
    return same
}

// Builds `SET key token NX PX ttl_ms` as a RESP2 command.
pub fn build_lock_acquire_cmd(key: str, token: str, ttl_ms: i64) -> res[str, str] {
    if !is_valid_key(key) {
        return Err("build_lock_acquire_cmd: invalid key")
    }
    if !is_valid_lock_token(token) {
        return Err("build_lock_acquire_cmd: invalid lock token")
    }
    if ttl_ms <= 0 {
        return Err("build_lock_acquire_cmd: ttl_ms must be positive")
    }
    return encode_resp_command("SET", [key, token, "NX", "PX", i64_to_str(ttl_ms)])
}

// Builds an atomic compare-and-delete Lua `EVAL` command to safely release a lock.
pub fn build_lock_release_cmd(key: str, token: str) -> res[str, str] {
    if !is_valid_key(key) {
        return Err("build_lock_release_cmd: invalid key")
    }
    if !is_valid_lock_token(token) {
        return Err("build_lock_release_cmd: invalid lock token")
    }
    let script = "if redis.call(\"get\", KEYS[1]) == ARGV[1] then return redis.call(\"del\", KEYS[1]) else return 0 end"
    return encode_resp_command("EVAL", [script, "1", key, token])
}

// Verifies `provided_token` matches `expected_token` in constant time, then
// returns the atomic compare-and-delete release command.
pub fn validate_lock_release(key: str, expected_token: str, provided_token: str) -> res[str, str] {
    if !verify_lock_token(expected_token, provided_token) {
        return Err("validate_lock_release: lock token mismatch or invalid")
    }
    return build_lock_release_cmd(key, expected_token)
}

// ---------------------------------------------------------------------------
// Cache-Aside Decision Helpers (Hit / Miss / Stale)
// ---------------------------------------------------------------------------

// Evaluates a cache-aside lookup against soft and hard TTL thresholds (in ms).
// - Not found or `age_ms >= hard_ttl_ms` -> `Miss` (`should_refresh = true`)
// - `soft_ttl_ms <= age_ms < hard_ttl_ms` -> `Stale` (`should_refresh = true`, serve `value`)
// - `age_ms < soft_ttl_ms` -> `Hit` (`should_refresh = false`, serve `value`)
pub fn cache_aside_decide(found: bool, value: str, age_ms: i64, soft_ttl_ms: i64, hard_ttl_ms: i64) -> res[CacheDecision, str] {
    if soft_ttl_ms < 0 {
        return Err("cache_aside_decide: negative soft_ttl_ms")
    }
    if hard_ttl_ms < soft_ttl_ms {
        return Err("cache_aside_decide: hard_ttl_ms < soft_ttl_ms")
    }
    if age_ms < 0 {
        return Err("cache_aside_decide: negative age_ms")
    }
    if !found {
        return Ok(CacheDecision {
            state: "Miss",
            value: "",
            should_refresh: true,
            remaining_ttl_ms: 0,
        })
    }
    if age_ms >= hard_ttl_ms {
        return Ok(CacheDecision {
            state: "Miss",
            value: "",
            should_refresh: true,
            remaining_ttl_ms: 0,
        })
    }
    let remaining = hard_ttl_ms - age_ms
    if age_ms >= soft_ttl_ms {
        return Ok(CacheDecision {
            state: "Stale",
            value: value,
            should_refresh: true,
            remaining_ttl_ms: remaining,
        })
    }
    return Ok(CacheDecision {
        state: "Hit",
        value: value,
        should_refresh: false,
        remaining_ttl_ms: remaining,
    })
}

pub fn is_cache_hit(d: CacheDecision) -> bool {
    return str_eq(d.state, "Hit")
}

pub fn is_cache_miss(d: CacheDecision) -> bool {
    return str_eq(d.state, "Miss")
}

pub fn is_cache_stale(d: CacheDecision) -> bool {
    return str_eq(d.state, "Stale")
}
