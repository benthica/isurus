# `redis_cache` — Pure 0-cap Cache-Aside, Rate-Limit & Lock Helpers

A self-contained, zero-capability (`allow = []`) Isurus package providing safe Redis cache key builders, TTL clamping and deterministic jitter helpers, RESP2 sliding-window rate-limit command builders, constant-time lock-token verification, and cache-aside decision helpers (`Hit`, `Miss`, `Stale`).

## Policy

- `[policy] allow = []` (pure module, zero I/O or FFI capabilities).
- Emits RESP2 wire-format commands so callers can execute them over any transport layer separately.

## API Overview

### Key Builders
All segment validators reject empty strings, ASCII whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`), and `':'` delimiter injection:
- `has_crlf(s: str) -> bool`
- `has_whitespace(s: str) -> bool`
- `is_valid_key_segment(s: str) -> bool`
- `is_valid_key(key: str) -> bool`
- `build_cache_key(namespace: str, entity: str, id: str) -> res[str, str]` -> `namespace:entity:id`
- `build_lock_key(namespace: str, resource: str, id: str) -> res[str, str]` -> `namespace:lock:resource:id`
- `build_ratelimit_key(namespace: str, bucket: str, id: str) -> res[str, str]` -> `namespace:rl:bucket:id`

### TTL Policy & Jitter
- `TtlPolicy { base_seconds, min_seconds, max_seconds, jitter_percent }`
- `TtlBounds { lower_seconds, upper_seconds }`
- `clamp_ttl(seconds: i64, min_seconds: i64, max_seconds: i64) -> res[i64, str]`
- `ttl_policy_new(base_seconds: i64, min_seconds: i64, max_seconds: i64, jitter_percent: i64) -> res[TtlPolicy, str]`
- `ttl_jitter_bounds(base_seconds: i64, min_seconds: i64, max_seconds: i64, jitter_percent: i64) -> res[TtlBounds, str]`
- `apply_ttl_jitter(policy: TtlPolicy, sample_permille: i64) -> res[i64, str]` (`sample_permille` in `0..1000`)

### Sliding-Window Rate Limiting
- `SlidingWindowCommands { zremrangebyscore, zadd, zcard, pexpire }`
- `encode_resp_command(cmd: str, args: vec[str]) -> res[str, str]`
- `build_sliding_window_commands(key: str, window_ms: i64, limit: i64, now_ms: i64, member: str) -> res[SlidingWindowCommands, str]`
- `sliding_window_allowed(current_count: i64, limit: i64) -> bool`
- `sliding_window_remaining(current_count: i64, limit: i64) -> i64`

### Distributed Lock-Token Validation
- `is_valid_lock_token(token: str) -> bool` (non-empty, no whitespace/CR/LF, length >= 16)
- `verify_lock_token(expected: str, provided: str) -> bool` (constant-time `ct_eq`, rejects invalid expected tokens)
- `build_lock_acquire_cmd(key: str, token: str, ttl_ms: i64) -> res[str, str]` (`SET key token NX PX ttl_ms`)
- `build_lock_release_cmd(key: str, token: str) -> res[str, str]` (atomic Lua compare-and-delete `EVAL`)
- `validate_lock_release(key: str, expected_token: str, provided_token: str) -> res[str, str]`

### Cache-Aside Decisions
- `CacheDecision { state, value, should_refresh, remaining_ttl_ms }` (`state` is `"Hit"`, `"Miss"`, or `"Stale"`)
- `cache_aside_decide(found: bool, value: str, age_ms: i64, soft_ttl_ms: i64, hard_ttl_ms: i64) -> res[CacheDecision, str]`
- `is_cache_hit(d: CacheDecision) -> bool`
- `is_cache_miss(d: CacheDecision) -> bool`
- `is_cache_stale(d: CacheDecision) -> bool`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check lib.isr
/tmp/isurus_320/target/release/isurus audit lib.isr
/tmp/isurus_320/target/release/isurus test test_redis_cache.isr
```

## Capabilities

Pure package (`allow = []`, zero runtime capabilities required). All public functions are deterministic and perform no filesystem, network, process, or FFI I/O.
