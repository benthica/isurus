# `http_guard`

Pure backend API security guardrails for Isurus packages: strict Bearer token extraction, constant-time-backed token matching, an overflow-safe fixed-window rate limiter, and `application/json` `Content-Type` validation.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in `http_guard` are **pure** and require zero capabilities (`IO`, `Net.Listen`, `Crypto`, etc. are intentionally not requested).

## Types

- `RateWindow { max_requests: i64, window_ms: i64, window_start_ms: i64, count: i64, initialized: bool }`
- `RateDecision { window: RateWindow, allowed: bool }`

## API Reference

| Function | Description |
| --- | --- |
| `extract_bearer_token(auth_header: str) -> opt[str]` | Strictly checks exact `Bearer ` prefix (case-sensitive) and rejects empty tokens or tokens containing ASCII whitespace (` `, `\t`, `\r`, `\n`). |
| `token_matches(expected: str, provided: str) -> bool` | Compares tokens via Isurus's built-in `ct_eq` (`isurus_ct_eq_str` in `runtime/isurus_rt.h`). Rejects empty `expected` secrets. |
| `rate_window_new(max_requests: i64, window_ms: i64) -> RateWindow` | Creates a fixed-window rate limiter state (clamping negative inputs to `0`, which fails closed). |
| `rate_window_allow(w: RateWindow, now_ms: i64) -> RateDecision` | Evaluates a request at `now_ms`, returning the updated `RateWindow` and `allowed` flag. Overflow-safe across `i64` boundaries and fail-closed on backward clock jumps. |
| `is_valid_content_type_json(header_val: str) -> bool` | Returns `true` when the trimmed media type before any `;` parameter matches `application/json` (ASCII case-insensitive). |

## Usage with `http_router`

```isurus
import http_router
import http_guard

let require_json_and_auth = fn(
    auth_header: str,
    content_type: str,
    expected_token: str,
    limiter: RateWindow,
    now_ms: i64,
    req: HttpRequest,
    next: fn(HttpRequest) -> HttpResponse,
) -> HttpResponse {
    if !is_valid_content_type_json(content_type) {
        return response_json_error(415, "unsupported_media_type", "expected application/json")
    }
    let decision = rate_window_allow(limiter, now_ms)
    if !decision.allowed {
        return response_json_error(429, "rate_limited", "too many requests")
    }
    match extract_bearer_token(auth_header) {
        Some(tok) => {
            if !token_matches(expected_token, tok) {
                return response_json_error(401, "unauthorized", "invalid bearer token")
            }
            return next(req)
        }
        None => {
            return response_json_error(401, "unauthorized", "missing or malformed bearer token")
        }
    }
}
```

## Security Notes

- **Constant-time backing (`token_matches`)**: Backed by the Isurus runtime intrinsic `ct_eq(a, b)` -> `isurus_ct_eq_str` (`runtime/isurus_rt.h`), which XORs the two lengths and folds byte differences over `max(len(expected), len(provided))` into a `volatile size_t diff` accumulator without early exit on byte mismatch. Note that loop count still scales with `max(strlen(expected), strlen(provided))`, so avoid passing attacker-controlled mega-strings without an upstream size cap, and keep secret lengths fixed or high-entropy.
- **Secret storage**: Never hardcode tokens or API keys in source files. Load secrets from a dedicated secret manager or restricted environment/config at process startup.
- **TLS at the edge**: Terminate TLS at your reverse proxy, load balancer, or ingress edge (HTTPS only, HSTS enabled) so Bearer tokens are never transmitted in plaintext.
- **Rate limiting scope**: `RateWindow` is a pure single-bucket fixed-window state helper. For multi-tenant or distributed APIs, key one `RateWindow` per client/IP/token and consider sliding-window or token-bucket enforcement at the edge gateway as well.

## Verification

```sh
/tmp/v31_base/isurus/target/release/isurus check --manifest isurus.toml lib.isr
/tmp/v31_base/isurus/target/release/isurus audit --manifest isurus.toml lib.isr
/tmp/v31_base/isurus/target/release/isurus test --manifest isurus.toml test_http_guard.isr
```
