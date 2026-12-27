# http_redirect_guard

Zero-capability (`allow = []`) open-redirect prevention and safe redirect target validator for Isurus.

## Types

- `RedirectPolicy { max_length: i64, allow_absolute: bool, allowed_hosts: vec[str] }`
- `RedirectCheckResult { ok: bool, is_relative: bool, target: str, host: str, error: str }`

## API

- Policies:
  - `redirect_policy_default() -> RedirectPolicy` (`max_length: 2048`, relative single-slash paths only)
  - `redirect_policy_with_hosts(allowed_hosts) -> RedirectPolicy` (`max_length: 2048`, relative paths plus exact `https://` host allowlist)
  - `redirect_policy_new(max_length, allow_absolute, allowed_hosts) -> RedirectPolicy` (clamps negative `max_length` to `0`)
- Validation:
  - `validate_redirect_target(raw) -> RedirectCheckResult`
  - `validate_redirect_target_with_policy(raw, policy) -> RedirectCheckResult`
  - `is_safe_redirect_target(raw) -> bool`
  - `is_safe_redirect_target_with_policy(raw, policy) -> bool`
  - `sanitize_redirect_target(raw, fallback) -> str`
- Helpers:
  - `is_host_in_allowlist(host, allowed_hosts) -> bool`

## Security Checks

- Enforces length cap and rejects empty targets.
- Rejects literal CR/LF, non-printable/control bytes, and percent-encoded `%0D`, `%0A`, `%00`.
- Rejects leading whitespace (` `) that can bypass naive prefix checks.
- Allows single-slash relative paths (`/dashboard`, `/items?id=1`, `/docs#top`).
- Rejects protocol-relative targets (`//evil.com`, `///evil.com`, `/%2fevil.com`).
- Rejects backslash bypasses (`/\evil.com`, `\/evil.com`, `\\evil.com`, `/%5cevil.com`, `%5cevil.com`, and `%5c` in authority).
- Rejects dangerous schemes (`javascript:`, `data:`, `vbscript:`, `file:`, `http:`, etc.) and bare hosts (`evil.com/path`).
- Optional absolute redirect allowlist enforces `https://`, rejects userinfo (`@`, `%40`), allows only port `443` if explicitly specified, and requires exact host match (case-insensitive, trailing dots stripped).

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
