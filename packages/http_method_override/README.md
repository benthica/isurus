# http_method_override

Zero-capability (`allow = []`) safe HTTP method override and idempotency classifier for Isurus.

## Types

- `MethodOverridePolicy { allow_override: bool, allow_put: bool, allow_patch: bool, allow_delete: bool, allow_lowercase_override: bool, allow_whitespace_trim: bool }`
- `MethodDecision { allowed: bool, status: i64, effective_method: str, overridden: bool, safe: bool, idempotent: bool, csrf_required: bool, reason: str }`

## API

- Policy construction:
  - `method_override_policy_default()` (allows `POST` -> `PUT`/`PATCH`/`DELETE`, exact uppercase, no whitespace trimming)
  - `method_override_policy_disabled()` (rejects all method overrides while still validating and classifying requests)
  - `method_override_policy_new(allow_override, allow_put, allow_patch, allow_delete, allow_lowercase_override, allow_whitespace_trim)`
- Validation & safety helpers:
  - `has_crlf(s)` (detects `\r` or `\n`)
  - `has_control_or_non_ascii(s)` (detects bytes outside printable ASCII `0x20..=0x7E`, including `\t`, NUL, DEL)
  - `is_valid_method_token(method)` (non-empty, 1..=16 uppercase ASCII letters `[A-Z]` only)
  - `is_forbidden_method(method)` (`TRACE`, `CONNECT`)
  - `is_known_method(method)` (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`)
  - `is_allowed_override_target(policy, target)` (`PUT`, `PATCH`, `DELETE` gated by policy flags)
- Method classifiers:
  - `is_safe_method(method)` (exact uppercase `GET`, `HEAD`, `OPTIONS`)
  - `is_idempotent_method(method)` (exact uppercase `GET`, `HEAD`, `OPTIONS`, `PUT`, `DELETE`)
  - `requires_csrf_check(method)` (fail-closed: `false` only for exact uppercase `GET`, `HEAD`, `OPTIONS`; `true` for `POST`, `PUT`, `PATCH`, `DELETE`, forbidden, unknown, or malformed methods)
- Request resolution pipeline:
  - `resolve_method_override(policy, base_method, override_header) -> MethodDecision`
  - `resolve_method_override_default(base_method, override_header) -> MethodDecision`

## Security Rules

- Only `POST` requests may use method override. `GET`, `HEAD`, `OPTIONS`, `PUT`, `PATCH`, and `DELETE` are rejected with `403 override_base_not_post`.
- Only `PUT`, `PATCH`, and `DELETE` are permitted override targets. All other known targets (such as `GET`, `HEAD`, `OPTIONS`, `POST`) return `403 override_target_not_allowed`.
- `TRACE` and `CONNECT` are rejected with `405 forbidden_method` / `405 forbidden_override_method`.
- Unknown methods are rejected with `405 unknown_method` / `405 unknown_override_method`.
- CRLF and ASCII control characters are rejected with `400 crlf_injection` / `400 control_char`.

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
