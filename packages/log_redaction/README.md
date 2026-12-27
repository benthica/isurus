# log_redaction

Zero-capability (`allow = []`, no capabilities/FFI) deterministic sensitive-field and token redaction helpers for Isurus log pipelines.

## Features

- **Sensitive-key detection** (`is_sensitive_key`): Case-insensitive, trimmed matching for `password`, `token`, `secret`, `authorization`, `cookie`, `set-cookie`, `api_key` / `api-key`, and `private_key` / `private-key` (including composite keys such as `db_password` or `X-API-Key`).
- **Key-value redaction** (`redact_kv`): Returns `"[REDACTED]"` for sensitive keys and preserves non-sensitive values unchanged.
- **Bearer header redaction** (`redact_bearer_header`): Case-insensitively redacts `Bearer <token>` and `Authorization: Bearer <token>` header values to `"Bearer [REDACTED]"` / `"Authorization: Bearer [REDACTED]"`.
- **Email masking** (`mask_email`): Masks valid addresses as `a***@domain`, returns `""` for empty input, and `"[REDACTED]"` for malformed addresses missing a valid local part or domain.
- **CRLF log-injection defense** (`strip_crlf`, `has_crlf`): Collapses `\r\n` to a single space and replaces standalone `\r` and `\n` with spaces.
- **Safe truncation cap** (`truncate_safe`): Caps log values at `max_len` bytes, appending `"...[truncated]"` when `max_len` exceeds the suffix length and never exceeding `max_len`.
- **Composed helpers** (`sanitize_log_value`, `format_kv_safe`): Apply redaction, CRLF stripping, and safe truncation together.

## API

- `redacted_placeholder() -> str`
- `truncation_suffix() -> str`
- `to_lower_ascii(s: str) -> str`
- `normalize_key(key: str) -> str`
- `is_sensitive_key(key: str) -> bool`
- `redact_kv(key: str, value: str) -> str`
- `redact_bearer_header(header_value: str) -> str`
- `mask_email(email: str) -> str`
- `has_crlf(s: str) -> bool`
- `strip_crlf(s: str) -> str`
- `truncate_safe(s: str, max_len: i64) -> str`
- `sanitize_log_value(key: str, value: str, max_len: i64) -> str`
- `format_kv_safe(key: str, value: str, max_len: i64) -> str`

## Verification

```sh
isurus check
isurus audit
isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
