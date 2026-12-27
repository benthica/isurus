# secrets_env_guard

Zero-capability (`allow = []`, no capabilities/FFI) startup config/env validation and redacted diagnostic summary reporter for Isurus.

## API

- **Required non-empty key/value check** (`check_required`): Rejects blank keys, blank/whitespace-only values, CRLF injection, and placeholder markers.
- **Placeholder rejection** (`is_placeholder_value`): Case-insensitive, trimmed check rejecting values containing `changeme`, `todo`, `example`, `your_key_here`, or `xxx`.
- **Secret minimum-length floor** (`check_secret`): Enforces a configurable minimum length (defaults to `default_secret_min_len() == 16` when `min_len <= 0`), plus CRLF, non-empty, and placeholder checks.
- **Port validation** (`is_valid_port`, `parse_port`, `check_port`): Accepts only strictly numeric ports in `1..=65535` with no CRLF, signs, or trailing text.
- **Positive timeout validation** (`is_valid_timeout`, `parse_positive_i64`, `check_timeout`): Accepts only strictly positive ASCII decimal integers (`> 0`, capped at 18 digits to prevent `i64` overflow).
- **CRLF rejection** (`has_crlf`): Rejects `\r` and `\n` in both keys and values across all validators.
- **Redacted diagnostic summary** (`report_new`, `report_add_*`, `report_is_ok`, `format_check_line`, `format_report`): Aggregates counts and per-key status lines without ever echoing secret or raw values (`value=[REDACTED]` for secrets, `value=<checked>` for non-secrets). Empty reports fail closed (`report_is_ok == false`).

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
