# structured_log

Zero-capability (`allow = []`, no capabilities/FFI) structured JSON log formatter for Isurus services with threshold-based level filtering, case-insensitive sensitive-key redaction, control-character/CRLF sanitization, and safe RFC 8259 JSON escaping.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in this package are **pure** (`uses []`) and require zero capabilities.

## Features

- **Log levels & threshold filtering**: `DEBUG` (`0`), `INFO` (`1`), `WARN` (`2`), `ERROR` (`3`), `FATAL` (`4`) with `should_log` / `should_log_code` and case-insensitive `parse_level` (also accepts `"WARNING"`).
- **Sensitive-key redaction**: Case-insensitive (trimmed) redaction to `"[REDACTED]"` for:
  `authorization`, `cookie`, `set-cookie`, `password`, `token`, `secret`, `api_key`, `x-api-key`.
  Applies to string, integer, and boolean fields added via `log_add_str`, `log_add_i64`, `log_add_bool`, and `log_add_str_with_config`.
- **Control-character & CRLF sanitization**: Collapses `\r\n` to `" "`, replaces standalone `\r`, `\n`, and `\t` with `" "`, and strips remaining ASCII control characters (`0x01..=0x1F`, `0x7F`, including ANSI escape `\x1b`).
- **Safe JSON escaping**: Escapes keys and string values via the `json_escape` builtin (quotes, backslashes, and JSON special characters).

## API

### Types
- `LogLevel`: `Debug` (`0`), `Info` (`1`), `Warn` (`2`), `Error` (`3`), `Fatal` (`4`)
- `LoggerConfig`: `{ service, min_level: i64, redact_sensitive: bool, sanitize_controls: bool }`
- `LogEntry`: `{ ts_ms: i64, level: i64, service, message, extra_fields_json, field_count: i64, redacted_count: i64 }`

### Functions
- Levels & parsing: `level_code`, `level_from_code`, `level_name`, `level_code_name`, `to_lower_ascii`, `parse_level`, `parse_level_or_default`, `should_log`, `should_log_code`
- Sanitization: `has_crlf`, `is_control_char`, `has_control_chars`, `sanitize_log_text`
- Redaction: `redacted_placeholder`, `is_sensitive_key`, `redact_value`
- Config: `logger_config_default`, `logger_config_new`, `with_min_level`, `with_redact_sensitive`, `with_sanitize_controls`
- Entries & formatting: `escape_json`, `log_entry_new`, `log_add_str`, `log_add_i64`, `log_add_bool`, `log_add_str_with_config`, `format_entry_json`, `emit_log`, `format_log`, `log_debug`, `log_info`, `log_warn`, `log_error`, `log_fatal`

## Verification

```sh
isurus check
isurus audit
isurus test
```
