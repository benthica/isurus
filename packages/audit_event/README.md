# audit_event

Zero-capability (`allow = []`, no capabilities/FFI) structured security audit event builder and canonical JSON serializer for Isurus.

## API

- **Required fields**: `event_id`, `actor`, `action`, `resource`, `outcome`, `ts_ms`.
- **Outcome enum**: `AuditOutcome` (`Allow = 0`, `Deny = 1`, `Error = 2`) with `outcome_code`, `is_valid_outcome_code`, `outcome_from_code`, `outcome_name`, `outcome_code_name`, and case-insensitive `parse_outcome`.
- **Sensitive-key redaction**: Case-insensitive (trimmed) redaction to `"[REDACTED]"` for:
  `authorization`, `cookie`, `set-cookie`, `password`, `token`, `secret`, `api_key`, `x-api-key`.
  Applies to string, integer, and boolean metadata fields added via `audit_add_str`, `audit_add_i64`, and `audit_add_bool`.
- **CRLF & control-character sanitization**: Collapses `\r\n` to `" "`, replaces standalone `\r`, `\n`, and `\t` with `" "`, and strips remaining ASCII control characters (`0x01..=0x1F`, `0x7F`, including ANSI escape `\x1b`).
- **Safe JSON escaping**: Escapes keys and string values via the `json_escape` builtin (RFC 8259).
- **Fail-closed validation**: `validate_audit_event` and `serialize_audit_event` / `serialize_audit_event_result` reject missing/blank required fields (after sanitization and trimming), invalid outcome codes, and negative `ts_ms` values, returning `""` (or `AuditSerializeResult { ok: false, json: "", error: "..." }`).

## Canonical JSON Field Order

```json
{"event_id":"...","ts_ms":0,"actor":"...","action":"...","resource":"...","outcome":"ALLOW"}
```

Additional metadata fields are appended in insertion order after the required fields.

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
