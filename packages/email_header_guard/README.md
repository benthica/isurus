# email_header_guard

Zero-capability (`allow = []`, no capabilities/FFI) CRLF-safe email header validator, single-address checker, and display-name sanitizer for Isurus.

## API

- **CRLF & control byte rejection** (`has_crlf`, `has_control_chars`): Rejects `\r`, `\n`, and any byte outside printable ASCII (`0x20..0x7E`) across all header names, header values, subjects, and email addresses.
- **Header name token & allowlist validation** (`is_valid_header_token`, `is_allowed_header_name`, `validate_header_name`, `validate_header_value`, `validate_subject`, `format_header_line`): Enforces `[A-Za-z0-9-]` token syntax (1–64 chars, no leading/trailing `-`), case-insensitive allowlist matching against standard safe email headers, non-empty trimmed values, and length caps (`998` for header values, `255` for subjects). `format_header_line` fails closed (`""`) on invalid input.
- **Single email address validation** (`validate_email_address`, `is_valid_email_address`): Enforces exactly one `@`, total length `<= 254`, local part `1..=64` (`[A-Za-z0-9._%+-]`, no leading/trailing `.` or `..`), domain `<= 253` with at least one `.`, valid labels (`1..=63`, `[A-Za-z0-9-]`, no leading/trailing `-`), alphabetic TLD `>= 2` chars, and rejects whitespace, quotes, angle brackets, commas, semicolons, colons, backslashes, and control bytes.
- **Safe display-name sanitizer & mailbox formatter** (`sanitize_display_name`, `format_mailbox`): Strips CRLF, control bytes, quotes, angle brackets, backslashes, and list/header delimiters; collapses repeated whitespace; trims edges; caps length at `78`. `format_mailbox` fails closed (`""`) if the address is invalid.

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
