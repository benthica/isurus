# password_policy

Zero-capability (`allow = []`) NIST SP 800-63B-aligned password policy validator for Isurus. Pure deterministic policy evaluation only — no I/O, network, hashing, or ambient state.

## Types

- `PasswordPolicy`: `min_len: i64`, `max_len: i64`, `reject_username: bool`, `reject_common: bool`, `reject_repeated: bool`, `strong_min_len: i64`
- `PasswordContext`: `username: str`, `email: str`
- `PasswordDecision`: `allowed: bool`, `err: str`, `tier: str` (`"Reject"`, `"Fair"`, or `"Strong"`), `score: i64` (`0..=4`), `length: i64`

## API

- Constructors:
  - `password_policy_new(min_len, max_len, reject_username, reject_common, reject_repeated, strong_min_len) -> PasswordPolicy`
  - `policy_default() -> PasswordPolicy` (`min_len = 12`, `max_len = 128`, `reject_username = true`, `reject_common = true`, `reject_repeated = true`, `strong_min_len = 16`)
  - `context_new(username, email) -> PasswordContext`
  - `context_empty() -> PasswordContext`
- Guards & helpers:
  - `has_crlf(s) -> bool` — detects `\r` or `\n`
  - `has_control_char(s) -> bool` — detects ASCII control characters `0x01..=0x1F` and `0x7F` (including CR, LF, tab, ESC, DEL; embedded NUL `0x00` is rejected by the Isurus lexer/runtime)
  - `is_all_repeated_char(s) -> bool` — returns `true` when `str_len(s) >= 2` and every byte matches the first byte
  - `is_common_password(password) -> bool` — ASCII case-insensitive exact match against the built-in common weak passwords list
  - `email_local_part(email) -> str` — extracts substring before the first `@` (or `""` if absent/empty)
  - `contains_ascii_ci(haystack, needle) -> bool` — ASCII case-insensitive substring check
  - `char_class_count(s) -> i64` — count of distinct classes present (lower, upper, digit, other)
  - `unique_char_count(s) -> i64` — count of distinct single-byte characters
- Validation & classification:
  - `validate_password(password, ctx, policy) -> PasswordDecision`
  - `validate_password_default(password, ctx) -> PasswordDecision`
  - `is_password_allowed(password, ctx, policy) -> bool`
  - `classify_tier(password, ctx, policy) -> str`

## Verification Order & Error Codes

Fail-closed evaluation order:
1. Policy bounds (`invalid_policy_bounds`)
2. CRLF across password, username, and email (`crlf_detected`)
3. ASCII control chars across password, username, and email (`control_char_detected`)
4. Empty password (`empty_password`)
5. Length bounds (`password_too_short`, `password_too_long`)
6. All-repeated single character when `reject_repeated` is enabled (`all_repeated_char`)
7. Common weak password list (case-insensitive) when `reject_common` is enabled (`common_weak_password`)
8. Username / email local-part containment (case-insensitive, for trimmed identifiers of length >= 3) when `reject_username` is enabled (`contains_username`, `contains_email_local_part`)

## Strength Tiers

For accepted passwords, score (`0..=4`) adds +1 for each of:
- `length >= policy.min_len`
- `length >= policy.strong_min_len`
- `char_class_count >= 3`
- `unique_char_count >= 8`

Tiers:
- `"Reject"`: failed any validation check (`score = 0`)
- `"Fair"`: allowed with `score < 3`
- `"Strong"`: allowed with `score >= 3`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

Pure package (`allow = []`, zero runtime capabilities required). All public functions are deterministic and perform no filesystem, network, process, or FFI I/O.
