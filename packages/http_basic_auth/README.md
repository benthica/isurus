# http_basic_auth

Zero-capability (`allow = []`) RFC 7617 HTTP Basic Authentication parser, validator, and constant-time credential matcher for Isurus.

## Types

- `BasicAuthPolicy { max_header_len: i64, max_username_len: i64, max_password_len: i64, allow_empty_password: bool }`
- `Base64DecodeResult { ok: bool, value: str, error: str }`
- `BasicAuthCredentials { ok: bool, username: str, password: str, error: str }`
- `BasicAuthDecision { allowed: bool, status: i64, reason: str, username: str }`

## API

- Policy construction & validation:
  - `basic_auth_policy_new(max_header_len, max_username_len, max_password_len, allow_empty_password)`
  - `basic_auth_policy_default()` (`max_header_len = 1024`, `max_username_len = 256`, `max_password_len = 512`, `allow_empty_password = false`)
  - `is_policy_valid(policy)`
- Safety & Base64 helpers:
  - `has_crlf_or_ctl(s)` (rejects CR, LF, tab, ASCII control chars, and non-printable ASCII)
  - `base64_char_value(ch)` (RFC 4648 standard alphabet `A-Z`, `a-z`, `0-9`, `+`, `/`)
  - `is_valid_base64(token)`
  - `decode_base64_strict(token) -> Base64DecodeResult` (strict length, padding position, canonical zero-pad-bit check per RFC 4648 §3.5, printable ASCII output)
- Header parsing & constant-time matching:
  - `parse_basic_auth_header(header, max_header_len) -> BasicAuthCredentials` (ASCII case-insensitive `Basic` scheme, single space, splits on first `:` only, rejects empty usernames)
  - `credentials_match_ct(expected_user, expected_pass, got_user, got_pass) -> bool` (always invokes built-in `ct_eq` on both username and password without short-circuiting)
  - `validate_basic_auth(policy, header, expected_user, expected_pass) -> BasicAuthDecision`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
