# http_security_headers

Zero-capability (`allow = []`) HTTP security response header builder and CRLF-safe validator for Isurus.

## Types

- `Header { name: str, value: str }`
- `BuildResult { ok: bool, value: str, err: str }`
- `HeaderResult { ok: bool, header: Header, err: str }`
- `BlockResult { ok: bool, value: str, err: str }`

## API

- Bounds & safety guards:
  - `max_hsts_seconds() -> i64` (`2147483647`)
  - `min_preload_max_age() -> i64` (`31536000`)
  - `has_crlf(s) -> bool`
  - `has_control_char(s) -> bool`
  - `check_safe_text(s) -> BuildResult`
  - `is_valid_header_name(name) -> bool`
  - `is_valid_header_value(value) -> bool`
  - `make_header(name, value) -> HeaderResult`
  - `parse_max_age_seconds(raw) -> opt[i64]`
- Strict presets:
  - `strict_api_headers() -> vec[Header]`
  - `strict_web_headers() -> vec[Header]`
- `Strict-Transport-Security`:
  - `build_hsts_value(max_age, include_subdomains, preload) -> BuildResult`
  - `hsts_header(max_age, include_subdomains, preload) -> HeaderResult`
  - `hsts_strict_preload_header() -> Header`
  - `validate_hsts_value(value) -> BuildResult`
- `Content-Security-Policy`:
  - `csp_strict_api_value() -> str`, `csp_strict_api_header() -> Header`
  - `csp_strict_web_value() -> str`, `csp_strict_web_header() -> Header`
  - `validate_csp_value(value) -> BuildResult`
  - `csp_header(value) -> HeaderResult`
  - `csp_append_directive(policy, directive_name, directive_value) -> BuildResult`
- `X-Content-Type-Options`:
  - `x_content_type_options_nosniff() -> Header`
  - `validate_x_content_type_options(value) -> BuildResult`
- `X-Frame-Options`:
  - `x_frame_options_deny() -> Header`
  - `x_frame_options_sameorigin() -> Header`
  - `validate_x_frame_options(value) -> BuildResult`
  - `x_frame_options_header(value) -> HeaderResult`
- `Referrer-Policy`:
  - `is_valid_referrer_policy(value) -> bool`
  - `validate_referrer_policy(value) -> BuildResult`
  - `referrer_policy_header(value) -> HeaderResult`
  - `referrer_policy_no_referrer() -> Header`
  - `referrer_policy_strict_origin_when_cross_origin() -> Header`
- `Permissions-Policy`:
  - `permissions_policy_strict_value() -> str`
  - `permissions_policy_strict_header() -> Header`
  - `validate_permissions_policy(value) -> BuildResult`
  - `permissions_policy_header(value) -> HeaderResult`
- Validation & formatting:
  - `validate_header(h) -> BuildResult`
  - `format_header_line_safe(h) -> BuildResult`
  - `format_header_line(h) -> str`
  - `format_headers_crlf(headers) -> BlockResult`
  - `format_headers_lf(headers) -> BlockResult`

## Safety rules

- Rejects CR/LF injection (`\r`, `\n`) and ASCII control characters (including HTAB, NUL, DEL) across header names, values, and formatted blocks.
- Enforces RFC 9110 token syntax for header names and directive names.
- Enforces overflow-safe non-negative HSTS `max-age` bounds `[0, 2147483647]` and preload requirements (`max-age >= 31536000` and `includeSubDomains`).
- Validates `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Content-Security-Policy`, and `Permissions-Policy` against strict rules.

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
