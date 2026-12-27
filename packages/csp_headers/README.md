# csp_headers

Zero-capability (`allow = []`) pure security response headers and strict Content-Security-Policy (CSP) builder for Isurus.

## Types

- `Header { name: str, value: str }`
- `BuildResult { ok: bool, value: str, err: str }`
- `CspBuilder { directives: vec[str], names: vec[str], ok: bool, err: str }`
- `HstsOptions { max_age: i64, include_subdomains: bool, preload: bool }`

## API

- Injection & nonce validation:
  - `has_crlf(s) -> bool`
  - `is_valid_header_value(s) -> bool`
  - `is_valid_directive_name(name) -> bool`
  - `is_valid_directive_value(val) -> bool` (rejects empty/whitespace-only, CR/LF, and `;`)
  - `is_valid_hex_nonce(nonce) -> bool` (`>= 16` chars `[0-9a-fA-F]`)
  - `is_valid_base64_nonce(nonce) -> bool` (`>= 16` chars `[A-Za-z0-9+/_-]` with up to 2 trailing `=`)
  - `is_valid_nonce(nonce) -> bool`
  - `format_nonce_source(nonce) -> opt[str]` (`'nonce-...'`)
- CSP builder:
  - `csp_new() -> CspBuilder`
  - `csp_strict_default() -> CspBuilder` (`default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'`)
  - `csp_add_directive(b, name, value) -> CspBuilder`
  - `csp_add_flag(b, name) -> CspBuilder`
  - `csp_with_script_nonce(b, nonce) -> CspBuilder`
  - `csp_with_style_nonce(b, nonce) -> CspBuilder`
  - `csp_build(b) -> BuildResult`
  - `csp_header(b) -> opt[Header]` (`Content-Security-Policy`)
  - `csp_report_only_header(b) -> opt[Header]` (`Content-Security-Policy-Report-Only`)
- Security headers:
  - `hsts_options_new(max_age, include_subdomains, preload) -> HstsOptions`
  - `hsts_strict_options() -> HstsOptions` (`max-age=31536000; includeSubDomains; preload`)
  - `hsts_value(max_age, include_subdomains, preload) -> BuildResult` (enforces `max_age >= 31536000` and `includeSubDomains` when `preload` is true)
  - `hsts_header(opts) -> opt[Header]`
  - `x_content_type_options_nosniff() -> Header`
  - `is_valid_referrer_policy(policy) -> bool`
  - `referrer_policy_header(policy) -> opt[Header]`
  - `referrer_policy_no_referrer() -> Header`
  - `referrer_policy_strict_origin_when_cross_origin() -> Header`
  - `x_frame_options_deny() -> Header`
  - `x_frame_options_sameorigin() -> Header`
  - `x_frame_options_header(value) -> opt[Header]`
  - `permissions_policy_strict_value() -> str`
  - `permissions_policy_strict() -> Header`
  - `permissions_policy_header(value) -> opt[Header]`
- Bundle & formatting:
  - `strict_api_headers() -> vec[Header]`
  - `format_header_line(h) -> str`
  - `format_headers_crlf(headers) -> str`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

Pure package (`allow = []`, zero runtime capabilities required). All public functions are deterministic and perform no filesystem, network, process, or FFI I/O.
