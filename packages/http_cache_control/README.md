# http_cache_control

Zero-capability (`allow = []`) pure RFC 9111 `Cache-Control` builder, parser, and safety validator for Isurus.

## Types

- `Header { name: str, value: str }`
- `BuildResult { ok: bool, value: str, err: str }`
- `CacheDirective { name: str, has_value: bool, value: str }`
- `CacheControlParseResult { ok: bool, names: vec[str], has_values: vec[bool], values: vec[str], err: str }`
- `CacheControlBuilder`

## API

- Bounds & guards:
  - `max_delta_seconds() -> i64` (`2147483647`, RFC 9111 §1.2.2)
  - `has_crlf(s) -> bool`
  - `is_valid_header_value(s) -> bool`
  - `is_valid_delta_seconds(seconds) -> bool` (`0 <= seconds <= 2147483647`)
  - `parse_delta_seconds(raw) -> opt[i64]` (overflow-safe decimal parsing)
  - `is_valid_token(s) -> bool`
- Strict presets:
  - `no_store_private() -> CacheControlBuilder` (`private, no-store, no-cache, must-revalidate, max-age=0`)
  - `immutable_asset(max_age) -> CacheControlBuilder` (`public, max-age=<max_age>, immutable`)
  - `immutable_asset_one_year() -> CacheControlBuilder` (`public, max-age=31536000, immutable`)
  - `revalidate_public(max_age, s_maxage) -> CacheControlBuilder` (`public, must-revalidate, max-age=<max_age>, s-maxage=<s_maxage>`)
  - `no_store_private_header() -> Header`
  - `immutable_asset_header(max_age) -> opt[Header]`
  - `revalidate_public_header(max_age, s_maxage) -> opt[Header]`
- Builder:
  - `cc_new() -> CacheControlBuilder`
  - `cc_public(b)`, `cc_private(b)`, `cc_no_cache(b)`, `cc_no_store(b)`
  - `cc_must_revalidate(b)`, `cc_proxy_revalidate(b)`, `cc_no_transform(b)`, `cc_immutable(b)`, `cc_must_understand(b)`
  - `cc_max_age(b, seconds)`, `cc_s_maxage(b, seconds)`, `cc_stale_while_revalidate(b, seconds)`, `cc_stale_if_error(b, seconds)`
  - `cc_build(b) -> BuildResult`
  - `cc_header(b) -> opt[Header]`
- Parser, validator & query helpers:
  - `parse_cache_control(header_value) -> CacheControlParseResult`
  - `validate_cache_control_header(header_value) -> BuildResult`
  - `directive_count(parsed) -> i64`
  - `has_directive(parsed, name) -> bool`
  - `get_directive_value(parsed, name) -> opt[str]`
  - `get_delta_seconds(parsed, name) -> opt[i64]`
  - `is_cacheable_public(parsed) -> bool`
  - `is_no_store(parsed) -> bool`
  - `is_immutable(parsed) -> bool`
  - `format_header_line(h) -> str`

## Safety rules

- Rejects CR/LF injection (`\r`, `\n`) in header parsing and validation.
- Rejects conflicting directives: `public` + `private` (`conflict_public_private`) and `public` + `no-store` (`conflict_public_no_store`).
- Enforces non-negative overflow-safe delta-seconds bounds `[0, 2147483647]` on `max-age`, `s-maxage`, `stale-while-revalidate`, and `stale-if-error` (plus `min-fresh` and `max-stale` during parsing).
- Rejects unclosed quotes and invalid RFC 9110 directive tokens.

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
