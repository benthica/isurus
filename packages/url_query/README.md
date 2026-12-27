# url_query

Zero-capability (`allow = []`) RFC 3986 percent-encoding/decoding and safe URL query-string parser/builder for Isurus.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in this package are **pure** (`uses []`) and require zero capabilities.

## Types

- `DecodeResult { ok: bool, value: str, error: str }`
- `QueryParam { key: str, value: str }`
- `QueryLimits { max_length: i64, max_params: i64 }`
- `QueryParseResult { ok: bool, query: str, count: i64, error: str }`
- `QueryLookupResult { found: bool, value: str, duplicate: bool }`

## API

- RFC 3986 percent-encoding & hex helpers:
  - `is_unreserved_char(ch) -> bool` (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`)
  - `hex_val(ch) -> i64` (`0..15`, or `-1` if invalid)
  - `is_hex_digit(ch) -> bool`
  - `percent_encode(s) -> str` (preserves unreserved chars; emits uppercase `%XX`, space as `%20`, `+` as `%2B`)
- Strict percent-decoding:
  - `percent_decode(s) -> DecodeResult` (keeps `+` literal; fails closed on truncated `%`, invalid hex, `%00` null byte, non-ASCII byte `>= 0x80`, and unmapped ASCII control bytes)
- Query-string parsing:
  - `query_limits_default() -> QueryLimits` (`max_length: 2048`, `max_params: 64`)
  - `query_limits_new(max_length, max_params) -> QueryLimits` (clamps negatives to `0`)
  - `parse_query(raw) -> QueryParseResult`
  - `parse_query_with_limits(raw, limits) -> QueryParseResult` (strips one leading `?`, enforces caps, rejects literal and percent-encoded CR/LF, rejects empty keys and invalid percent-encoding)
  - `parse_query_params(raw) -> vec[QueryParam]`
  - `parse_query_params_with_limits(raw, limits) -> vec[QueryParam]` (returns `[]` on validation failure)
- Deterministic query building:
  - `query_param_new(key, value) -> QueryParam`
  - `build_query(params) -> str` (preserves order)
  - `build_query_sorted(params) -> str` (canonically sorted lexicographically by `(key, value)`)
- Safe parameter lookup:
  - `param_exists(params, key) -> bool`
  - `count_param(params, key) -> i64`
  - `get_param(params, key, default_val) -> str`
  - `get_param_strict(params, key) -> QueryLookupResult` (distinguishes absent vs empty value and flags duplicate keys)
  - `get_all_params(params, key) -> vec[str]`

## Notes

- Pure ASCII implementation matching zero-capability Isurus (`uses []`). Non-ASCII percent-encoded bytes (`>= 0x80`) and unmapped control bytes are rejected fail-closed.

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```
