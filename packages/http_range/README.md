# http_range

Zero-capability (`allow = []`) pure RFC 9110 `Range` byte-range parser and `Content-Range` header builder for Isurus.

## Safety Guarantees

- **Zero capabilities**: manifest declares `[policy] allow = []` and every function has `uses []`.
- **Supported byte-range forms**:
  - Closed: `bytes=0-99`
  - Open-ended: `bytes=100-`
  - Suffix: `bytes=-50`
- **Overflow-safe parsing & bounds math**: decimal parsing checks against `i64` max before multiplying; range length uses `(end - start) + 1` after clamping to `total_len - 1`.
- **Strict rejections**:
  - Non-`bytes` units (`unsupported_unit`)
  - Reversed ranges (`reversed_range`)
  - Multi-range sets exceeding `max_ranges` (`too_many_ranges`)
  - CRLF injection (`crlf_detected`)
  - Malformed syntax, empty bounds, non-digit characters, integer overflow, and negative `total_len`

## API

- **Constants**:
  - `default_max_ranges() -> i64` (`16`)
  - `status_partial_content() -> i64` (`206`)
  - `status_range_not_satisfiable() -> i64` (`416`)
- **Guards**:
  - `has_crlf(s: str) -> bool`
- **Parsing**:
  - `parse_range(header: str, max_ranges: i64) -> RangeParseResult`
  - `parse_all_ranges(header: str, max_ranges: i64) -> vec[ByteRangeSpec]`
  - `parse_range_default(header: str) -> RangeParseResult`
  - `parse_single_range(header: str) -> RangeParseResult`
- **Resolution**:
  - `resolve_range_spec(spec: ByteRangeSpec, total_len: i64) -> ResolvedRange`
  - `parse_and_resolve_first(header: str, total_len: i64, max_ranges: i64) -> ResolvedRange`
  - `resolve_range_at(header: str, total_len: i64, max_ranges: i64, index: i64) -> ResolvedRange`
  - `parse_and_resolve_all(header: str, total_len: i64, max_ranges: i64) -> ResolveListResult`
- **Content-Range Formatters**:
  - `format_content_range(start: i64, end: i64, total_len: i64) -> str`
  - `format_content_range_unsatisfiable(total_len: i64) -> str`
  - `format_content_range_header(start: i64, end: i64, total_len: i64) -> str`
  - `format_unsatisfiable_header(total_len: i64) -> str`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
