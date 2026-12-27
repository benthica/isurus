# http_etag

Zero-capability (`allow = []`) pure RFC 9110 `ETag`, `If-None-Match`, and `If-Match` conditional request evaluator for Isurus.

## Types

- `ETag { weak: bool, opaque: str }`
- `Header { name: str, value: str }`
- `EtagParseResult { ok: bool, etag: ETag, err: str }`
- `BuildResult { ok: bool, value: str, err: str }`
- `ListResult { ok: bool, is_wildcard: bool, count: i64, err: str }`
- `EvalResult { ok: bool, status: i64, matched: bool, err: str }`

## API

- Guards & validation:
  - `has_crlf(s) -> bool`
  - `is_valid_opaque_tag(opaque) -> bool` (RFC 9110 `etagc`: `%x21 / %x23-7E`; rejects CR/LF, `"`, whitespace, control chars)
  - `is_valid_etag(raw) -> bool`
- Parsing & formatting:
  - `parse_etag(raw) -> EtagParseResult` (accepts `"..."` and case-sensitive `W/"..."`; rejects `w/`, CRLF, malformed tags)
  - `format_etag(tag) -> BuildResult`
  - `format_strong_etag(opaque) -> BuildResult`
  - `format_weak_etag(opaque) -> BuildResult`
  - `etag_header(tag) -> opt[Header]` (`ETag`)
  - `format_header_line(h) -> str`
- Comparison (RFC 9110 §8.8.3.2):
  - `etag_strong_eq(a, b) -> bool` (both strong and equal opaque-tags)
  - `etag_weak_eq(a, b) -> bool` (equal opaque-tags regardless of weak flag)
  - `strong_match(a_raw, b_raw) -> bool`
  - `weak_match(a_raw, b_raw) -> bool`
- List parsing:
  - `validate_etag_list(header_value) -> ListResult` (handles `*`, quoted commas like `"a,b"`, rejects CRLF, unclosed quotes, `*` mixed with tags, and malformed entries)
  - `parse_etag_list(header_value) -> vec[ETag]` (fails closed on CR/LF, wildcard, unclosed quotes, or malformed entries)
- Conditional request evaluators (RFC 9110 §13.1.1 & §13.1.2):
  - `eval_if_none_match(header_value, current_etag) -> EvalResult` (weak comparison; `304` on match or `*`, `200` on miss/absent, `400` with `ok: false` on CRLF/malformed)
  - `eval_if_none_match_method(method, header_value, current_etag) -> EvalResult` (`304` for `GET`/`HEAD`, `412` for other methods on match)
  - `eval_if_match(header_value, current_etag) -> EvalResult` (strong comparison; `200` on match, `*`, or absent, `412` on miss, `400` with `ok: false` on CRLF/malformed)

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
