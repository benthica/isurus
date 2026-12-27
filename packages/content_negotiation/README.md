# content_negotiation

Zero-capability (`allow = []`) RFC 9110 `Accept` and `Accept-Language` parser, matcher, and `Vary` header helper for Isurus.

## Types

- `MediaRange { media_type: str, subtype: str, q: i64, specificity: i64, param_count: i64, position: i64 }`
- `AcceptParseResult { ok: bool, count: i64, error: str }`
- `LanguageRange { tag: str, q: i64, position: i64 }`
- `AcceptLanguageParseResult { ok: bool, count: i64, error: str }`
- `NegotiateResult { ok: bool, matched: bool, value: str, q: i64, specificity: i64, error: str }`
- `VaryResult { ok: bool, value: str, error: str }`

## API

- Quality weights:
  - `parse_qvalue(raw) -> i64` (strict RFC 9110 §12.4.2 grammar returning `0..1000` integer millis, or `-1` if invalid)
- `Accept` parsing & matching:
  - `parse_accept(header) -> AcceptParseResult` (validates tokens, rejects `*/subtype`, rejects duplicate/invalid `q`, rejects CRLF)
  - `parse_accept_ranges(header) -> vec[MediaRange]` (returns `[]` on validation failure)
  - `negotiate_media(accept_header, offered) -> NegotiateResult` (specificity: `type/subtype` = `3` > `type/*` = `2` > `*/*` = `1`; deterministic tie-breaking by `(q, specificity, param_count, header_position, offered_index)`; honors explicit `q=0` exclusions)
- `Accept-Language` parsing & matching:
  - `parse_accept_language(header) -> AcceptLanguageParseResult`
  - `parse_accept_language_ranges(header) -> vec[LanguageRange]` (returns `[]` on validation failure)
  - `negotiate_language(header, offered) -> NegotiateResult` (specificity: exact = `4` > range prefix of offered = `3` > offered prefix of range = `2` > `*` = `1`; deterministic tie-breaking by `(q, specificity, tag_len, header_position, offered_index)`)
- `Vary` header helper:
  - `vary_merge(existing, additions) -> VaryResult` (case-insensitive deduplication preserving first-seen casing, `*` absorption, token validation, CRLF rejection)
  - `vary_add(existing, header_name) -> VaryResult`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
