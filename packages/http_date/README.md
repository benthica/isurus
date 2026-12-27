# http_date

Zero-capability (`allow = []`) pure RFC 9110 IMF-fixdate parser, formatter, epoch converter, and `If-Modified-Since` / `If-Unmodified-Since` conditional request evaluator for Isurus.

## Types

- `HttpDate { year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64, weekday: i64 }` (`weekday`: `0` = Sun .. `6` = Sat)
- `Header { name: str, value: str }`
- `ParseResult { ok: bool, date: HttpDate, err: str }`
- `BuildResult { ok: bool, value: str, err: str }`
- `EpochResult { ok: bool, seconds: i64, err: str }`
- `EvalResult { ok: bool, status: i64, matched: bool, err: str }`

## API

- Guards & calendar helpers:
  - `has_crlf(s) -> bool`
  - `is_leap_year(year) -> bool`
  - `days_in_month(year, month) -> i64`
  - `day_of_week(year, month, day) -> i64`
  - `is_valid_date_fields(dt) -> bool` (validates year `0..=9999`, leap-year month-day bounds, time `00:00:00`..`23:59:59`, and weekday consistency)
- Parsing & formatting (RFC 9110 §5.6.7 IMF-fixdate):
  - `parse_http_date(raw) -> ParseResult` (strict 29-byte `Sun, 06 Nov 1994 08:49:37 GMT` syntax; case-sensitive weekday, month, and `GMT`; rejects CRLF, malformed delimiters, invalid dates/times, and mismatched weekdays)
  - `is_valid_http_date(raw) -> bool`
  - `format_http_date(dt) -> BuildResult`
  - `date_header(dt) -> opt[Header]` (`Date`)
  - `last_modified_header(dt) -> opt[Header]` (`Last-Modified`)
  - `format_header_line(h) -> str`
- Epoch seconds conversion:
  - `to_epoch_seconds(dt) -> i64` (supports pre-1970 negative Unix timestamps)
  - `from_epoch_seconds(seconds) -> ParseResult`
  - `parse_epoch_seconds(raw) -> EpochResult`
  - `format_epoch_seconds(seconds) -> BuildResult`
- Conditional request evaluators (RFC 9110 §13.1.3 & §13.1.4):
  - `eval_if_modified_since(header_value, last_modified) -> EvalResult` (`304` when `last_modified <= header_value`, `200` when newer or absent, `400` with `ok: false` on CRLF/malformed)
  - `eval_if_modified_since_epoch(header_value, last_modified_epoch) -> EvalResult`
  - `eval_if_unmodified_since(header_value, last_modified) -> EvalResult` (`412` when `last_modified > header_value`, `200` when unchanged or absent, `400` with `ok: false` on CRLF/malformed)
  - `eval_if_unmodified_since_epoch(header_value, last_modified_epoch) -> EvalResult`

## Notes

- Leap seconds (`:60`) are intentionally rejected with `invalid_time`.

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
