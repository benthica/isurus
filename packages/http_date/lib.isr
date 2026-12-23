mod http_date

// RFC 9110 §5.6.7 IMF-fixdate parser, formatter, epoch converter, and
// §13.1.3 / §13.1.4 If-Modified-Since / If-Unmodified-Since evaluator.
// Zero-capability (`allow = []`) pure package with strict weekday, leap-year,
// month-day bounds validation, and CRLF injection guards.

pub struct HttpDate {
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
    weekday: i64,
}

pub struct Header {
    name: str,
    value: str,
}

pub struct ParseResult {
    ok: bool,
    date: HttpDate,
    err: str,
}

pub struct BuildResult {
    ok: bool,
    value: str,
    err: str,
}

pub struct EpochResult {
    ok: bool,
    seconds: i64,
    err: str,
}

pub struct EvalResult {
    ok: bool,
    status: i64,
    matched: bool,
    err: str,
}

fn empty_date() -> HttpDate
    uses []
{
    return HttpDate {
        year: 0,
        month: 0,
        day: 0,
        hour: 0,
        minute: 0,
        second: 0,
        weekday: 0,
    }
}

fn parse_ok(dt: HttpDate) -> ParseResult
    uses []
{
    return ParseResult { ok: true, date: dt, err: "" }
}

fn parse_err(code: str) -> ParseResult
    uses []
{
    return ParseResult { ok: false, date: empty_date(), err: code }
}

fn build_ok(value: str) -> BuildResult
    uses []
{
    return BuildResult { ok: true, value: value, err: "" }
}

fn build_err(code: str) -> BuildResult
    uses []
{
    return BuildResult { ok: false, value: "", err: code }
}

fn eval_ok(status: i64, matched: bool) -> EvalResult
    uses []
{
    return EvalResult { ok: true, status: status, matched: matched, err: "" }
}

fn eval_err(code: str) -> EvalResult
    uses []
{
    return EvalResult { ok: false, status: 400, matched: false, err: code }
}

// ── Character & injection guards ──────────────────────────────────────────────

// Returns true if `s` contains CR or LF characters.
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

fn digit_value(ch: str) -> i64
    uses []
{
    if str_eq(ch, "0") { return 0 }
    if str_eq(ch, "1") { return 1 }
    if str_eq(ch, "2") { return 2 }
    if str_eq(ch, "3") { return 3 }
    if str_eq(ch, "4") { return 4 }
    if str_eq(ch, "5") { return 5 }
    if str_eq(ch, "6") { return 6 }
    if str_eq(ch, "7") { return 7 }
    if str_eq(ch, "8") { return 8 }
    if str_eq(ch, "9") { return 9 }
    return -1
}

fn digit_char(d: i64) -> str
    uses []
{
    if d == 0 { return "0" }
    if d == 1 { return "1" }
    if d == 2 { return "2" }
    if d == 3 { return "3" }
    if d == 4 { return "4" }
    if d == 5 { return "5" }
    if d == 6 { return "6" }
    if d == 7 { return "7" }
    if d == 8 { return "8" }
    return "9"
}

fn parse_u2(s: str) -> i64
    uses []
{
    if str_len(s) != 2 {
        return -1
    }
    let a = digit_value(str_slice(s, 0, 1))
    let b = digit_value(str_slice(s, 1, 2))
    if a < 0 || b < 0 {
        return -1
    }
    return a * 10 + b
}

fn parse_u4(s: str) -> i64
    uses []
{
    if str_len(s) != 4 {
        return -1
    }
    let a = parse_u2(str_slice(s, 0, 2))
    let b = parse_u2(str_slice(s, 2, 4))
    if a < 0 || b < 0 {
        return -1
    }
    return a * 100 + b
}

fn fmt_u2(v: i64) -> str
    uses []
{
    let hi = v / 10
    let lo = v % 10
    return str_concat(digit_char(hi), digit_char(lo))
}

fn fmt_u4(v: i64) -> str
    uses []
{
    let hi = v / 100
    let lo = v % 100
    return str_concat(fmt_u2(hi), fmt_u2(lo))
}

// ── Calendar helpers ──────────────────────────────────────────────────────────

// Returns true if `year` is a Gregorian leap year.
pub fn is_leap_year(year: i64) -> bool
    uses []
{
    return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

// Returns the number of days in `month` (1..=12) for `year`, or 0 if invalid.
pub fn days_in_month(year: i64, month: i64) -> i64
    uses []
{
    if month == 1 || month == 3 || month == 5 || month == 7 || month == 8 || month == 10 || month == 12 {
        return 31
    }
    if month == 4 || month == 6 || month == 9 || month == 11 {
        return 30
    }
    if month == 2 {
        if is_leap_year(year) {
            return 29
        }
        return 28
    }
    return 0
}

// Parses a case-sensitive RFC 9110 weekday name (`Sun`..`Sat`) to 0..=6.
fn parse_weekday_name(s: str) -> i64
    uses []
{
    if str_eq(s, "Sun") { return 0 }
    if str_eq(s, "Mon") { return 1 }
    if str_eq(s, "Tue") { return 2 }
    if str_eq(s, "Wed") { return 3 }
    if str_eq(s, "Thu") { return 4 }
    if str_eq(s, "Fri") { return 5 }
    if str_eq(s, "Sat") { return 6 }
    return -1
}

fn format_weekday_name(wd: i64) -> str
    uses []
{
    if wd == 0 { return "Sun" }
    if wd == 1 { return "Mon" }
    if wd == 2 { return "Tue" }
    if wd == 3 { return "Wed" }
    if wd == 4 { return "Thu" }
    if wd == 5 { return "Fri" }
    return "Sat"
}

// Parses a case-sensitive RFC 9110 month name (`Jan`..`Dec`) to 1..=12.
fn parse_month_name(s: str) -> i64
    uses []
{
    if str_eq(s, "Jan") { return 1 }
    if str_eq(s, "Feb") { return 2 }
    if str_eq(s, "Mar") { return 3 }
    if str_eq(s, "Apr") { return 4 }
    if str_eq(s, "May") { return 5 }
    if str_eq(s, "Jun") { return 6 }
    if str_eq(s, "Jul") { return 7 }
    if str_eq(s, "Aug") { return 8 }
    if str_eq(s, "Sep") { return 9 }
    if str_eq(s, "Oct") { return 10 }
    if str_eq(s, "Nov") { return 11 }
    if str_eq(s, "Dec") { return 12 }
    return 0
}

fn format_month_name(month: i64) -> str
    uses []
{
    if month == 1 { return "Jan" }
    if month == 2 { return "Feb" }
    if month == 3 { return "Mar" }
    if month == 4 { return "Apr" }
    if month == 5 { return "May" }
    if month == 6 { return "Jun" }
    if month == 7 { return "Jul" }
    if month == 8 { return "Aug" }
    if month == 9 { return "Sep" }
    if month == 10 { return "Oct" }
    if month == 11 { return "Nov" }
    return "Dec"
}

// Howard Hinnant's `days_from_civil`: returns days since 1970-01-01 (Thu).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64
    uses []
{
    let mut yy = year
    if month <= 2 {
        yy = yy - 1
    }
    let mut era = 0
    if yy >= 0 {
        era = yy / 400
    } else {
        era = (yy - 399) / 400
    }
    let yoe = yy - era * 400
    let mut mp = 0
    if month > 2 {
        mp = month - 3
    } else {
        mp = month + 9
    }
    let doy = (153 * mp + 2) / 5 + day - 1
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
    return era * 146097 + doe - 719468
}

// Returns day of week (0 = Sun .. 6 = Sat) for a valid Gregorian date.
pub fn day_of_week(year: i64, month: i64, day: i64) -> i64
    uses []
{
    let d = days_from_civil(year, month, day)
    return ((d % 7) + 11) % 7
}

// Validates calendar and time bounds of an `HttpDate` (including weekday consistency).
// Rejects seconds > 59 (leap second `60` is not supported).
pub fn is_valid_date_fields(dt: HttpDate) -> bool
    uses []
{
    if dt.year < 0 || dt.year > 9999 {
        return false
    }
    let max_day = days_in_month(dt.year, dt.month)
    if max_day == 0 {
        return false
    }
    if dt.day < 1 || dt.day > max_day {
        return false
    }
    if dt.hour < 0 || dt.hour > 23 {
        return false
    }
    if dt.minute < 0 || dt.minute > 59 {
        return false
    }
    if dt.second < 0 || dt.second > 59 {
        return false
    }
    let expected_wd = day_of_week(dt.year, dt.month, dt.day)
    if dt.weekday < 0 || dt.weekday > 6 || dt.weekday != expected_wd {
        return false
    }
    return true
}

// ── Epoch conversion ──────────────────────────────────────────────────────────

// Converts a validated `HttpDate` to Unix epoch seconds (negative for pre-1970 dates).
pub fn to_epoch_seconds(dt: HttpDate) -> i64
    uses []
{
    let days = days_from_civil(dt.year, dt.month, dt.day)
    return days * 86400 + dt.hour * 3600 + dt.minute * 60 + dt.second
}

// Converts Unix epoch seconds to an `HttpDate` in GMT.
// Returns `ok: false` if the resulting year is outside `0..=9999`.
pub fn from_epoch_seconds(seconds: i64) -> ParseResult
    uses []
{
    let mut days = seconds / 86400
    let mut rem = seconds % 86400
    if rem < 0 {
        rem = rem + 86400
        days = days - 1
    }
    let hour = rem / 3600
    let rem_min = rem % 3600
    let minute = rem_min / 60
    let second = rem_min % 60

    let z = days + 719468
    let mut era = 0
    if z >= 0 {
        era = z / 146097
    } else {
        era = (z - 146096) / 146097
    }
    let doe = z - era * 146097
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365
    let y = yoe + era * 400
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
    let mp = (5 * doy + 2) / 153
    let day = doy - (153 * mp + 2) / 5 + 1
    let mut month = 0
    if mp < 10 {
        month = mp + 3
    } else {
        month = mp - 9
    }
    let mut year = y
    if month <= 2 {
        year = year + 1
    }
    if year < 0 || year > 9999 {
        return parse_err("year_out_of_range")
    }
    let wd = ((days % 7) + 11) % 7
    return parse_ok(HttpDate {
        year: year,
        month: month,
        day: day,
        hour: hour,
        minute: minute,
        second: second,
        weekday: wd,
    })
}

// ── Parsing & formatting ──────────────────────────────────────────────────────

// Strictly parses an RFC 9110 IMF-fixdate string (e.g. `Sun, 06 Nov 1994 08:49:37 GMT`).
// Enforces exact 29-byte syntax, case-sensitive weekday/month/`GMT`, leap-year and
// month-day bounds, time bounds (`00:00:00`..`23:59:59`), weekday consistency, and
// rejects CR/LF characters.
pub fn parse_http_date(raw: str) -> ParseResult
    uses []
{
    if has_crlf(raw) {
        return parse_err("crlf_injection")
    }
    if str_len(raw) != 29 {
        return parse_err("invalid_length")
    }
    if !str_eq(str_slice(raw, 3, 5), ", ")
        || !str_eq(str_slice(raw, 7, 8), " ")
        || !str_eq(str_slice(raw, 11, 12), " ")
        || !str_eq(str_slice(raw, 16, 17), " ")
        || !str_eq(str_slice(raw, 19, 20), ":")
        || !str_eq(str_slice(raw, 22, 23), ":")
        || !str_eq(str_slice(raw, 25, 29), " GMT")
    {
        return parse_err("invalid_format")
    }

    let wd = parse_weekday_name(str_slice(raw, 0, 3))
    if wd < 0 {
        return parse_err("invalid_weekday")
    }
    let day = parse_u2(str_slice(raw, 5, 7))
    if day < 1 {
        return parse_err("invalid_day")
    }
    let month = parse_month_name(str_slice(raw, 8, 11))
    if month == 0 {
        return parse_err("invalid_month")
    }
    let year = parse_u4(str_slice(raw, 12, 16))
    if year < 0 {
        return parse_err("invalid_year")
    }
    let max_day = days_in_month(year, month)
    if day > max_day {
        return parse_err("invalid_day")
    }

    let hour = parse_u2(str_slice(raw, 17, 19))
    let minute = parse_u2(str_slice(raw, 20, 22))
    let second = parse_u2(str_slice(raw, 23, 25))
    if hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59 {
        return parse_err("invalid_time")
    }

    let expected_wd = day_of_week(year, month, day)
    if wd != expected_wd {
        return parse_err("weekday_mismatch")
    }

    return parse_ok(HttpDate {
        year: year,
        month: month,
        day: day,
        hour: hour,
        minute: minute,
        second: second,
        weekday: wd,
    })
}

// Returns true if `raw` is a valid RFC 9110 IMF-fixdate string.
pub fn is_valid_http_date(raw: str) -> bool
    uses []
{
    let res = parse_http_date(raw)
    return res.ok
}

// Parses an IMF-fixdate string directly to Unix epoch seconds.
pub fn parse_epoch_seconds(raw: str) -> EpochResult
    uses []
{
    let parsed = parse_http_date(raw)
    if !parsed.ok {
        return EpochResult { ok: false, seconds: 0, err: parsed.err }
    }
    return EpochResult { ok: true, seconds: to_epoch_seconds(parsed.date), err: "" }
}

// Formats an `HttpDate` as an RFC 9110 IMF-fixdate string after validating all fields.
pub fn format_http_date(dt: HttpDate) -> BuildResult
    uses []
{
    if !is_valid_date_fields(dt) {
        return build_err("invalid_date")
    }
    let date_part = str_concat(
        str_concat(format_weekday_name(dt.weekday), ", "),
        str_concat(
            str_concat(fmt_u2(dt.day), " "),
            str_concat(format_month_name(dt.month), str_concat(" ", fmt_u4(dt.year)))
        )
    )
    let time_part = str_concat(
        fmt_u2(dt.hour),
        str_concat(":", str_concat(fmt_u2(dt.minute), str_concat(":", fmt_u2(dt.second))))
    )
    return build_ok(str_concat(date_part, str_concat(" ", str_concat(time_part, " GMT"))))
}

// Formats Unix epoch seconds directly as an RFC 9110 IMF-fixdate string.
pub fn format_epoch_seconds(seconds: i64) -> BuildResult
    uses []
{
    let parsed = from_epoch_seconds(seconds)
    if !parsed.ok {
        return build_err(parsed.err)
    }
    return format_http_date(parsed.date)
}

// Builds a `Date` HTTP header if `dt` is valid.
pub fn date_header(dt: HttpDate) -> opt[Header]
    uses []
{
    let res = format_http_date(dt)
    if !res.ok {
        return None
    }
    return Some(Header { name: "Date", value: res.value })
}

// Builds a `Last-Modified` HTTP header if `dt` is valid.
pub fn last_modified_header(dt: HttpDate) -> opt[Header]
    uses []
{
    let res = format_http_date(dt)
    if !res.ok {
        return None
    }
    return Some(Header { name: "Last-Modified", value: res.value })
}

// Formats a `Header` as `Name: Value`.
pub fn format_header_line(h: Header) -> str
    uses []
{
    return str_concat(str_concat(h.name, ": "), h.value)
}

// ── Conditional request evaluators (RFC 9110 §13.1.3 & §13.1.4) ───────────────

// Evaluates `If-Modified-Since` against a `last_modified_epoch` (Unix seconds).
// - Empty/whitespace header: `ok: true, status: 200, matched: false`
// - `last_modified_epoch <= ims_epoch`: `ok: true, status: 304, matched: true`
// - `last_modified_epoch > ims_epoch`: `ok: true, status: 200, matched: false`
// - Malformed/CRLF header: `ok: false, status: 400, matched: false`
pub fn eval_if_modified_since_epoch(header_value: str, last_modified_epoch: i64) -> EvalResult
    uses []
{
    if has_crlf(header_value) {
        return eval_err("crlf_injection")
    }
    let trimmed = str_trim(header_value)
    if str_len(trimmed) == 0 {
        return eval_ok(200, false)
    }
    let ims = parse_epoch_seconds(trimmed)
    if !ims.ok {
        return eval_err(ims.err)
    }
    if last_modified_epoch <= ims.seconds {
        return eval_ok(304, true)
    }
    return eval_ok(200, false)
}

// Evaluates `If-Modified-Since` comparing two IMF-fixdate header values.
// - Empty/whitespace `header_value`: `ok: true, status: 200, matched: false`
// - `last_modified <= header_value`: `ok: true, status: 304, matched: true`
// - `last_modified > header_value`: `ok: true, status: 200, matched: false`
// - Malformed/CRLF header or `last_modified`: `ok: false, status: 400, matched: false`
pub fn eval_if_modified_since(header_value: str, last_modified: str) -> EvalResult
    uses []
{
    if has_crlf(header_value) || has_crlf(last_modified) {
        return eval_err("crlf_injection")
    }
    let trimmed = str_trim(header_value)
    if str_len(trimmed) == 0 {
        return eval_ok(200, false)
    }
    let lm = parse_epoch_seconds(last_modified)
    if !lm.ok {
        return eval_err(lm.err)
    }
    return eval_if_modified_since_epoch(trimmed, lm.seconds)
}

// Evaluates `If-Unmodified-Since` against a `last_modified_epoch` (Unix seconds).
// - Empty/whitespace header: `ok: true, status: 200, matched: false`
// - `last_modified_epoch <= ius_epoch`: `ok: true, status: 200, matched: true`
// - `last_modified_epoch > ius_epoch`: `ok: true, status: 412, matched: false`
// - Malformed/CRLF header: `ok: false, status: 400, matched: false`
pub fn eval_if_unmodified_since_epoch(header_value: str, last_modified_epoch: i64) -> EvalResult
    uses []
{
    if has_crlf(header_value) {
        return eval_err("crlf_injection")
    }
    let trimmed = str_trim(header_value)
    if str_len(trimmed) == 0 {
        return eval_ok(200, false)
    }
    let ius = parse_epoch_seconds(trimmed)
    if !ius.ok {
        return eval_err(ius.err)
    }
    if last_modified_epoch > ius.seconds {
        return eval_ok(412, false)
    }
    return eval_ok(200, true)
}

// Evaluates `If-Unmodified-Since` comparing two IMF-fixdate header values.
// - Empty/whitespace `header_value`: `ok: true, status: 200, matched: false`
// - `last_modified <= header_value`: `ok: true, status: 200, matched: true`
// - `last_modified > header_value`: `ok: true, status: 412, matched: false`
// - Malformed/CRLF header or `last_modified`: `ok: false, status: 400, matched: false`
pub fn eval_if_unmodified_since(header_value: str, last_modified: str) -> EvalResult
    uses []
{
    if has_crlf(header_value) || has_crlf(last_modified) {
        return eval_err("crlf_injection")
    }
    let trimmed = str_trim(header_value)
    if str_len(trimmed) == 0 {
        return eval_ok(200, false)
    }
    let lm = parse_epoch_seconds(last_modified)
    if !lm.ok {
        return eval_err(lm.err)
    }
    return eval_if_unmodified_since_epoch(trimmed, lm.seconds)
}
