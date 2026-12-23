mod secrets_env_guard

// Zero-capability (allow = [], no capabilities/FFI) startup config/env
// validation and redacted diagnostic summary reporter for Isurus.
//
// Features:
// - Required non-empty key/value validation
// - CRLF (\r, \n) rejection on keys and values
// - Case-insensitive placeholder rejection (changeme, todo, example, your_key_here, xxx)
// - Secret minimum-length floor enforcement
// - Numeric port validation (1..65535)
// - Positive timeout validation (> 0)
// - Redacted diagnostic summary reporter (never echoes secret values)

pub struct EnvCheckResult {
    ok: bool,
    key: str,
    kind: str,
    reason: str,
    is_secret: bool,
}

pub struct EnvGuardReport {
    checked_count: i64,
    passed_count: i64,
    failed_count: i64,
    secret_count: i64,
    redacted_count: i64,
    lines: str,
}

// ── Constants & helpers ──────────────────────────────────────────────────────

pub fn redacted_placeholder() -> str
    uses []
{
    return "[REDACTED]"
}

pub fn default_secret_min_len() -> i64
    uses []
{
    return 16
}

fn ascii_char_lower(ch: str) -> str
    uses []
{
    if str_eq(ch, "A") { return "a" }
    if str_eq(ch, "B") { return "b" }
    if str_eq(ch, "C") { return "c" }
    if str_eq(ch, "D") { return "d" }
    if str_eq(ch, "E") { return "e" }
    if str_eq(ch, "F") { return "f" }
    if str_eq(ch, "G") { return "g" }
    if str_eq(ch, "H") { return "h" }
    if str_eq(ch, "I") { return "i" }
    if str_eq(ch, "J") { return "j" }
    if str_eq(ch, "K") { return "k" }
    if str_eq(ch, "L") { return "l" }
    if str_eq(ch, "M") { return "m" }
    if str_eq(ch, "N") { return "n" }
    if str_eq(ch, "O") { return "o" }
    if str_eq(ch, "P") { return "p" }
    if str_eq(ch, "Q") { return "q" }
    if str_eq(ch, "R") { return "r" }
    if str_eq(ch, "S") { return "s" }
    if str_eq(ch, "T") { return "t" }
    if str_eq(ch, "U") { return "u" }
    if str_eq(ch, "V") { return "v" }
    if str_eq(ch, "W") { return "w" }
    if str_eq(ch, "X") { return "x" }
    if str_eq(ch, "Y") { return "y" }
    if str_eq(ch, "Z") { return "z" }
    return ch
}

// Converts ASCII uppercase letters A-Z to lowercase a-z; leaves other bytes unchanged.
pub fn to_lower_ascii(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut out = ""
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        out = str_concat(out, ascii_char_lower(ch))
        i = i + 1
    }
    return out
}

// Returns true if `s` contains CR (\r) or LF (\n).
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

fn sanitize_key_label(key: str) -> str
    uses []
{
    let no_crlf = str_replace(key, "\r\n", " ")
    let no_cr = str_replace(no_crlf, "\r", " ")
    let no_lf = str_replace(no_cr, "\n", " ")
    return str_trim(no_lf)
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

// Parses a strictly positive ASCII decimal integer (> 0).
// Returns -1 on empty input, CRLF, non-digits, zero, negative signs, or overflow risk.
pub fn parse_positive_i64(raw: str) -> i64
    uses []
{
    if has_crlf(raw) {
        return -1
    }
    let s = str_trim(raw)
    let n = str_len(s)
    if n == 0 {
        return -1
    }
    // Cap at 18 digits to avoid i64 overflow.
    if n > 18 {
        return -1
    }
    let mut val = 0
    let mut i = 0
    while i < n {
        let d = digit_value(str_slice(s, i, i + 1))
        if d < 0 {
            return -1
        }
        val = val * 10 + d
        i = i + 1
    }
    if val <= 0 {
        return -1
    }
    return val
}

// ── Placeholder & sensitive-key checks ───────────────────────────────────────

// Returns true if `value` (trimmed, case-insensitive) contains any known placeholder marker:
// changeme, todo, example, your_key_here, xxx.
pub fn is_placeholder_value(value: str) -> bool
    uses []
{
    let norm = to_lower_ascii(str_trim(value))
    if str_len(norm) == 0 {
        return false
    }
    if str_contains(norm, "changeme") { return true }
    if str_contains(norm, "todo") { return true }
    if str_contains(norm, "example") { return true }
    if str_contains(norm, "your_key_here") { return true }
    if str_contains(norm, "xxx") { return true }
    return false
}

// Returns true if `key` (trimmed, case-insensitive) represents a secret/credential name.
pub fn is_secret_key_name(key: str) -> bool
    uses []
{
    let norm = to_lower_ascii(sanitize_key_label(key))
    if str_contains(norm, "secret") { return true }
    if str_contains(norm, "password") { return true }
    if str_contains(norm, "passwd") { return true }
    if str_contains(norm, "token") { return true }
    if str_contains(norm, "api_key") { return true }
    if str_contains(norm, "apikey") { return true }
    if str_contains(norm, "private_key") { return true }
    if str_contains(norm, "authorization") { return true }
    if str_contains(norm, "credential") { return true }
    return false
}

// ── Individual validators ────────────────────────────────────────────────────

fn make_result(ok: bool, key: str, kind: str, reason: str, is_secret: bool) -> EnvCheckResult
    uses []
{
    return EnvCheckResult {
        ok: ok,
        key: sanitize_key_label(key),
        kind: kind,
        reason: reason,
        is_secret: is_secret,
    }
}

// Validates a required non-empty key/value pair.
// Rejects blank key, CRLF in key or value, blank value, and placeholder values.
pub fn check_required(key: str, value: str) -> EnvCheckResult
    uses []
{
    let secret = is_secret_key_name(key)
    let clean_key = sanitize_key_label(key)
    if str_len(clean_key) == 0 {
        return make_result(false, "<empty>", "required", "invalid_key", secret)
    }
    if has_crlf(key) {
        return make_result(false, clean_key, "required", "crlf_in_key", secret)
    }
    if has_crlf(value) {
        return make_result(false, clean_key, "required", "crlf_rejected", secret)
    }
    let trimmed = str_trim(value)
    if str_len(trimmed) == 0 {
        return make_result(false, clean_key, "required", "empty_value", secret)
    }
    if is_placeholder_value(trimmed) {
        return make_result(false, clean_key, "required", "placeholder_value", secret)
    }
    return make_result(true, clean_key, "required", "ok", secret)
}

// Validates a secret value with CRLF rejection, non-empty check, placeholder rejection,
// and minimum-length floor enforcement. Always marks `is_secret = true`.
pub fn check_secret(key: str, value: str, min_len: i64) -> EnvCheckResult
    uses []
{
    let clean_key = sanitize_key_label(key)
    if str_len(clean_key) == 0 {
        return make_result(false, "<empty>", "secret", "invalid_key", true)
    }
    if has_crlf(key) {
        return make_result(false, clean_key, "secret", "crlf_in_key", true)
    }
    if has_crlf(value) {
        return make_result(false, clean_key, "secret", "crlf_rejected", true)
    }
    let trimmed = str_trim(value)
    if str_len(trimmed) == 0 {
        return make_result(false, clean_key, "secret", "empty_value", true)
    }
    if is_placeholder_value(trimmed) {
        return make_result(false, clean_key, "secret", "placeholder_value", true)
    }
    let mut floor = min_len
    if floor <= 0 {
        floor = default_secret_min_len()
    }
    if str_len(trimmed) < floor {
        return make_result(false, clean_key, "secret", "below_min_length", true)
    }
    return make_result(true, clean_key, "secret", "ok", true)
}

// Returns true iff `raw` parses to an integer port in 1..=65535 with no CRLF.
pub fn is_valid_port(raw: str) -> bool
    uses []
{
    let p = parse_positive_i64(raw)
    return p >= 1 && p <= 65535
}

// Parses a numeric port in 1..=65535. Returns -1 when invalid.
pub fn parse_port(raw: str) -> i64
    uses []
{
    let p = parse_positive_i64(raw)
    if p >= 1 && p <= 65535 {
        return p
    }
    return -1
}

// Validates a numeric TCP/UDP port setting (1..=65535) with CRLF rejection.
pub fn check_port(key: str, value: str) -> EnvCheckResult
    uses []
{
    let clean_key = sanitize_key_label(key)
    if str_len(clean_key) == 0 {
        return make_result(false, "<empty>", "port", "invalid_key", false)
    }
    if has_crlf(key) {
        return make_result(false, clean_key, "port", "crlf_in_key", false)
    }
    if has_crlf(value) {
        return make_result(false, clean_key, "port", "crlf_rejected", false)
    }
    if str_len(str_trim(value)) == 0 {
        return make_result(false, clean_key, "port", "empty_value", false)
    }
    if !is_valid_port(value) {
        return make_result(false, clean_key, "port", "invalid_port", false)
    }
    return make_result(true, clean_key, "port", "ok", false)
}

// Returns true iff `raw` parses to a strictly positive integer timeout (> 0) with no CRLF.
pub fn is_valid_timeout(raw: str) -> bool
    uses []
{
    return parse_positive_i64(raw) > 0
}

// Validates a strictly positive timeout setting (> 0) with CRLF rejection.
pub fn check_timeout(key: str, value: str) -> EnvCheckResult
    uses []
{
    let clean_key = sanitize_key_label(key)
    if str_len(clean_key) == 0 {
        return make_result(false, "<empty>", "timeout", "invalid_key", false)
    }
    if has_crlf(key) {
        return make_result(false, clean_key, "timeout", "crlf_in_key", false)
    }
    if has_crlf(value) {
        return make_result(false, clean_key, "timeout", "crlf_rejected", false)
    }
    if str_len(str_trim(value)) == 0 {
        return make_result(false, clean_key, "timeout", "empty_value", false)
    }
    if !is_valid_timeout(value) {
        return make_result(false, clean_key, "timeout", "invalid_timeout", false)
    }
    return make_result(true, clean_key, "timeout", "ok", false)
}

// ── Redacted diagnostic summary reporter ─────────────────────────────────────

// Formats a single check result as a redacted diagnostic line.
// Never includes any raw config or secret value.
pub fn format_check_line(res: EnvCheckResult) -> str
    uses []
{
    let mut status = "FAIL"
    if res.ok {
        status = "PASS"
    }
    let mut out = str_concat(status, " ")
    out = str_concat(out, res.key)
    out = str_concat(out, " (")
    out = str_concat(out, res.kind)
    out = str_concat(out, ") value=")
    if res.is_secret {
        out = str_concat(out, redacted_placeholder())
    } else {
        out = str_concat(out, "<checked>")
    }
    out = str_concat(out, " reason=")
    out = str_concat(out, res.reason)
    return out
}

// Creates an empty EnvGuardReport accumulator.
pub fn report_new() -> EnvGuardReport
    uses []
{
    return EnvGuardReport {
        checked_count: 0,
        passed_count: 0,
        failed_count: 0,
        secret_count: 0,
        redacted_count: 0,
        lines: "",
    }
}

// Appends a check result to the report. Never stores raw values.
pub fn report_add_result(report: EnvGuardReport, res: EnvCheckResult) -> EnvGuardReport
    uses []
{
    let line = format_check_line(res)
    let mut next_lines = line
    if str_len(report.lines) > 0 {
        next_lines = str_concat(str_concat(report.lines, "\n"), line)
    }
    let mut next_passed = report.passed_count
    let mut next_failed = report.failed_count
    if res.ok {
        next_passed = next_passed + 1
    } else {
        next_failed = next_failed + 1
    }
    let mut next_secrets = report.secret_count
    let mut next_redacted = report.redacted_count
    if res.is_secret {
        next_secrets = next_secrets + 1
        next_redacted = next_redacted + 1
    }
    return EnvGuardReport {
        checked_count: report.checked_count + 1,
        passed_count: next_passed,
        failed_count: next_failed,
        secret_count: next_secrets,
        redacted_count: next_redacted,
        lines: next_lines,
    }
}

pub fn report_add_required(report: EnvGuardReport, key: str, value: str) -> EnvGuardReport
    uses []
{
    return report_add_result(report, check_required(key, value))
}

pub fn report_add_secret(report: EnvGuardReport, key: str, value: str, min_len: i64) -> EnvGuardReport
    uses []
{
    return report_add_result(report, check_secret(key, value, min_len))
}

pub fn report_add_port(report: EnvGuardReport, key: str, value: str) -> EnvGuardReport
    uses []
{
    return report_add_result(report, check_port(key, value))
}

pub fn report_add_timeout(report: EnvGuardReport, key: str, value: str) -> EnvGuardReport
    uses []
{
    return report_add_result(report, check_timeout(key, value))
}

// Returns true iff at least one check ran and all checks passed.
pub fn report_is_ok(report: EnvGuardReport) -> bool
    uses []
{
    return report.checked_count > 0 && report.failed_count == 0
}

// Formats a redacted multi-line diagnostic summary report.
// Header includes aggregate counts only; lines never echo secret values.
pub fn format_report(report: EnvGuardReport) -> str
    uses []
{
    let mut status = "FAIL"
    if report_is_ok(report) {
        status = "PASS"
    }
    let mut header = str_concat("secrets_env_guard status=", status)
    header = str_concat(header, " checked=")
    header = str_concat(header, i64_to_str(report.checked_count))
    header = str_concat(header, " passed=")
    header = str_concat(header, i64_to_str(report.passed_count))
    header = str_concat(header, " failed=")
    header = str_concat(header, i64_to_str(report.failed_count))
    header = str_concat(header, " redacted=")
    header = str_concat(header, i64_to_str(report.redacted_count))
    if str_len(report.lines) == 0 {
        return header
    }
    return str_concat(str_concat(header, "\n"), report.lines)
}
