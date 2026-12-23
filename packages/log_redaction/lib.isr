mod log_redaction

// Zero-capability (allow = [], no capabilities/FFI) deterministic sensitive-field
// and token redaction helpers for safe log emission.

// ── Constants & ASCII normalization ──────────────────────────────────────────

// Returns the canonical placeholder used for redacted values.
pub fn redacted_placeholder() -> str
    uses []
{
    return "[REDACTED]"
}

// Returns the suffix appended when a log string exceeds the truncation cap.
pub fn truncation_suffix() -> str
    uses []
{
    return "...[truncated]"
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

// Trims leading/trailing whitespace and lowercases ASCII characters.
pub fn normalize_key(key: str) -> str
    uses []
{
    return to_lower_ascii(str_trim(key))
}

fn find_first_char(s: str, target: str) -> i64
    uses []
{
    let n = str_len(s)
    let mut i = 0
    while i < n {
        if str_eq(str_slice(s, i, i + 1), target) {
            return i
        }
        i = i + 1
    }
    return -1
}

// ── Sensitive-key detection & key-value redaction ────────────────────────────

// Returns true when `key` identifies a sensitive field (case-insensitive, trimmed).
// Matches exact keys and composite names containing:
// password, token, secret, authorization, cookie, set-cookie,
// api_key, api-key, private_key, private-key.
pub fn is_sensitive_key(key: str) -> bool
    uses []
{
    let norm = normalize_key(key)
    if str_len(norm) == 0 {
        return false
    }
    if str_contains(norm, "password") { return true }
    if str_contains(norm, "token") { return true }
    if str_contains(norm, "secret") { return true }
    if str_contains(norm, "authorization") { return true }
    if str_contains(norm, "cookie") { return true }
    if str_contains(norm, "api_key") { return true }
    if str_contains(norm, "api-key") { return true }
    if str_contains(norm, "private_key") { return true }
    if str_contains(norm, "private-key") { return true }
    return false
}

// Returns "[REDACTED]" when `key` is sensitive; otherwise returns `value` unchanged.
pub fn redact_kv(key: str, value: str) -> str
    uses []
{
    if is_sensitive_key(key) {
        return redacted_placeholder()
    }
    return value
}

// ── Bearer header redaction ──────────────────────────────────────────────────

// Redacts Bearer tokens in Authorization header values (case-insensitive).
// - "Bearer <token>" -> "Bearer [REDACTED]"
// - "Authorization: Bearer <token>" -> "Authorization: Bearer [REDACTED]"
// Non-bearer values are returned unchanged.
pub fn redact_bearer_header(header_value: str) -> str
    uses []
{
    let trimmed = str_trim(header_value)
    let lower = to_lower_ascii(trimmed)
    let n = str_len(lower)

    if str_eq(lower, "bearer") {
        return "Bearer [REDACTED]"
    }
    if n >= 7 && str_eq(str_slice(lower, 0, 7), "bearer ") {
        return "Bearer [REDACTED]"
    }
    if n >= 14 && str_eq(str_slice(lower, 0, 14), "authorization:") {
        let rest = str_trim(str_slice(lower, 14, n))
        let rest_len = str_len(rest)
        if str_eq(rest, "bearer") || (rest_len >= 7 && str_eq(str_slice(rest, 0, 7), "bearer ")) {
            return "Authorization: Bearer [REDACTED]"
        }
    }
    return header_value
}

// ── Email masking ────────────────────────────────────────────────────────────

// Masks an email address as "a***@domain".
// - Empty input returns "".
// - Malformed inputs (missing '@', empty local part, or empty domain) return "[REDACTED]".
pub fn mask_email(email: str) -> str
    uses []
{
    let trimmed = str_trim(email)
    let n = str_len(trimmed)
    if n == 0 {
        return ""
    }
    let at = find_first_char(trimmed, "@")
    if at <= 0 || at >= n - 1 {
        return redacted_placeholder()
    }
    let first = str_slice(trimmed, 0, 1)
    let domain = str_slice(trimmed, at + 1, n)
    return str_concat(str_concat(first, "***@"), domain)
}

// ── CRLF log-injection defense ───────────────────────────────────────────────

// Returns true if `s` contains CR ('\r') or LF ('\n').
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// Replaces CRLF log-injection sequences with single spaces:
// - "\r\n" collapses to a single " "
// - standalone "\r" and "\n" are replaced with " "
pub fn strip_crlf(s: str) -> str
    uses []
{
    let collapsed = str_replace(s, "\r\n", " ")
    let no_cr = str_replace(collapsed, "\r", " ")
    return str_replace(no_cr, "\n", " ")
}

// ── Safe truncation cap ──────────────────────────────────────────────────────

// Truncates `s` so that the returned string length never exceeds `max_len`.
// - If `max_len <= 0`, returns "".
// - If `str_len(s) <= max_len`, returns `s` unchanged.
// - If `max_len` fits `...[truncated]`, preserves the prefix and appends the suffix.
// - Otherwise slices directly to `max_len`.
pub fn truncate_safe(s: str, max_len: i64) -> str
    uses []
{
    if max_len <= 0 {
        return ""
    }
    let n = str_len(s)
    if n <= max_len {
        return s
    }
    let suffix = truncation_suffix()
    let suffix_len = str_len(suffix)
    if max_len <= suffix_len {
        return str_slice(s, 0, max_len)
    }
    let keep = max_len - suffix_len
    return str_concat(str_slice(s, 0, keep), suffix)
}

// Combines sensitive-key redaction, CRLF stripping, and safe truncation for log values.
pub fn sanitize_log_value(key: str, value: str, max_len: i64) -> str
    uses []
{
    if is_sensitive_key(key) {
        return redacted_placeholder()
    }
    return truncate_safe(strip_crlf(value), max_len)
}

// Formats a single safe "key=value" log field with CRLF stripping on the key
// and redaction/truncation on the value.
pub fn format_kv_safe(key: str, value: str, max_len: i64) -> str
    uses []
{
    let safe_key = strip_crlf(str_trim(key))
    let safe_val = sanitize_log_value(safe_key, value, max_len)
    return str_concat(str_concat(safe_key, "="), safe_val)
}
