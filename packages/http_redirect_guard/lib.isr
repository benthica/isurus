mod http_redirect_guard

// Pure zero-capability open-redirect prevention and safe redirect target validator for Isurus.
//
// Security properties:
// - Zero capabilities (`uses []` / `[policy] allow = []`)
// - Allows single-slash relative paths (`/dashboard`, `/items?id=1`, `/docs#top`)
// - Rejects protocol-relative redirects (`//evil.com`, `///evil.com`, `/%2fevil.com`)
// - Rejects backslash parser-differential bypasses (`/\evil.com`, `\/evil.com`, `\\evil.com`, `/%5cevil.com`)
// - Rejects dangerous schemes (`javascript:`, `data:`, `vbscript:`, `file:`, `http:`, etc.)
// - Optional absolute redirect host allowlist (`https://` exact host match only)
// - Rejects URL userinfo (`@` and percent-encoded `%40` in authority)
// - Configurable maximum target length cap (default: `2048`)
// - Literal and percent-encoded CRLF / control character rejection

pub struct RedirectPolicy {
    max_length: i64,
    allow_absolute: bool,
    allowed_hosts: vec[str],
}

pub struct RedirectCheckResult {
    ok: bool,
    is_relative: bool,
    target: str,
    host: str,
    error: str,
}

fn check_ok(is_relative: bool, target: str, host: str) -> RedirectCheckResult
    uses []
{
    return RedirectCheckResult {
        ok: true,
        is_relative: is_relative,
        target: target,
        host: host,
        error: "",
    }
}

fn check_err(err: str) -> RedirectCheckResult
    uses []
{
    return RedirectCheckResult {
        ok: false,
        is_relative: false,
        target: "",
        host: "",
        error: err,
    }
}

// Default redirect policy: relative single-slash paths only, max length 2048.
pub fn redirect_policy_default() -> RedirectPolicy
    uses []
{
    let hosts: vec[str] = []
    return RedirectPolicy {
        max_length: 2048,
        allow_absolute: false,
        allowed_hosts: hosts,
    }
}

// Policy allowing relative paths plus exact `https://` matches in `allowed_hosts`.
pub fn redirect_policy_with_hosts(allowed_hosts: vec[str]) -> RedirectPolicy
    uses []
{
    return RedirectPolicy {
        max_length: 2048,
        allow_absolute: true,
        allowed_hosts: allowed_hosts,
    }
}

// Constructs a custom redirect policy, clamping negative max_length to 0.
pub fn redirect_policy_new(
    max_length: i64,
    allow_absolute: bool,
    allowed_hosts: vec[str]
) -> RedirectPolicy
    uses []
{
    let mut ml = max_length
    if ml < 0 {
        ml = 0
    }
    return RedirectPolicy {
        max_length: ml,
        allow_absolute: allow_absolute,
        allowed_hosts: allowed_hosts,
    }
}

fn is_printable_ascii(ch: str) -> bool
    uses []
{
    return ascii_printable_code(ch) >= 32
}

// Maps printable ASCII (0x20..0x7E) to its code, or -1 otherwise.
fn ascii_printable_code(ch: str) -> i64
    uses []
{
    if str_eq(ch, " ") { return 32 }
    if str_eq(ch, "!") { return 33 }
    if str_eq(ch, "\"") { return 34 }
    if str_eq(ch, "#") { return 35 }
    if str_eq(ch, "$") { return 36 }
    if str_eq(ch, "%") { return 37 }
    if str_eq(ch, "&") { return 38 }
    if str_eq(ch, "'") { return 39 }
    if str_eq(ch, "(") { return 40 }
    if str_eq(ch, ")") { return 41 }
    if str_eq(ch, "*") { return 42 }
    if str_eq(ch, "+") { return 43 }
    if str_eq(ch, ",") { return 44 }
    if str_eq(ch, "-") { return 45 }
    if str_eq(ch, ".") { return 46 }
    if str_eq(ch, "/") { return 47 }
    if str_eq(ch, "0") { return 48 }
    if str_eq(ch, "1") { return 49 }
    if str_eq(ch, "2") { return 50 }
    if str_eq(ch, "3") { return 51 }
    if str_eq(ch, "4") { return 52 }
    if str_eq(ch, "5") { return 53 }
    if str_eq(ch, "6") { return 54 }
    if str_eq(ch, "7") { return 55 }
    if str_eq(ch, "8") { return 56 }
    if str_eq(ch, "9") { return 57 }
    if str_eq(ch, ":") { return 58 }
    if str_eq(ch, ";") { return 59 }
    if str_eq(ch, "<") { return 60 }
    if str_eq(ch, "=") { return 61 }
    if str_eq(ch, ">") { return 62 }
    if str_eq(ch, "?") { return 63 }
    if str_eq(ch, "@") { return 64 }
    if str_eq(ch, "A") { return 65 }
    if str_eq(ch, "B") { return 66 }
    if str_eq(ch, "C") { return 67 }
    if str_eq(ch, "D") { return 68 }
    if str_eq(ch, "E") { return 69 }
    if str_eq(ch, "F") { return 70 }
    if str_eq(ch, "G") { return 71 }
    if str_eq(ch, "H") { return 72 }
    if str_eq(ch, "I") { return 73 }
    if str_eq(ch, "J") { return 74 }
    if str_eq(ch, "K") { return 75 }
    if str_eq(ch, "L") { return 76 }
    if str_eq(ch, "M") { return 77 }
    if str_eq(ch, "N") { return 78 }
    if str_eq(ch, "O") { return 79 }
    if str_eq(ch, "P") { return 80 }
    if str_eq(ch, "Q") { return 81 }
    if str_eq(ch, "R") { return 82 }
    if str_eq(ch, "S") { return 83 }
    if str_eq(ch, "T") { return 84 }
    if str_eq(ch, "U") { return 85 }
    if str_eq(ch, "V") { return 86 }
    if str_eq(ch, "W") { return 87 }
    if str_eq(ch, "X") { return 88 }
    if str_eq(ch, "Y") { return 89 }
    if str_eq(ch, "Z") { return 90 }
    if str_eq(ch, "[") { return 91 }
    if str_eq(ch, "\\") { return 92 }
    if str_eq(ch, "]") { return 93 }
    if str_eq(ch, "^") { return 94 }
    if str_eq(ch, "_") { return 95 }
    if str_eq(ch, "`") { return 96 }
    if str_eq(ch, "a") { return 97 }
    if str_eq(ch, "b") { return 98 }
    if str_eq(ch, "c") { return 99 }
    if str_eq(ch, "d") { return 100 }
    if str_eq(ch, "e") { return 101 }
    if str_eq(ch, "f") { return 102 }
    if str_eq(ch, "g") { return 103 }
    if str_eq(ch, "h") { return 104 }
    if str_eq(ch, "i") { return 105 }
    if str_eq(ch, "j") { return 106 }
    if str_eq(ch, "k") { return 107 }
    if str_eq(ch, "l") { return 108 }
    if str_eq(ch, "m") { return 109 }
    if str_eq(ch, "n") { return 110 }
    if str_eq(ch, "o") { return 111 }
    if str_eq(ch, "p") { return 112 }
    if str_eq(ch, "q") { return 113 }
    if str_eq(ch, "r") { return 114 }
    if str_eq(ch, "s") { return 115 }
    if str_eq(ch, "t") { return 116 }
    if str_eq(ch, "u") { return 117 }
    if str_eq(ch, "v") { return 118 }
    if str_eq(ch, "w") { return 119 }
    if str_eq(ch, "x") { return 120 }
    if str_eq(ch, "y") { return 121 }
    if str_eq(ch, "z") { return 122 }
    if str_eq(ch, "{") { return 123 }
    if str_eq(ch, "|") { return 124 }
    if str_eq(ch, "}") { return 125 }
    if str_eq(ch, "~") { return 126 }
    return -1
}

fn lower_char(ch: str) -> str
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

fn to_lower_ascii(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut out = ""
    let mut i = 0
    while i < n {
        out = str_concat(out, lower_char(str_slice(s, i, i + 1)))
        i = i + 1
    }
    return out
}

fn starts_with(s: str, prefix: str) -> bool
    uses []
{
    let pn = str_len(prefix)
    if str_len(s) < pn {
        return false
    }
    return str_eq(str_slice(s, 0, pn), prefix)
}

fn find_char(s: str, target: str, start: i64) -> i64
    uses []
{
    let n = str_len(s)
    let mut i = start
    while i < n {
        if str_eq(str_slice(s, i, i + 1), target) {
            return i
        }
        i = i + 1
    }
    return -1
}

fn digit_val(ch: str) -> i64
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

fn is_all_digits(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return false
    }
    let mut i = 0
    while i < n {
        if digit_val(str_slice(s, i, i + 1)) < 0 {
            return false
        }
        i = i + 1
    }
    return true
}

fn parse_uint_bounded(s: str, max_val: i64) -> i64
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return -1
    }
    let mut acc = 0
    let mut i = 0
    while i < n {
        let d = digit_val(str_slice(s, i, i + 1))
        if d < 0 {
            return -1
        }
        if acc > (max_val - d) / 10 {
            return -1
        }
        acc = (acc * 10) + d
        i = i + 1
    }
    return acc
}

fn strip_trailing_dots(host: str) -> str
    uses []
{
    let mut end = str_len(host)
    while end > 0 && str_eq(str_slice(host, end - 1, end), ".") {
        end = end - 1
    }
    return str_slice(host, 0, end)
}

fn is_valid_host_chars(host: str) -> bool
    uses []
{
    let n = str_len(host)
    if n == 0 {
        return false
    }
    let mut i = 0
    while i < n {
        let ch = str_slice(host, i, i + 1)
        let code = ascii_printable_code(ch)
        let is_lower = code >= 97 && code <= 122
        let is_digit = code >= 48 && code <= 57
        let is_dash = code == 45
        let is_dot = code == 46
        if !is_lower && !is_digit && !is_dash && !is_dot {
            return false
        }
        i = i + 1
    }
    return true
}

// Checks literal CRLF / control bytes and percent-encoded CRLF / NUL sequences.
// Returns "" if clean, or error code string otherwise.
fn check_controls(raw: str) -> str
    uses []
{
    if str_contains(raw, "\r") || str_contains(raw, "\n") {
        return "crlf_injection"
    }
    let n = str_len(raw)
    let mut i = 0
    while i < n {
        let ch = str_slice(raw, i, i + 1)
        if !is_printable_ascii(ch) {
            return "control_char"
        }
        i = i + 1
    }
    let lower = to_lower_ascii(raw)
    if str_contains(lower, "%0d") || str_contains(lower, "%0a") {
        return "crlf_injection"
    }
    if str_contains(lower, "%00") {
        return "control_char"
    }
    return ""
}

fn find_authority_end(raw: str, start: i64) -> i64
    uses []
{
    let n = str_len(raw)
    let mut i = start
    while i < n {
        let ch = str_slice(raw, i, i + 1)
        if str_eq(ch, "/") || str_eq(ch, "?") || str_eq(ch, "#") {
            return i
        }
        i = i + 1
    }
    return n
}

// Returns true if normalized `host` exactly matches an entry in `allowed_hosts`
// (case-insensitive, trailing dots stripped).
pub fn is_host_in_allowlist(host: str, allowed_hosts: vec[str]) -> bool
    uses []
{
    let norm = strip_trailing_dots(to_lower_ascii(host))
    if str_len(norm) == 0 {
        return false
    }
    let mut i = 0
    while i < allowed_hosts.len() {
        let candidate = strip_trailing_dots(to_lower_ascii(allowed_hosts[i]))
        if str_len(candidate) > 0 && str_eq(norm, candidate) {
            return true
        }
        i = i + 1
    }
    return false
}

// Validates a redirect target against the provided `RedirectPolicy`.
pub fn validate_redirect_target_with_policy(raw: str, policy: RedirectPolicy) -> RedirectCheckResult
    uses []
{
    let n = str_len(raw)
    if n == 0 {
        return check_err("empty_target")
    }
    if n > policy.max_length {
        return check_err("target_too_long")
    }

    let ctl_err = check_controls(raw)
    if !str_eq(ctl_err, "") {
        return check_err(ctl_err)
    }

    // Reject leading whitespace that can confuse downstream parsers.
    if str_eq(str_slice(raw, 0, 1), " ") {
        return check_err("invalid_target")
    }

    // Reject literal backslashes anywhere (`/\evil.com`, `\/evil.com`, `\\evil.com`, authority `\`).
    if str_contains(raw, "\\") {
        return check_err("backslash_not_allowed")
    }

    let lower = to_lower_ascii(raw)

    // Single-slash relative path checks.
    if starts_with(raw, "/") {
        if n >= 2 && str_eq(str_slice(raw, 1, 2), "/") {
            return check_err("protocol_relative")
        }
        if starts_with(lower, "/%2f") {
            return check_err("protocol_relative")
        }
        if starts_with(lower, "/%5c") {
            return check_err("backslash_not_allowed")
        }
        return check_ok(true, raw, "")
    }

    // Reject percent-encoded leading backslash before scheme/path parsing.
    if starts_with(lower, "%5c") {
        return check_err("backslash_not_allowed")
    }

    let colon_idx = find_char(raw, ":", 0)
    if colon_idx <= 0 {
        return check_err("invalid_target")
    }

    let scheme = to_lower_ascii(str_slice(raw, 0, colon_idx))
    if !str_eq(scheme, "https") {
        return check_err("disallowed_scheme")
    }
    if !policy.allow_absolute {
        return check_err("disallowed_scheme")
    }

    if n < colon_idx + 3 || !str_eq(str_slice(raw, colon_idx, colon_idx + 3), "://") {
        return check_err("invalid_authority")
    }

    let auth_start = colon_idx + 3
    let auth_end = find_authority_end(raw, auth_start)
    let authority = str_slice(raw, auth_start, auth_end)
    if str_len(authority) == 0 {
        return check_err("missing_host")
    }

    let auth_lower = to_lower_ascii(authority)
    if str_contains(auth_lower, "%5c") {
        return check_err("invalid_authority")
    }

    if str_contains(authority, "@") || str_contains(auth_lower, "%40") {
        return check_err("userinfo_not_allowed")
    }

    let mut host_raw = authority
    let pcolon = find_char(authority, ":", 0)
    if pcolon >= 0 {
        host_raw = str_slice(authority, 0, pcolon)
        let port_str = str_slice(authority, pcolon + 1, str_len(authority))
        if str_len(port_str) == 0 || !is_all_digits(port_str) {
            return check_err("invalid_port")
        }
        let parsed_port = parse_uint_bounded(port_str, 65535)
        if parsed_port != 443 {
            return check_err("invalid_port")
        }
    }

    let host_norm = strip_trailing_dots(to_lower_ascii(host_raw))
    if str_len(host_norm) == 0 {
        return check_err("missing_host")
    }

    if !is_valid_host_chars(host_norm) {
        return check_err("invalid_host")
    }

    if !is_host_in_allowlist(host_norm, policy.allowed_hosts) {
        return check_err("disallowed_host")
    }

    return check_ok(false, raw, host_norm)
}

// Validates a redirect target using `redirect_policy_default()` (relative paths only).
pub fn validate_redirect_target(raw: str) -> RedirectCheckResult
    uses []
{
    return validate_redirect_target_with_policy(raw, redirect_policy_default())
}

// Convenience boolean check using `redirect_policy_default()`.
pub fn is_safe_redirect_target(raw: str) -> bool
    uses []
{
    return validate_redirect_target(raw).ok
}

// Convenience boolean check using a custom `RedirectPolicy`.
pub fn is_safe_redirect_target_with_policy(raw: str, policy: RedirectPolicy) -> bool
    uses []
{
    return validate_redirect_target_with_policy(raw, policy).ok
}

// Returns `raw` if it passes `redirect_policy_default()`, otherwise returns `fallback`.
pub fn sanitize_redirect_target(raw: str, fallback: str) -> str
    uses []
{
    if validate_redirect_target(raw).ok {
        return raw
    }
    return fallback
}
