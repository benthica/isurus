mod url_ssrf_guard

// Pure zero-capability outbound HTTP URL SSRF safety validator for Isurus.
//
// Security properties:
// - Zero capabilities (`uses []` / `[policy] allow = []`)
// - Scheme allowlist (`http` / `https`; rejects `file`, `gopher`, `ftp`, `javascript`, etc.)
// - Rejects URL userinfo (`@` and percent-encoded `%40` in authority)
// - Rejects backslashes in authority (`\` parser-differential bypass)
// - Rejects `localhost`, `.localhost`, `.local`, `.internal`, `metadata.google.internal`
// - Rejects private, loopback, link-local, and unspecified IPv4 literals:
//   `0.*`, `10.*`, `127.*`, `169.254.*`, `172.16-31.*`, `192.168.*`
// - Rejects decimal, hex, octal, and shorthand obfuscated IPv4 literals
// - Rejects unsafe IPv6 literals (loopback, unspecified, link-local, ULA, IPv4-mapped)
// - Port allowlist (default: `[80, 443]`)
// - Configurable maximum URL length cap (default: `2048`)
// - Literal and percent-encoded CRLF / control character rejection

pub struct SsrfPolicy {
    max_length: i64,
    allow_http: bool,
    allow_https: bool,
    allowed_ports: vec[i64],
}

pub struct UrlCheckResult {
    ok: bool,
    scheme: str,
    host: str,
    port: i64,
    error: str,
}

fn check_ok(scheme: str, host: str, port: i64) -> UrlCheckResult
    uses []
{
    return UrlCheckResult {
        ok: true,
        scheme: scheme,
        host: host,
        port: port,
        error: "",
    }
}

fn check_err(err: str) -> UrlCheckResult
    uses []
{
    return UrlCheckResult {
        ok: false,
        scheme: "",
        host: "",
        port: 0,
        error: err,
    }
}

// Default outbound SSRF policy: http/https, ports 80/443, max length 2048.
pub fn ssrf_policy_default() -> SsrfPolicy
    uses []
{
    let mut ports: vec[i64] = []
    ports.push(80)
    ports.push(443)
    return SsrfPolicy {
        max_length: 2048,
        allow_http: true,
        allow_https: true,
        allowed_ports: ports,
    }
}

// Strict HTTPS-only policy: port 443, max length 2048.
pub fn ssrf_policy_https_only() -> SsrfPolicy
    uses []
{
    let mut ports: vec[i64] = []
    ports.push(443)
    return SsrfPolicy {
        max_length: 2048,
        allow_http: false,
        allow_https: true,
        allowed_ports: ports,
    }
}

// Constructs a custom SSRF policy, clamping negative max_length to 0.
pub fn ssrf_policy_new(
    max_length: i64,
    allow_http: bool,
    allow_https: bool,
    allowed_ports: vec[i64]
) -> SsrfPolicy
    uses []
{
    let mut ml = max_length
    if ml < 0 {
        ml = 0
    }
    return SsrfPolicy {
        max_length: ml,
        allow_http: allow_http,
        allow_https: allow_https,
        allowed_ports: allowed_ports,
    }
}

// Returns true if `ch` is a printable ASCII char (0x20..0x7E).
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

fn ends_with(s: str, suffix: str) -> bool
    uses []
{
    let sn = str_len(s)
    let xn = str_len(suffix)
    if sn < xn {
        return false
    }
    return str_eq(str_slice(s, sn - xn, sn), suffix)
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

fn hex_val(ch: str) -> i64
    uses []
{
    let d = digit_val(ch)
    if d >= 0 { return d }
    if str_eq(ch, "a") || str_eq(ch, "A") { return 10 }
    if str_eq(ch, "b") || str_eq(ch, "B") { return 11 }
    if str_eq(ch, "c") || str_eq(ch, "C") { return 12 }
    if str_eq(ch, "d") || str_eq(ch, "D") { return 13 }
    if str_eq(ch, "e") || str_eq(ch, "E") { return 14 }
    if str_eq(ch, "f") || str_eq(ch, "F") { return 15 }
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

fn is_all_hex(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return false
    }
    let mut i = 0
    while i < n {
        if hex_val(str_slice(s, i, i + 1)) < 0 {
            return false
        }
        i = i + 1
    }
    return true
}

// Parses a non-negative decimal string up to max_val, returning -1 on error/overflow.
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

fn split_by_dot(s: str) -> vec[str]
    uses []
{
    let n = str_len(s)
    let mut parts: vec[str] = []
    let mut start = 0
    let mut i = 0
    while i < n {
        if str_eq(str_slice(s, i, i + 1), ".") {
            parts.push(str_slice(s, start, i))
            start = i + 1
        }
        i = i + 1
    }
    parts.push(str_slice(s, start, n))
    return parts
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

// Returns true if `port` appears in `allowed_ports`.
pub fn is_port_allowed(port: i64, allowed_ports: vec[i64]) -> bool
    uses []
{
    let mut i = 0
    while i < allowed_ports.len() {
        if allowed_ports[i] == port {
            return true
        }
        i = i + 1
    }
    return false
}

// Returns true if normalized host matches a blocked internal/local/metadata name.
pub fn is_blocked_host(host: str) -> bool
    uses []
{
    let h = strip_trailing_dots(to_lower_ascii(host))
    if str_eq(h, "localhost") || ends_with(h, ".localhost") {
        return true
    }
    if str_eq(h, "local") || ends_with(h, ".local") {
        return true
    }
    if str_eq(h, "internal") || ends_with(h, ".internal") {
        return true
    }
    if str_eq(h, "metadata.google.internal") || ends_with(h, ".metadata.google.internal") {
        return true
    }
    if str_eq(h, "metadata.goog") || str_eq(h, "metadata") {
        return true
    }
    return false
}

// Returns true if a single dot-label looks like a decimal, hex (`0x...`), or
// octal numeric IPv4 component.
fn is_numeric_ip_label(label: str) -> bool
    uses []
{
    let n = str_len(label)
    if n == 0 {
        return false
    }
    if starts_with(label, "0x") {
        return n > 2 && is_all_hex(str_slice(label, 2, n))
    }
    return is_all_digits(label)
}

// Returns true if a label is a canonical decimal octet (`0..255`, no leading zero).
fn is_canonical_octet(label: str) -> bool
    uses []
{
    let n = str_len(label)
    if n == 0 || n > 3 {
        return false
    }
    if n > 1 && str_eq(str_slice(label, 0, 1), "0") {
        return false
    }
    if !is_all_digits(label) {
        return false
    }
    return parse_uint_bounded(label, 255) >= 0
}

// Returns true if `host` is an obfuscated or shorthand numeric IPv4 literal:
// - Single decimal integer (e.g. `2130706433`)
// - Single hex integer (e.g. `0x7f000001`)
// - Single octal integer (e.g. `017700000001`)
// - 2/3-part shorthand numeric IPv4 (e.g. `127.1`, `127.0.1`)
// - Dotted IPv4 with hex (`0x7f.0.0.1`) or leading-zero octal (`0177.0.0.1`)
// - 4-part all-numeric literal with out-of-range octet (e.g. `127.0.0.999`)
pub fn is_obfuscated_ipv4(host: str) -> bool
    uses []
{
    let h = strip_trailing_dots(to_lower_ascii(host))
    if str_len(h) == 0 {
        return false
    }
    let parts = split_by_dot(h)
    let count = parts.len()
    if count == 0 || count > 4 {
        return false
    }
    let mut i = 0
    while i < count {
        if !is_numeric_ip_label(parts[i]) {
            return false
        }
        i = i + 1
    }
    if count == 4
        && is_canonical_octet(parts[0])
        && is_canonical_octet(parts[1])
        && is_canonical_octet(parts[2])
        && is_canonical_octet(parts[3])
    {
        return false
    }
    return true
}

// Returns true if `host` is a canonical IPv4 literal in a blocked range:
// `0.0.0.0/8`, `10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`,
// `172.16.0.0/12`, `192.168.0.0/16`.
pub fn is_blocked_ipv4(host: str) -> bool
    uses []
{
    let h = strip_trailing_dots(to_lower_ascii(host))
    let parts = split_by_dot(h)
    if parts.len() != 4 {
        return false
    }
    if !is_canonical_octet(parts[0])
        || !is_canonical_octet(parts[1])
        || !is_canonical_octet(parts[2])
        || !is_canonical_octet(parts[3])
    {
        return false
    }
    let a = parse_uint_bounded(parts[0], 255)
    let b = parse_uint_bounded(parts[1], 255)
    if a == 0 { return true }
    if a == 10 { return true }
    if a == 127 { return true }
    if a == 169 && b == 254 { return true }
    if a == 172 && b >= 16 && b <= 31 { return true }
    if a == 192 && b == 168 { return true }
    return false
}

// Returns true if a bracketed IPv6 literal (without brackets) targets a blocked
// loopback, unspecified, link-local, unique-local, or IPv4-mapped address.
fn is_blocked_ipv6(addr: str) -> bool
    uses []
{
    let a = to_lower_ascii(addr)
    if str_eq(a, "::1") || str_eq(a, "0:0:0:0:0:0:0:1") {
        return true
    }
    if str_eq(a, "::") || str_eq(a, "0:0:0:0:0:0:0:0") {
        return true
    }
    if starts_with(a, "fe80:") || starts_with(a, "fe8") || starts_with(a, "fe9") || starts_with(a, "fea") || starts_with(a, "feb") {
        return true
    }
    if starts_with(a, "fc") || starts_with(a, "fd") {
        return true
    }
    if starts_with(a, "::ffff:") || starts_with(a, "0:0:0:0:0:ffff:") {
        return true
    }
    return false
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

// Validates an outbound HTTP/HTTPS URL against the provided `SsrfPolicy`.
pub fn validate_outbound_url_with_policy(raw: str, policy: SsrfPolicy) -> UrlCheckResult
    uses []
{
    let n = str_len(raw)
    if n == 0 {
        return check_err("empty_url")
    }
    if n > policy.max_length {
        return check_err("url_too_long")
    }

    let ctl_err = check_controls(raw)
    if !str_eq(ctl_err, "") {
        return check_err(ctl_err)
    }

    let colon_idx = find_char(raw, ":", 0)
    if colon_idx <= 0 {
        return check_err("missing_scheme")
    }

    let scheme = to_lower_ascii(str_slice(raw, 0, colon_idx))
    if str_eq(scheme, "http") {
        if !policy.allow_http {
            return check_err("disallowed_scheme")
        }
    } else {
        if str_eq(scheme, "https") {
            if !policy.allow_https {
                return check_err("disallowed_scheme")
            }
        } else {
            return check_err("disallowed_scheme")
        }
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

    if str_contains(authority, "\\") {
        return check_err("invalid_authority")
    }

    if str_contains(authority, "@") || str_contains(to_lower_ascii(authority), "%40") {
        return check_err("userinfo_not_allowed")
    }

    let mut default_port = 80
    if str_eq(scheme, "https") {
        default_port = 443
    }
    let mut host_raw = ""
    let mut port = default_port

    if starts_with(authority, "[") {
        let close_idx = find_char(authority, "]", 1)
        if close_idx < 0 {
            return check_err("invalid_host")
        }
        let ipv6_inner = str_slice(authority, 1, close_idx)
        if str_len(ipv6_inner) == 0 {
            return check_err("missing_host")
        }
        if is_blocked_ipv6(ipv6_inner) {
            return check_err("blocked_ip")
        }
        let rest_start = close_idx + 1
        let auth_len = str_len(authority)
        if rest_start < auth_len {
            if !str_eq(str_slice(authority, rest_start, rest_start + 1), ":") {
                return check_err("invalid_port")
            }
            let port_str = str_slice(authority, rest_start + 1, auth_len)
            if str_len(port_str) == 0 || !is_all_digits(port_str) {
                return check_err("invalid_port")
            }
            let parsed_port = parse_uint_bounded(port_str, 65535)
            if parsed_port < 1 {
                return check_err("invalid_port")
            }
            port = parsed_port
        }
        if !is_port_allowed(port, policy.allowed_ports) {
            return check_err("disallowed_port")
        }
        return check_ok(scheme, str_concat("[", str_concat(to_lower_ascii(ipv6_inner), "]")), port)
    } else {
        let pcolon = find_char(authority, ":", 0)
        if pcolon >= 0 {
            host_raw = str_slice(authority, 0, pcolon)
            let port_str = str_slice(authority, pcolon + 1, str_len(authority))
            if str_len(port_str) == 0 || !is_all_digits(port_str) {
                return check_err("invalid_port")
            }
            let parsed_port = parse_uint_bounded(port_str, 65535)
            if parsed_port < 1 {
                return check_err("invalid_port")
            }
            port = parsed_port
        } else {
            host_raw = authority
        }
    }

    if str_len(host_raw) == 0 {
        return check_err("missing_host")
    }

    let host_norm = strip_trailing_dots(to_lower_ascii(host_raw))
    if str_len(host_norm) == 0 {
        return check_err("missing_host")
    }

    if !is_valid_host_chars(host_norm) {
        return check_err("invalid_host")
    }

    if !is_port_allowed(port, policy.allowed_ports) {
        return check_err("disallowed_port")
    }

    if is_blocked_host(host_norm) {
        return check_err("blocked_host")
    }

    if is_obfuscated_ipv4(host_norm) {
        return check_err("obfuscated_ip")
    }

    if is_blocked_ipv4(host_norm) {
        return check_err("blocked_ip")
    }

    return check_ok(scheme, host_norm, port)
}

// Validates an outbound HTTP/HTTPS URL using `ssrf_policy_default()`.
pub fn validate_outbound_url(raw: str) -> UrlCheckResult
    uses []
{
    return validate_outbound_url_with_policy(raw, ssrf_policy_default())
}

// Convenience boolean check using `ssrf_policy_default()`.
pub fn is_safe_outbound_url(raw: str) -> bool
    uses []
{
    return validate_outbound_url(raw).ok
}
