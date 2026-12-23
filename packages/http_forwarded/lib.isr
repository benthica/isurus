mod http_forwarded

// Pure zero-capability (`allow = []`) RFC 7239 `Forwarded` and `X-Forwarded-For`
// header parser with trusted-proxy right-to-left hop peeling for Isurus.
//
// Security properties:
// - Zero capabilities (`uses []` / `[policy] allow = []`)
// - Fail-closed CRLF, control character, and non-ASCII rejection
// - Strict IPv4 literal validation (4 decimal octets, 0..255, no leading zeros)
// - Strict IPv6 literal validation (hex groups, single `::`, optional IPv4 tail,
//   bracketed `[IPv6]` requirement for `Forwarded` `for=`/`by=` nodes)
// - Right-to-left `X-Forwarded-For` and `Forwarded` hop peeling using
//   `client_index = hop_count - trusted_proxy_hops` (fails closed on
//   `trusted_proxy_hops <= 0`, insufficient hops, empty hops, or malformed hops)
// - RFC 7239 `Forwarded` parameter parsing (`for=`, `proto=`, `host=`, `by=`)
//   with duplicate-key rejection and quoted-string unescaping
// - Strict `proto` allowlist (`http` / `https`, case-insensitive normalized)

// ── Public types ──────────────────────────────────────────────────────────────

pub struct IpValidationResult {
    ok: bool,
    ip: str,
    version: i64,
    error: str,
}

pub struct XffResult {
    ok: bool,
    client_ip: str,
    ip_version: i64,
    hop_count: i64,
    hops: vec[str],
    error: str,
}

pub struct ForwardedElement {
    ok: bool,
    for_node: str,
    for_ip: str,
    for_version: i64,
    proto: str,
    host: str,
    by_node: str,
    error: str,
}

pub struct ForwardedParseResult {
    ok: bool,
    elements: vec[str],
    count: i64,
    error: str,
}

pub struct ForwardedClientResult {
    ok: bool,
    client_ip: str,
    ip_version: i64,
    proto: str,
    host: str,
    element_count: i64,
    error: str,
}

// ── ASCII & control character guards ──────────────────────────────────────────

// Maps printable ASCII (0x20..0x7E) and horizontal tab (0x09) to byte codes.
// Returns -1 for CRLF, other control bytes, DEL, and non-ASCII bytes.
fn allowed_header_ascii_code(ch: str) -> i64
    uses []
{
    if str_eq(ch, "\t") { return 9 }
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

pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

pub fn has_control_chars(s: str) -> bool
    uses []
{
    let n = str_len(s)
    let mut i: i64 = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if allowed_header_ascii_code(ch) < 0 {
            return true
        }
        i = i + 1
    }
    return false
}

fn is_ows(ch: str) -> bool
    uses []
{
    return str_eq(ch, " ") || str_eq(ch, "\t")
}

fn trim_ows(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut start: i64 = 0
    while start < n && is_ows(str_slice(s, start, start + 1)) {
        start = start + 1
    }
    let mut end: i64 = n
    while end > start && is_ows(str_slice(s, end - 1, end)) {
        end = end - 1
    }
    return str_slice(s, start, end)
}

fn ascii_lower_char(ch: str) -> str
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
    let mut i: i64 = 0
    while i < n {
        out = str_concat(out, ascii_lower_char(str_slice(s, i, i + 1)))
        i = i + 1
    }
    return out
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

fn is_hex_char(ch: str) -> bool
    uses []
{
    if digit_val(ch) >= 0 { return true }
    let lc = ascii_lower_char(ch)
    if str_eq(lc, "a") || str_eq(lc, "b") || str_eq(lc, "c") { return true }
    if str_eq(lc, "d") || str_eq(lc, "e") || str_eq(lc, "f") { return true }
    return false
}

fn is_alpha_or_digit(ch: str) -> bool
    uses []
{
    let code = allowed_header_ascii_code(ch)
    if code >= 48 && code <= 57 { return true }
    if code >= 65 && code <= 90 { return true }
    if code >= 97 && code <= 122 { return true }
    return false
}

fn is_tchar(ch: str) -> bool
    uses []
{
    if is_alpha_or_digit(ch) { return true }
    return str_contains("!#$%&'*+-.^_`|~", ch)
}

fn is_valid_port(port_str: str) -> bool
    uses []
{
    let n = str_len(port_str)
    if n == 0 || n > 5 {
        return false
    }
    if n > 1 && str_eq(str_slice(port_str, 0, 1), "0") {
        return false
    }
    let mut val: i64 = 0
    let mut i: i64 = 0
    while i < n {
        let d = digit_val(str_slice(port_str, i, i + 1))
        if d < 0 {
            return false
        }
        val = (val * 10) + d
        i = i + 1
    }
    return val >= 1 && val <= 65535
}

// ── IP validation helpers ─────────────────────────────────────────────────────

fn ip_ok(ip: str, version: i64) -> IpValidationResult
    uses []
{
    return IpValidationResult {
        ok: true,
        ip: ip,
        version: version,
        error: "",
    }
}

fn ip_err(err: str) -> IpValidationResult
    uses []
{
    return IpValidationResult {
        ok: false,
        ip: "",
        version: 0,
        error: err,
    }
}

fn split_by_char(s: str, sep: str) -> vec[str]
    uses []
{
    let mut parts: vec[str] = []
    let n = str_len(s)
    let mut start: i64 = 0
    let mut i: i64 = 0
    while i < n {
        if str_eq(str_slice(s, i, i + 1), sep) {
            parts.push(str_slice(s, start, i))
            start = i + 1
        }
        i = i + 1
    }
    parts.push(str_slice(s, start, n))
    return parts
}

// Validates a strict dotted-quad IPv4 literal (e.g. "192.0.2.1").
// Rejects leading zeros on multi-digit octets to prevent octal ambiguity.
pub fn validate_ipv4(s: str) -> IpValidationResult
    uses []
{
    if str_len(s) == 0 {
        return ip_err("empty_ip")
    }
    if has_control_chars(s) {
        return ip_err("control_char_rejected")
    }
    let parts = split_by_char(s, ".")
    if parts.len() != 4 {
        return ip_err("invalid_ipv4_format")
    }
    let mut i: i64 = 0
    while i < 4 {
        let oct = parts[i]
        let olen = str_len(oct)
        if olen == 0 || olen > 3 {
            return ip_err("invalid_ipv4_octet")
        }
        if olen > 1 && str_eq(str_slice(oct, 0, 1), "0") {
            return ip_err("leading_zero_octet")
        }
        let mut val: i64 = 0
        let mut j: i64 = 0
        while j < olen {
            let d = digit_val(str_slice(oct, j, j + 1))
            if d < 0 {
                return ip_err("invalid_ipv4_octet")
            }
            val = (val * 10) + d
            j = j + 1
        }
        if val > 255 {
            return ip_err("ipv4_octet_overflow")
        }
        i = i + 1
    }
    return ip_ok(s, 4)
}

fn count_ipv6_side_groups(side: str, allow_ipv4_tail: bool) -> i64
    uses []
{
    if str_len(side) == 0 {
        return 0
    }
    let parts = split_by_char(side, ":")
    let plen = parts.len()
    let mut groups: i64 = 0
    let mut i: i64 = 0
    while i < plen {
        let seg = parts[i]
        let slen = str_len(seg)
        if slen == 0 {
            return -1
        }
        if str_contains(seg, ".") {
            if !allow_ipv4_tail || i != plen - 1 {
                return -1
            }
            let v4 = validate_ipv4(seg)
            if !v4.ok {
                return -1
            }
            groups = groups + 2
        } else {
            if slen > 4 {
                return -1
            }
            let mut j: i64 = 0
            while j < slen {
                if !is_hex_char(str_slice(seg, j, j + 1)) {
                    return -1
                }
                j = j + 1
            }
            groups = groups + 1
        }
        i = i + 1
    }
    return groups
}

// Validates a bare IPv6 literal (e.g. "2001:db8::1", "::1", "::ffff:192.0.2.1").
pub fn validate_ipv6_bare(s: str) -> IpValidationResult
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return ip_err("empty_ip")
    }
    if has_control_chars(s) {
        return ip_err("control_char_rejected")
    }
    if !str_contains(s, ":") {
        return ip_err("invalid_ipv6_format")
    }
    if str_contains(s, "[") || str_contains(s, "]") || str_contains(s, "%") {
        return ip_err("invalid_ipv6_format")
    }
    if str_contains(s, ":::") {
        return ip_err("invalid_ipv6_format")
    }

    // Locate at most one "::"
    let mut dbl_idx: i64 = -1
    let mut i: i64 = 0
    while i + 1 < n {
        if str_eq(str_slice(s, i, i + 2), "::") {
            if dbl_idx >= 0 {
                return ip_err("multiple_ipv6_compressions")
            }
            dbl_idx = i
            i = i + 2
        } else {
            i = i + 1
        }
    }

    if dbl_idx >= 0 {
        let left = str_slice(s, 0, dbl_idx)
        let right = str_slice(s, dbl_idx + 2, n)
        let lg = count_ipv6_side_groups(left, false)
        let rg = count_ipv6_side_groups(right, true)
        if lg < 0 || rg < 0 {
            return ip_err("invalid_ipv6_format")
        }
        if lg + rg >= 8 {
            return ip_err("too_many_ipv6_groups")
        }
        return ip_ok(s, 6)
    }

    let total = count_ipv6_side_groups(s, true)
    if total != 8 {
        return ip_err("invalid_ipv6_format")
    }
    return ip_ok(s, 6)
}

// Validates a bracketed IPv6 literal (e.g. "[2001:db8::1]") and returns the
// inner bare IPv6 address in `.ip`.
pub fn validate_bracketed_ipv6(s: str) -> IpValidationResult
    uses []
{
    let n = str_len(s)
    if n < 4 {
        return ip_err("invalid_bracketed_ipv6")
    }
    if has_control_chars(s) {
        return ip_err("control_char_rejected")
    }
    if !str_eq(str_slice(s, 0, 1), "[") || !str_eq(str_slice(s, n - 1, n), "]") {
        return ip_err("invalid_bracketed_ipv6")
    }
    let inner = str_slice(s, 1, n - 1)
    return validate_ipv6_bare(inner)
}

// Validates an IP literal: bare IPv4, bare IPv6, or bracketed `[IPv6]`.
pub fn validate_ip_literal(s: str) -> IpValidationResult
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return ip_err("empty_ip")
    }
    if has_control_chars(s) {
        return ip_err("control_char_rejected")
    }
    if str_eq(str_slice(s, 0, 1), "[") {
        return validate_bracketed_ipv6(s)
    }
    if str_contains(s, ":") {
        return validate_ipv6_bare(s)
    }
    return validate_ipv4(s)
}

// Validates an RFC 7239 node identifier:
// - IPv4 or IPv4:port
// - [IPv6] or [IPv6]:port
// Rejects unbracketed IPv6 and invalid ports.
pub fn validate_node_ip(node: str) -> IpValidationResult
    uses []
{
    let n = str_len(node)
    if n == 0 {
        return ip_err("empty_node")
    }
    if has_control_chars(node) {
        return ip_err("control_char_rejected")
    }
    if str_eq(str_slice(node, 0, 1), "[") {
        let mut close_idx: i64 = -1
        let mut i: i64 = 1
        while i < n {
            if str_eq(str_slice(node, i, i + 1), "]") {
                close_idx = i
                i = n
            } else {
                i = i + 1
            }
        }
        if close_idx < 0 {
            return ip_err("unclosed_ipv6_bracket")
        }
        let inner = str_slice(node, 1, close_idx)
        let v6 = validate_ipv6_bare(inner)
        if !v6.ok {
            return v6
        }
        if close_idx + 1 < n {
            if !str_eq(str_slice(node, close_idx + 1, close_idx + 2), ":") {
                return ip_err("invalid_node_suffix")
            }
            let port_str = str_slice(node, close_idx + 2, n)
            if !is_valid_port(port_str) {
                return ip_err("invalid_port")
            }
        }
        return ip_ok(inner, 6)
    }

    // Must be IPv4 or IPv4:port
    let parts = split_by_char(node, ":")
    if parts.len() == 1 {
        return validate_ipv4(node)
    }
    if parts.len() == 2 {
        let v4 = validate_ipv4(parts[0])
        if !v4.ok {
            return v4
        }
        if !is_valid_port(parts[1]) {
            return ip_err("invalid_port")
        }
        return v4
    }
    return ip_err("unbracketed_ipv6_node")
}

// ── RFC 7239 proto & host validators ──────────────────────────────────────────

pub fn is_allowed_proto(proto: str) -> bool
    uses []
{
    let lp = to_lower_ascii(proto)
    return str_eq(lp, "http") || str_eq(lp, "https")
}

fn is_valid_host_char(ch: str) -> bool
    uses []
{
    if is_alpha_or_digit(ch) { return true }
    return str_eq(ch, "-") || str_eq(ch, ".")
}

fn validate_host(host: str) -> bool
    uses []
{
    let n = str_len(host)
    if n == 0 || n > 255 {
        return false
    }
    if has_control_chars(host) {
        return false
    }
    if str_contains(host, " ") || str_contains(host, "\t") {
        return false
    }
    if str_contains(host, "/") || str_contains(host, "@") || str_contains(host, "?") || str_contains(host, "#") {
        return false
    }
    if str_eq(str_slice(host, 0, 1), "[") {
        let res = validate_node_ip(host)
        return res.ok && res.version == 6
    }

    let parts = split_by_char(host, ":")
    if parts.len() > 2 {
        return false
    }
    let name = parts[0]
    let nlen = str_len(name)
    if nlen == 0 {
        return false
    }
    if str_eq(str_slice(name, 0, 1), ".") || str_eq(str_slice(name, nlen - 1, nlen), ".") {
        return false
    }
    if str_contains(name, "..") {
        return false
    }
    let mut i: i64 = 0
    while i < nlen {
        if !is_valid_host_char(str_slice(name, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    if parts.len() == 2 {
        if !is_valid_port(parts[1]) {
            return false
        }
    }
    return true
}

// ── X-Forwarded-For parsing & right-to-left hop peeling ───────────────────────

fn xff_err(err: str) -> XffResult
    uses []
{
    let empty: vec[str] = []
    return XffResult {
        ok: false,
        client_ip: "",
        ip_version: 0,
        hop_count: 0,
        hops: empty,
        error: err,
    }
}

// Parses and validates every hop in an `X-Forwarded-For` header value.
// Fails closed on control chars, empty header, empty hops, or invalid IPs.
pub fn parse_xff_hops(header: str) -> XffResult
    uses []
{
    if has_control_chars(header) {
        return xff_err("control_char_rejected")
    }
    let trimmed_header = trim_ows(header)
    if str_len(trimmed_header) == 0 {
        return xff_err("empty_header")
    }
    let raw_parts = split_by_char(trimmed_header, ",")
    let mut hops: vec[str] = []
    let mut last_ip = ""
    let mut last_ver: i64 = 0
    let mut i: i64 = 0
    while i < raw_parts.len() {
        let hop = trim_ows(raw_parts[i])
        if str_len(hop) == 0 {
            return xff_err("empty_hop")
        }
        let v = validate_ip_literal(hop)
        if !v.ok {
            return xff_err(str_concat("invalid_hop_ip:", v.error))
        }
        hops.push(v.ip)
        last_ip = v.ip
        last_ver = v.version
        i = i + 1
    }
    return XffResult {
        ok: true,
        client_ip: last_ip,
        ip_version: last_ver,
        hop_count: hops.len(),
        hops: hops,
        error: "",
    }
}

// Extracts the originating client IP by peeling `trusted_proxy_hops` entries
// from the RIGHT of `X-Forwarded-For`:
//   client_index = hop_count - trusted_proxy_hops
// Fails closed if:
// - `header` contains CRLF/control/non-ASCII chars
// - `trusted_proxy_hops <= 0`
// - any hop is empty or not a valid IPv4/IPv6 literal
// - `hop_count < trusted_proxy_hops`
pub fn extract_xff_client(header: str, trusted_proxy_hops: i64) -> XffResult
    uses []
{
    if has_control_chars(header) {
        return xff_err("control_char_rejected")
    }
    if trusted_proxy_hops <= 0 {
        return xff_err("invalid_trusted_hops")
    }
    let parsed = parse_xff_hops(header)
    if !parsed.ok {
        return parsed
    }
    if parsed.hop_count < trusted_proxy_hops {
        return xff_err("insufficient_hops")
    }
    let client_idx = parsed.hop_count - trusted_proxy_hops
    let client_ip = parsed.hops[client_idx]
    let v = validate_ip_literal(client_ip)
    return XffResult {
        ok: true,
        client_ip: v.ip,
        ip_version: v.version,
        hop_count: parsed.hop_count,
        hops: parsed.hops,
        error: "",
    }
}

// ── RFC 7239 Forwarded header parser ──────────────────────────────────────────

fn split_quote_aware(s: str, sep: str) -> vec[str]
    uses []
{
    let mut parts: vec[str] = []
    let n = str_len(s)
    let mut start: i64 = 0
    let mut in_quotes = false
    let mut escaped = false
    let mut i: i64 = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if in_quotes {
            if escaped {
                escaped = false
            } else {
                if str_eq(ch, "\\") {
                    escaped = true
                } else {
                    if str_eq(ch, "\"") {
                        in_quotes = false
                    }
                }
            }
        } else {
            if str_eq(ch, "\"") {
                in_quotes = true
            } else {
                if str_eq(ch, sep) {
                    parts.push(str_slice(s, start, i))
                    start = i + 1
                }
            }
        }
        i = i + 1
    }
    parts.push(str_slice(s, start, n))
    return parts
}

struct UnquoteResult {
    ok: bool,
    value: str,
    error: str,
}

fn unquote_param_value(raw: str) -> UnquoteResult
    uses []
{
    let n = str_len(raw)
    if n == 0 {
        return UnquoteResult { ok: false, value: "", error: "empty_param_value" }
    }
    if !str_eq(str_slice(raw, 0, 1), "\"") {
        // Token value: must not contain stray quotes or whitespace
        if str_contains(raw, "\"") || str_contains(raw, " ") || str_contains(raw, "\t") {
            return UnquoteResult { ok: false, value: "", error: "invalid_token_value" }
        }
        return UnquoteResult { ok: true, value: raw, error: "" }
    }
    if n < 2 || !str_eq(str_slice(raw, n - 1, n), "\"") {
        return UnquoteResult { ok: false, value: "", error: "unclosed_quote" }
    }
    let mut out = ""
    let mut escaped = false
    let mut i: i64 = 1
    while i < n - 1 {
        let ch = str_slice(raw, i, i + 1)
        if escaped {
            out = str_concat(out, ch)
            escaped = false
        } else {
            if str_eq(ch, "\\") {
                escaped = true
            } else {
                if str_eq(ch, "\"") {
                    return UnquoteResult { ok: false, value: "", error: "unexpected_quote" }
                }
                out = str_concat(out, ch)
            }
        }
        i = i + 1
    }
    if escaped {
        return UnquoteResult { ok: false, value: "", error: "dangling_escape" }
    }
    return UnquoteResult { ok: true, value: out, error: "" }
}

fn elem_err(err: str) -> ForwardedElement
    uses []
{
    return ForwardedElement {
        ok: false,
        for_node: "",
        for_ip: "",
        for_version: 0,
        proto: "",
        host: "",
        by_node: "",
        error: err,
    }
}

fn fwd_err(err: str) -> ForwardedParseResult
    uses []
{
    let empty: vec[str] = []
    return ForwardedParseResult {
        ok: false,
        elements: empty,
        count: 0,
        error: err,
    }
}

fn fwd_client_err(err: str) -> ForwardedClientResult
    uses []
{
    return ForwardedClientResult {
        ok: false,
        client_ip: "",
        ip_version: 0,
        proto: "",
        host: "",
        element_count: 0,
        error: err,
    }
}

fn has_balanced_quotes(s: str) -> bool
    uses []
{
    let n = str_len(s)
    let mut in_quotes = false
    let mut escaped = false
    let mut i: i64 = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if in_quotes {
            if escaped {
                escaped = false
            } else {
                if str_eq(ch, "\\") {
                    escaped = true
                } else {
                    if str_eq(ch, "\"") {
                        in_quotes = false
                    }
                }
            }
        } else {
            if str_eq(ch, "\"") {
                in_quotes = true
            }
        }
        i = i + 1
    }
    return !in_quotes && !escaped
}

fn find_eq_index(s: str) -> i64
    uses []
{
    let n = str_len(s)
    let mut i: i64 = 0
    while i < n {
        if str_eq(str_slice(s, i, i + 1), "=") {
            return i
        }
        i = i + 1
    }
    return -1
}

pub fn parse_forwarded_element(raw_elem: str) -> ForwardedElement
    uses []
{
    let elem = trim_ows(raw_elem)
    if str_len(elem) == 0 {
        return elem_err("empty_element")
    }
    let pairs = split_quote_aware(elem, ";")
    let mut has_for = false
    let mut has_proto = false
    let mut has_host = false
    let mut has_by = false

    let mut for_node = ""
    let mut for_ip = ""
    let mut for_ver: i64 = 0
    let mut proto = ""
    let mut host = ""
    let mut by_node = ""

    let mut i: i64 = 0
    while i < pairs.len() {
        let pair = trim_ows(pairs[i])
        if str_len(pair) == 0 {
            return elem_err("empty_param")
        }
        let eq_idx = find_eq_index(pair)
        if eq_idx <= 0 {
            return elem_err("malformed_param")
        }
        let key_raw = trim_ows(str_slice(pair, 0, eq_idx))
        let val_raw = trim_ows(str_slice(pair, eq_idx + 1, str_len(pair)))
        if str_len(key_raw) == 0 {
            return elem_err("empty_param_name")
        }
        let mut ki: i64 = 0
        while ki < str_len(key_raw) {
            if !is_tchar(str_slice(key_raw, ki, ki + 1)) {
                return elem_err("invalid_param_name")
            }
            ki = ki + 1
        }
        let key = to_lower_ascii(key_raw)
        let uq = unquote_param_value(val_raw)
        if !uq.ok {
            return elem_err(uq.error)
        }
        let val = uq.value

        if str_eq(key, "for") {
            if has_for {
                return elem_err("duplicate_param:for")
            }
            let nv = validate_node_ip(val)
            if !nv.ok {
                return elem_err(str_concat("invalid_for:", nv.error))
            }
            has_for = true
            for_node = val
            for_ip = nv.ip
            for_ver = nv.version
        } else {
            if str_eq(key, "proto") {
                if has_proto {
                    return elem_err("duplicate_param:proto")
                }
                let lp = to_lower_ascii(val)
                if !is_allowed_proto(lp) {
                    return elem_err("invalid_proto")
                }
                has_proto = true
                proto = lp
            } else {
                if str_eq(key, "host") {
                    if has_host {
                        return elem_err("duplicate_param:host")
                    }
                    if !validate_host(val) {
                        return elem_err("invalid_host")
                    }
                    has_host = true
                    host = val
                } else {
                    if str_eq(key, "by") {
                        if has_by {
                            return elem_err("duplicate_param:by")
                        }
                        let bv = validate_node_ip(val)
                        if !bv.ok {
                            return elem_err(str_concat("invalid_by:", bv.error))
                        }
                        has_by = true
                        by_node = val
                    }
                }
            }
        }
        i = i + 1
    }

    return ForwardedElement {
        ok: true,
        for_node: for_node,
        for_ip: for_ip,
        for_version: for_ver,
        proto: proto,
        host: host,
        by_node: by_node,
        error: "",
    }
}

// Parses an RFC 7239 `Forwarded` header value and validates every element.
// Fails closed on CRLF/control/non-ASCII chars, unbalanced quotes, empty
// elements, duplicate parameter names within an element, invalid `for`/`by`
// literals, disallowed `proto` values, or invalid `host` values.
// Use `parse_forwarded_element(res.elements[i])` to inspect structured fields.
pub fn parse_forwarded(header: str) -> ForwardedParseResult
    uses []
{
    if has_control_chars(header) {
        return fwd_err("control_char_rejected")
    }
    let trimmed = trim_ows(header)
    if str_len(trimmed) == 0 {
        return fwd_err("empty_header")
    }
    if !has_balanced_quotes(trimmed) {
        return fwd_err("unclosed_quote")
    }
    let raw_elems = split_quote_aware(trimmed, ",")
    let mut elements: vec[str] = []
    let mut i: i64 = 0
    while i < raw_elems.len() {
        let elem_trimmed = trim_ows(raw_elems[i])
        let parsed = parse_forwarded_element(elem_trimmed)
        if !parsed.ok {
            return fwd_err(parsed.error)
        }
        elements.push(elem_trimmed)
        i = i + 1
    }
    return ForwardedParseResult {
        ok: true,
        elements: elements,
        count: elements.len(),
        error: "",
    }
}

// Parses an RFC 7239 `Forwarded` header and peels `trusted_proxy_hops`
// elements from the RIGHT (`client_idx = count - trusted_proxy_hops`).
// Fails closed if `trusted_proxy_hops <= 0`, insufficient elements, or
// the selected element has no `for=` parameter.
pub fn extract_forwarded_client(header: str, trusted_proxy_hops: i64) -> ForwardedClientResult
    uses []
{
    if has_control_chars(header) {
        return fwd_client_err("control_char_rejected")
    }
    if trusted_proxy_hops <= 0 {
        return fwd_client_err("invalid_trusted_hops")
    }
    let parsed = parse_forwarded(header)
    if !parsed.ok {
        return fwd_client_err(parsed.error)
    }
    if parsed.count < trusted_proxy_hops {
        return fwd_client_err("insufficient_hops")
    }
    let idx = parsed.count - trusted_proxy_hops
    let elem = parse_forwarded_element(parsed.elements[idx])
    if !elem.ok {
        return fwd_client_err(elem.error)
    }
    if str_len(elem.for_ip) == 0 {
        return fwd_client_err("missing_for_param")
    }
    return ForwardedClientResult {
        ok: true,
        client_ip: elem.for_ip,
        ip_version: elem.for_version,
        proto: elem.proto,
        host: elem.host,
        element_count: parsed.count,
        error: "",
    }
}
