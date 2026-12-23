mod http_basic_auth

// Zero-capability RFC 7617 HTTP Basic Authentication parser, validator,
// and constant-time credential matcher for Isurus.
//
// Implements:
// - `Authorization: Basic <base64>` scheme parsing (ASCII case-insensitive scheme, single space)
// - Strict RFC 4648 base64 validation and decoding (padding and canonical zero-pad-bit checks)
// - Splitting decoded credentials on the first `:` only (allowing `:` in passwords)
// - Header, username, and password maximum length caps
// - Fail-closed CRLF and ASCII control character rejection on raw headers and decoded bytes
// - Constant-time username and password comparison backed by built-in `ct_eq`

pub struct BasicAuthPolicy {
    max_header_len: i64,
    max_username_len: i64,
    max_password_len: i64,
    allow_empty_password: bool,
}

pub struct Base64DecodeResult {
    ok: bool,
    value: str,
    error: str,
}

pub struct BasicAuthCredentials {
    ok: bool,
    username: str,
    password: str,
    error: str,
}

pub struct BasicAuthDecision {
    allowed: bool,
    status: i64,
    reason: str,
    username: str,
}

// Constructs a BasicAuthPolicy with explicit limits.
pub fn basic_auth_policy_new(
    max_header_len: i64,
    max_username_len: i64,
    max_password_len: i64,
    allow_empty_password: bool,
) -> BasicAuthPolicy
    uses []
{
    return BasicAuthPolicy {
        max_header_len: max_header_len,
        max_username_len: max_username_len,
        max_password_len: max_password_len,
        allow_empty_password: allow_empty_password,
    }
}

// Constructs a strict default BasicAuthPolicy:
// - max_header_len: 1024 bytes
// - max_username_len: 256 bytes
// - max_password_len: 512 bytes
// - allow_empty_password: false
pub fn basic_auth_policy_default() -> BasicAuthPolicy
    uses []
{
    return BasicAuthPolicy {
        max_header_len: 1024,
        max_username_len: 256,
        max_password_len: 512,
        allow_empty_password: false,
    }
}

// Fail-closed policy validity check.
pub fn is_policy_valid(policy: BasicAuthPolicy) -> bool
    uses []
{
    if policy.max_header_len < 7 {
        return false
    }
    if policy.max_username_len <= 0 {
        return false
    }
    if policy.max_password_len <= 0 {
        return false
    }
    return true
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

fn str_eq_ascii_ci(a: str, b: str) -> bool
    uses []
{
    let la = str_len(a)
    let lb = str_len(b)
    if la != lb {
        return false
    }
    let mut i = 0
    while i < la {
        let ca = ascii_char_lower(str_slice(a, i, i + 1))
        let cb = ascii_char_lower(str_slice(b, i, i + 1))
        if !str_eq(ca, cb) {
            return false
        }
        i = i + 1
    }
    return true
}

// Returns the 1-character string for printable ASCII byte values 32..=126.
// Returns "" for control characters (0..=31, 127) and non-ASCII bytes (> 127).
fn ascii_byte_to_char(code: i64) -> str
    uses []
{
    if code == 32 { return " " }
    if code == 33 { return "!" }
    if code == 34 { return "\"" }
    if code == 35 { return "#" }
    if code == 36 { return "$" }
    if code == 37 { return "%" }
    if code == 38 { return "&" }
    if code == 39 { return "'" }
    if code == 40 { return "(" }
    if code == 41 { return ")" }
    if code == 42 { return "*" }
    if code == 43 { return "+" }
    if code == 44 { return "," }
    if code == 45 { return "-" }
    if code == 46 { return "." }
    if code == 47 { return "/" }
    if code == 48 { return "0" }
    if code == 49 { return "1" }
    if code == 50 { return "2" }
    if code == 51 { return "3" }
    if code == 52 { return "4" }
    if code == 53 { return "5" }
    if code == 54 { return "6" }
    if code == 55 { return "7" }
    if code == 56 { return "8" }
    if code == 57 { return "9" }
    if code == 58 { return ":" }
    if code == 59 { return ";" }
    if code == 60 { return "<" }
    if code == 61 { return "=" }
    if code == 62 { return ">" }
    if code == 63 { return "?" }
    if code == 64 { return "@" }
    if code == 65 { return "A" }
    if code == 66 { return "B" }
    if code == 67 { return "C" }
    if code == 68 { return "D" }
    if code == 69 { return "E" }
    if code == 70 { return "F" }
    if code == 71 { return "G" }
    if code == 72 { return "H" }
    if code == 73 { return "I" }
    if code == 74 { return "J" }
    if code == 75 { return "K" }
    if code == 76 { return "L" }
    if code == 77 { return "M" }
    if code == 78 { return "N" }
    if code == 79 { return "O" }
    if code == 80 { return "P" }
    if code == 81 { return "Q" }
    if code == 82 { return "R" }
    if code == 83 { return "S" }
    if code == 84 { return "T" }
    if code == 85 { return "U" }
    if code == 86 { return "V" }
    if code == 87 { return "W" }
    if code == 88 { return "X" }
    if code == 89 { return "Y" }
    if code == 90 { return "Z" }
    if code == 91 { return "[" }
    if code == 92 { return "\\" }
    if code == 93 { return "]" }
    if code == 94 { return "^" }
    if code == 95 { return "_" }
    if code == 96 { return "`" }
    if code == 97 { return "a" }
    if code == 98 { return "b" }
    if code == 99 { return "c" }
    if code == 100 { return "d" }
    if code == 101 { return "e" }
    if code == 102 { return "f" }
    if code == 103 { return "g" }
    if code == 104 { return "h" }
    if code == 105 { return "i" }
    if code == 106 { return "j" }
    if code == 107 { return "k" }
    if code == 108 { return "l" }
    if code == 109 { return "m" }
    if code == 110 { return "n" }
    if code == 111 { return "o" }
    if code == 112 { return "p" }
    if code == 113 { return "q" }
    if code == 114 { return "r" }
    if code == 115 { return "s" }
    if code == 116 { return "t" }
    if code == 117 { return "u" }
    if code == 118 { return "v" }
    if code == 119 { return "w" }
    if code == 120 { return "x" }
    if code == 121 { return "y" }
    if code == 122 { return "z" }
    if code == 123 { return "{" }
    if code == 124 { return "|" }
    if code == 125 { return "}" }
    if code == 126 { return "~" }
    return ""
}

// Returns true when `ch` is a printable ASCII character (0x20..=0x7E).
fn is_printable_ascii_char(ch: str) -> bool
    uses []
{
    if str_eq(ch, " ") { return true }
    if str_eq(ch, "!") { return true }
    if str_eq(ch, "\"") { return true }
    if str_eq(ch, "#") { return true }
    if str_eq(ch, "$") { return true }
    if str_eq(ch, "%") { return true }
    if str_eq(ch, "&") { return true }
    if str_eq(ch, "'") { return true }
    if str_eq(ch, "(") { return true }
    if str_eq(ch, ")") { return true }
    if str_eq(ch, "*") { return true }
    if str_eq(ch, "+") { return true }
    if str_eq(ch, ",") { return true }
    if str_eq(ch, "-") { return true }
    if str_eq(ch, ".") { return true }
    if str_eq(ch, "/") { return true }
    if str_eq(ch, "0") { return true }
    if str_eq(ch, "1") { return true }
    if str_eq(ch, "2") { return true }
    if str_eq(ch, "3") { return true }
    if str_eq(ch, "4") { return true }
    if str_eq(ch, "5") { return true }
    if str_eq(ch, "6") { return true }
    if str_eq(ch, "7") { return true }
    if str_eq(ch, "8") { return true }
    if str_eq(ch, "9") { return true }
    if str_eq(ch, ":") { return true }
    if str_eq(ch, ";") { return true }
    if str_eq(ch, "<") { return true }
    if str_eq(ch, "=") { return true }
    if str_eq(ch, ">") { return true }
    if str_eq(ch, "?") { return true }
    if str_eq(ch, "@") { return true }
    if str_eq(ch, "A") { return true }
    if str_eq(ch, "B") { return true }
    if str_eq(ch, "C") { return true }
    if str_eq(ch, "D") { return true }
    if str_eq(ch, "E") { return true }
    if str_eq(ch, "F") { return true }
    if str_eq(ch, "G") { return true }
    if str_eq(ch, "H") { return true }
    if str_eq(ch, "I") { return true }
    if str_eq(ch, "J") { return true }
    if str_eq(ch, "K") { return true }
    if str_eq(ch, "L") { return true }
    if str_eq(ch, "M") { return true }
    if str_eq(ch, "N") { return true }
    if str_eq(ch, "O") { return true }
    if str_eq(ch, "P") { return true }
    if str_eq(ch, "Q") { return true }
    if str_eq(ch, "R") { return true }
    if str_eq(ch, "S") { return true }
    if str_eq(ch, "T") { return true }
    if str_eq(ch, "U") { return true }
    if str_eq(ch, "V") { return true }
    if str_eq(ch, "W") { return true }
    if str_eq(ch, "X") { return true }
    if str_eq(ch, "Y") { return true }
    if str_eq(ch, "Z") { return true }
    if str_eq(ch, "[") { return true }
    if str_eq(ch, "\\") { return true }
    if str_eq(ch, "]") { return true }
    if str_eq(ch, "^") { return true }
    if str_eq(ch, "_") { return true }
    if str_eq(ch, "`") { return true }
    if str_eq(ch, "a") { return true }
    if str_eq(ch, "b") { return true }
    if str_eq(ch, "c") { return true }
    if str_eq(ch, "d") { return true }
    if str_eq(ch, "e") { return true }
    if str_eq(ch, "f") { return true }
    if str_eq(ch, "g") { return true }
    if str_eq(ch, "h") { return true }
    if str_eq(ch, "i") { return true }
    if str_eq(ch, "j") { return true }
    if str_eq(ch, "k") { return true }
    if str_eq(ch, "l") { return true }
    if str_eq(ch, "m") { return true }
    if str_eq(ch, "n") { return true }
    if str_eq(ch, "o") { return true }
    if str_eq(ch, "p") { return true }
    if str_eq(ch, "q") { return true }
    if str_eq(ch, "r") { return true }
    if str_eq(ch, "s") { return true }
    if str_eq(ch, "t") { return true }
    if str_eq(ch, "u") { return true }
    if str_eq(ch, "v") { return true }
    if str_eq(ch, "w") { return true }
    if str_eq(ch, "x") { return true }
    if str_eq(ch, "y") { return true }
    if str_eq(ch, "z") { return true }
    if str_eq(ch, "{") { return true }
    if str_eq(ch, "|") { return true }
    if str_eq(ch, "}") { return true }
    if str_eq(ch, "~") { return true }
    return false
}

// Returns true when `s` contains CR, LF, tab, any ASCII control character,
// or any non-printable ASCII character.
pub fn has_crlf_or_ctl(s: str) -> bool
    uses []
{
    if str_contains(s, "\r") || str_contains(s, "\n") || str_contains(s, "\t") {
        return true
    }
    let n = str_len(s)
    let mut i = 0
    while i < n {
        if !is_printable_ascii_char(str_slice(s, i, i + 1)) {
            return true
        }
        i = i + 1
    }
    return false
}

// Returns the RFC 4648 standard base64 alphabet index (0..=63) for `ch`,
// or -1 if `ch` is not a valid base64 data character.
pub fn base64_char_value(ch: str) -> i64
    uses []
{
    if str_eq(ch, "A") { return 0 }
    if str_eq(ch, "B") { return 1 }
    if str_eq(ch, "C") { return 2 }
    if str_eq(ch, "D") { return 3 }
    if str_eq(ch, "E") { return 4 }
    if str_eq(ch, "F") { return 5 }
    if str_eq(ch, "G") { return 6 }
    if str_eq(ch, "H") { return 7 }
    if str_eq(ch, "I") { return 8 }
    if str_eq(ch, "J") { return 9 }
    if str_eq(ch, "K") { return 10 }
    if str_eq(ch, "L") { return 11 }
    if str_eq(ch, "M") { return 12 }
    if str_eq(ch, "N") { return 13 }
    if str_eq(ch, "O") { return 14 }
    if str_eq(ch, "P") { return 15 }
    if str_eq(ch, "Q") { return 16 }
    if str_eq(ch, "R") { return 17 }
    if str_eq(ch, "S") { return 18 }
    if str_eq(ch, "T") { return 19 }
    if str_eq(ch, "U") { return 20 }
    if str_eq(ch, "V") { return 21 }
    if str_eq(ch, "W") { return 22 }
    if str_eq(ch, "X") { return 23 }
    if str_eq(ch, "Y") { return 24 }
    if str_eq(ch, "Z") { return 25 }
    if str_eq(ch, "a") { return 26 }
    if str_eq(ch, "b") { return 27 }
    if str_eq(ch, "c") { return 28 }
    if str_eq(ch, "d") { return 29 }
    if str_eq(ch, "e") { return 30 }
    if str_eq(ch, "f") { return 31 }
    if str_eq(ch, "g") { return 32 }
    if str_eq(ch, "h") { return 33 }
    if str_eq(ch, "i") { return 34 }
    if str_eq(ch, "k") { return 36 }
    if str_eq(ch, "j") { return 35 }
    if str_eq(ch, "l") { return 37 }
    if str_eq(ch, "m") { return 38 }
    if str_eq(ch, "n") { return 39 }
    if str_eq(ch, "o") { return 40 }
    if str_eq(ch, "p") { return 41 }
    if str_eq(ch, "q") { return 42 }
    if str_eq(ch, "r") { return 43 }
    if str_eq(ch, "s") { return 44 }
    if str_eq(ch, "t") { return 45 }
    if str_eq(ch, "u") { return 46 }
    if str_eq(ch, "v") { return 47 }
    if str_eq(ch, "w") { return 48 }
    if str_eq(ch, "x") { return 49 }
    if str_eq(ch, "y") { return 50 }
    if str_eq(ch, "z") { return 51 }
    if str_eq(ch, "0") { return 52 }
    if str_eq(ch, "1") { return 53 }
    if str_eq(ch, "2") { return 54 }
    if str_eq(ch, "3") { return 55 }
    if str_eq(ch, "4") { return 56 }
    if str_eq(ch, "5") { return 57 }
    if str_eq(ch, "6") { return 58 }
    if str_eq(ch, "7") { return 59 }
    if str_eq(ch, "8") { return 60 }
    if str_eq(ch, "9") { return 61 }
    if str_eq(ch, "+") { return 62 }
    if str_eq(ch, "/") { return 63 }
    return -1
}

fn b64_err(reason: str) -> Base64DecodeResult
    uses []
{
    return Base64DecodeResult {
        ok: false,
        value: "",
        error: reason,
    }
}

fn b64_ok(value: str) -> Base64DecodeResult
    uses []
{
    return Base64DecodeResult {
        ok: true,
        value: value,
        error: "",
    }
}

// Strictly validates and decodes an RFC 4648 standard base64 string.
// Enforces:
// - non-empty input with length divisible by 4
// - only standard alphabet [A-Za-z0-9+/] and trailing `=` padding
// - padding only in the final quantum (at most 2 `=` characters, never followed by data)
// - canonical zero padding bits per RFC 4648 section 3.5
// - decoded bytes strictly printable ASCII (0x20..=0x7E); rejects CRLF/control/non-ASCII
pub fn decode_base64_strict(token: str) -> Base64DecodeResult
    uses []
{
    let n = str_len(token)
    if n == 0 {
        return b64_err("empty_base64")
    }
    if (n % 4) != 0 {
        return b64_err("invalid_base64_length")
    }
    if has_crlf_or_ctl(token) {
        return b64_err("crlf_or_control_char")
    }

    let mut out = ""
    let mut i = 0
    while i < n {
        let is_last = (i + 4) == n
        let c0 = str_slice(token, i, i + 1)
        let c1 = str_slice(token, i + 1, i + 2)
        let c2 = str_slice(token, i + 2, i + 3)
        let c3 = str_slice(token, i + 3, i + 4)

        let v0 = base64_char_value(c0)
        let v1 = base64_char_value(c1)
        if v0 < 0 || v1 < 0 {
            if str_eq(c0, "=") || str_eq(c1, "=") {
                return b64_err("invalid_padding")
            }
            return b64_err("invalid_base64_char")
        }

        let c2_pad = str_eq(c2, "=")
        let c3_pad = str_eq(c3, "=")

        if c2_pad && !c3_pad {
            return b64_err("invalid_padding")
        }
        if (c2_pad || c3_pad) && !is_last {
            return b64_err("invalid_padding")
        }

        if c2_pad && c3_pad {
            // 1 decoded byte; lower 4 bits of v1 must be 0 (RFC 4648 section 3.5).
            if (v1 % 16) != 0 {
                return b64_err("non_canonical_padding")
            }
            let b0 = (v0 * 4) + (v1 / 16)
            let s0 = ascii_byte_to_char(b0)
            if str_len(s0) == 0 {
                if b0 < 32 || b0 == 127 {
                    return b64_err("control_char_in_credentials")
                }
                return b64_err("non_ascii_in_credentials")
            }
            out = str_concat(out, s0)
        } else {
            let v2 = base64_char_value(c2)
            if v2 < 0 {
                return b64_err("invalid_base64_char")
            }
            if c3_pad {
                // 2 decoded bytes; lower 2 bits of v2 must be 0 (RFC 4648 section 3.5).
                if (v2 % 4) != 0 {
                    return b64_err("non_canonical_padding")
                }
                let b0 = (v0 * 4) + (v1 / 16)
                let b1 = ((v1 % 16) * 16) + (v2 / 4)
                let s0 = ascii_byte_to_char(b0)
                if str_len(s0) == 0 {
                    if b0 < 32 || b0 == 127 {
                        return b64_err("control_char_in_credentials")
                    }
                    return b64_err("non_ascii_in_credentials")
                }
                let s1 = ascii_byte_to_char(b1)
                if str_len(s1) == 0 {
                    if b1 < 32 || b1 == 127 {
                        return b64_err("control_char_in_credentials")
                    }
                    return b64_err("non_ascii_in_credentials")
                }
                out = str_concat(out, str_concat(s0, s1))
            } else {
                let v3 = base64_char_value(c3)
                if v3 < 0 {
                    return b64_err("invalid_base64_char")
                }
                // 3 decoded bytes.
                let b0 = (v0 * 4) + (v1 / 16)
                let b1 = ((v1 % 16) * 16) + (v2 / 4)
                let b2 = ((v2 % 4) * 64) + v3
                let s0 = ascii_byte_to_char(b0)
                if str_len(s0) == 0 {
                    if b0 < 32 || b0 == 127 {
                        return b64_err("control_char_in_credentials")
                    }
                    return b64_err("non_ascii_in_credentials")
                }
                let s1 = ascii_byte_to_char(b1)
                if str_len(s1) == 0 {
                    if b1 < 32 || b1 == 127 {
                        return b64_err("control_char_in_credentials")
                    }
                    return b64_err("non_ascii_in_credentials")
                }
                let s2 = ascii_byte_to_char(b2)
                if str_len(s2) == 0 {
                    if b2 < 32 || b2 == 127 {
                        return b64_err("control_char_in_credentials")
                    }
                    return b64_err("non_ascii_in_credentials")
                }
                out = str_concat(out, str_concat(str_concat(s0, s1), s2))
            }
        }
        i = i + 4
    }
    return b64_ok(out)
}

// Returns true when `token` is syntactically valid strict RFC 4648 base64
// whose decoded bytes are printable ASCII.
pub fn is_valid_base64(token: str) -> bool
    uses []
{
    let res = decode_base64_strict(token)
    return res.ok
}

fn creds_err(reason: str) -> BasicAuthCredentials
    uses []
{
    return BasicAuthCredentials {
        ok: false,
        username: "",
        password: "",
        error: reason,
    }
}

// Parses and validates an RFC 7617 `Authorization: Basic <base64>` header value.
// Enforces:
// - max_header_len > 0 and header length <= max_header_len
// - no CRLF or ASCII control characters in header or decoded credentials
// - ASCII case-insensitive `Basic` scheme followed by exactly one ASCII space
// - strict RFC 4648 base64 token with no embedded/trailing whitespace
// - splits on the FIRST `:` only so passwords may contain `:`
// - rejects empty usernames
pub fn parse_basic_auth_header(header: str, max_header_len: i64) -> BasicAuthCredentials
    uses []
{
    if max_header_len < 7 {
        return creds_err("invalid_max_header_len")
    }
    let n = str_len(header)
    if n == 0 {
        return creds_err("empty_header")
    }
    if n > max_header_len {
        return creds_err("header_too_long")
    }
    if has_crlf_or_ctl(header) {
        return creds_err("crlf_or_control_char")
    }
    if n < 7 {
        return creds_err("malformed_header")
    }

    let scheme = str_slice(header, 0, 5)
    if !str_eq_ascii_ci(scheme, "basic") {
        return creds_err("invalid_scheme")
    }
    if !str_eq(str_slice(header, 5, 6), " ") {
        return creds_err("invalid_scheme_separator")
    }

    let token = str_slice(header, 6, n)
    if str_contains(token, " ") {
        return creds_err("unexpected_whitespace")
    }

    let decoded_res = decode_base64_strict(token)
    if !decoded_res.ok {
        return creds_err(decoded_res.error)
    }

    let decoded = decoded_res.value
    let dlen = str_len(decoded)
    let mut colon_idx: i64 = -1
    let mut i = 0
    while i < dlen {
        if str_eq(str_slice(decoded, i, i + 1), ":") {
            colon_idx = i
            i = dlen
        } else {
            i = i + 1
        }
    }
    if colon_idx < 0 {
        return creds_err("missing_colon")
    }
    if colon_idx == 0 {
        return creds_err("empty_username")
    }

    let username = str_slice(decoded, 0, colon_idx)
    let password = str_slice(decoded, colon_idx + 1, dlen)
    return BasicAuthCredentials {
        ok: true,
        username: username,
        password: password,
        error: "",
    }
}

// Constant-time credential comparison backed by Isurus's built-in `ct_eq`
// intrinsic. Always compares BOTH username and password without short-circuiting.
// Rejects empty expected usernames and CRLF/control characters in expected values.
pub fn credentials_match_ct(
    expected_user: str,
    expected_pass: str,
    got_user: str,
    got_pass: str,
) -> bool
    uses []
{
    let user_same = ct_eq(expected_user, got_user)
    let pass_same = ct_eq(expected_pass, got_pass)
    if str_len(expected_user) == 0 {
        return false
    }
    if has_crlf_or_ctl(expected_user) || has_crlf_or_ctl(expected_pass) {
        return false
    }
    return user_same && pass_same
}

fn deny_auth(reason: str) -> BasicAuthDecision
    uses []
{
    return BasicAuthDecision {
        allowed: false,
        status: 401,
        reason: reason,
        username: "",
    }
}

fn allow_auth(username: str) -> BasicAuthDecision
    uses []
{
    return BasicAuthDecision {
        allowed: true,
        status: 200,
        reason: "",
        username: username,
    }
}

// Full fail-closed RFC 7617 Basic Authentication validation pipeline:
// 1. Validate policy configuration
// 2. Validate expected username/password are safe (non-empty user, no CRLF/control chars)
// 3. Parse and strictly validate `Authorization: Basic <base64>` header
// 4. Enforce max_username_len, max_password_len, and allow_empty_password
// 5. Compare both username and password in constant time via `ct_eq`
pub fn validate_basic_auth(
    policy: BasicAuthPolicy,
    header: str,
    expected_user: str,
    expected_pass: str,
) -> BasicAuthDecision
    uses []
{
    if !is_policy_valid(policy) {
        return deny_auth("invalid_policy")
    }
    if str_len(expected_user) == 0 || has_crlf_or_ctl(expected_user) || has_crlf_or_ctl(expected_pass) {
        return deny_auth("invalid_expected_credentials")
    }

    let creds = parse_basic_auth_header(header, policy.max_header_len)
    if !creds.ok {
        return deny_auth(creds.error)
    }
    if str_len(creds.username) > policy.max_username_len {
        return deny_auth("username_too_long")
    }
    if str_len(creds.password) > policy.max_password_len {
        return deny_auth("password_too_long")
    }
    if !policy.allow_empty_password && str_len(creds.password) == 0 {
        return deny_auth("empty_password")
    }

    let matched = credentials_match_ct(expected_user, expected_pass, creds.username, creds.password)
    if !matched {
        return deny_auth("invalid_credentials")
    }
    return allow_auth(creds.username)
}
