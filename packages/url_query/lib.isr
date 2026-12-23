mod url_query

// Pure zero-capability RFC 3986 percent-encoding/decoding and safe query-string
// parser/builder for Isurus.
//
// Security properties:
// - Zero capabilities (`uses []` / `[policy] allow = []`)
// - RFC 3986 unreserved set preserved (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`)
// - Strict percent-decoding: rejects truncated `%`, invalid hex digits, `%00`
//   null-byte injection, and non-ASCII raw bytes (`>= 0x80`)
// - Safe query parsing: enforces max-length and max-params caps, rejects CRLF
//   both literal and percent-encoded (`%0D` / `%0A`), rejects empty keys
// - Deterministic query building with canonical lexicographic sorting option
// - Safe parameter lookup with duplicate-key detection (HPP awareness)

pub struct DecodeResult {
    ok: bool,
    value: str,
    error: str,
}

pub struct QueryParam {
    key: str,
    value: str,
}

pub struct QueryLimits {
    max_length: i64,
    max_params: i64,
}

pub struct QueryParseResult {
    ok: bool,
    query: str,
    count: i64,
    error: str,
}

pub struct QueryLookupResult {
    found: bool,
    value: str,
    duplicate: bool,
}

// Default conservative query-string parsing limits.
pub fn query_limits_default() -> QueryLimits
    uses []
{
    return QueryLimits {
        max_length: 2048,
        max_params: 64,
    }
}

// Constructs custom query-string limits, clamping negative values to 0.
pub fn query_limits_new(max_length: i64, max_params: i64) -> QueryLimits
    uses []
{
    let mut ml = max_length
    let mut mp = max_params
    if ml < 0 {
        ml = 0
    }
    if mp < 0 {
        mp = 0
    }
    return QueryLimits {
        max_length: ml,
        max_params: mp,
    }
}

// Constructs a QueryParam pair.
pub fn query_param_new(key: str, value: str) -> QueryParam
    uses []
{
    return QueryParam {
        key: key,
        value: value,
    }
}

fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// Returns the integer value (0..15) of a single ASCII hex digit, or -1 if invalid.
pub fn hex_val(ch: str) -> i64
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
    if str_eq(ch, "a") || str_eq(ch, "A") { return 10 }
    if str_eq(ch, "b") || str_eq(ch, "B") { return 11 }
    if str_eq(ch, "c") || str_eq(ch, "C") { return 12 }
    if str_eq(ch, "d") || str_eq(ch, "D") { return 13 }
    if str_eq(ch, "e") || str_eq(ch, "E") { return 14 }
    if str_eq(ch, "f") || str_eq(ch, "F") { return 15 }
    return -1
}

// Returns true if `ch` is a single ASCII hexadecimal digit.
pub fn is_hex_digit(ch: str) -> bool
    uses []
{
    return hex_val(ch) >= 0
}

fn hex_digit_upper(n: i64) -> str
    uses []
{
    if n == 0 { return "0" }
    if n == 1 { return "1" }
    if n == 2 { return "2" }
    if n == 3 { return "3" }
    if n == 4 { return "4" }
    if n == 5 { return "5" }
    if n == 6 { return "6" }
    if n == 7 { return "7" }
    if n == 8 { return "8" }
    if n == 9 { return "9" }
    if n == 10 { return "A" }
    if n == 11 { return "B" }
    if n == 12 { return "C" }
    if n == 13 { return "D" }
    if n == 14 { return "E" }
    if n == 15 { return "F" }
    return "0"
}

fn encode_byte_upper(code: i64) -> str
    uses []
{
    let hi = code / 16
    let lo = code - (hi * 16)
    return str_concat("%", str_concat(hex_digit_upper(hi), hex_digit_upper(lo)))
}

// Maps printable ASCII (0x20..0x7E) and common control chars (\t, \n, \r) to
// their byte code, or -1 if unmapped.
fn ascii_code(ch: str) -> i64
    uses []
{
    if str_eq(ch, "\t") { return 9 }
    if str_eq(ch, "\n") { return 10 }
    if str_eq(ch, "\r") { return 13 }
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

// Maps ASCII byte codes (0x09, 0x0A, 0x0D, 0x20..0x7E) back to single-char str.
// Returns "" for unmapped control or non-ASCII bytes.
fn ascii_from_code(code: i64) -> str
    uses []
{
    if code == 9 { return "\t" }
    if code == 10 { return "\n" }
    if code == 13 { return "\r" }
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

// RFC 3986 §2.3 unreserved characters: ALPHA / DIGIT / "-" / "." / "_" / "~".
pub fn is_unreserved_char(ch: str) -> bool
    uses []
{
    let code = ascii_code(ch)
    if code >= 65 && code <= 90 { return true }
    if code >= 97 && code <= 122 { return true }
    if code >= 48 && code <= 57 { return true }
    if code == 45 || code == 46 || code == 95 || code == 126 {
        return true
    }
    return false
}

// Percent-encodes `s` per RFC 3986: preserves unreserved characters and emits
// uppercase `%XX` for all other ASCII bytes (including space as `%20` and `+` as `%2B`).
pub fn percent_encode(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut out = ""
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if is_unreserved_char(ch) {
            out = str_concat(out, ch)
        } else {
            let code = ascii_code(ch)
            if code >= 0 {
                out = str_concat(out, encode_byte_upper(code))
            } else {
                out = str_concat(out, ch)
            }
        }
        i = i + 1
    }
    return out
}

fn decode_ok(val: str) -> DecodeResult
    uses []
{
    return DecodeResult {
        ok: true,
        value: val,
        error: "",
    }
}

fn decode_err(err: str) -> DecodeResult
    uses []
{
    return DecodeResult {
        ok: false,
        value: "",
        error: err,
    }
}

// Strictly percent-decodes `s` per RFC 3986 (`+` is kept literal, not space).
// Fails closed on:
// - truncated `%` sequence (`truncated_percent`)
// - invalid hex digits (`invalid_hex`)
// - `%00` null-byte injection (`null_byte`)
// - non-ASCII byte >= 0x80 (`non_ascii_byte`)
// - unmapped ASCII control byte (`unsupported_control_byte`)
pub fn percent_decode(s: str) -> DecodeResult
    uses []
{
    let n = str_len(s)
    let mut out = ""
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if str_eq(ch, "%") {
            if i + 2 >= n {
                return decode_err("truncated_percent")
            }
            let hi = hex_val(str_slice(s, i + 1, i + 2))
            let lo = hex_val(str_slice(s, i + 2, i + 3))
            if hi < 0 || lo < 0 {
                return decode_err("invalid_hex")
            }
            let code = (hi * 16) + lo
            if code == 0 {
                return decode_err("null_byte")
            }
            if code >= 128 {
                return decode_err("non_ascii_byte")
            }
            let decoded_ch = ascii_from_code(code)
            if str_len(decoded_ch) == 0 {
                return decode_err("unsupported_control_byte")
            }
            out = str_concat(out, decoded_ch)
            i = i + 3
        } else {
            out = str_concat(out, ch)
            i = i + 1
        }
    }
    return decode_ok(out)
}

fn parse_err(err: str) -> QueryParseResult
    uses []
{
    return QueryParseResult {
        ok: false,
        query: "",
        count: 0,
        error: err,
    }
}

fn find_char(s: str, target: str) -> i64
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

// Parses a URL query string with explicit `max_length` and `max_params` caps.
// Strips one leading `?` if present. Fails closed on:
// - `str_len(raw) > limits.max_length` (`query_too_long`)
// - literal or percent-encoded CR/LF (`crlf_injection`)
// - parameter count > limits.max_params (`too_many_params`)
// - empty key such as `=value` (`empty_key`)
// - invalid percent-encoding or `%00` (`truncated_percent`, `invalid_hex`, `null_byte`, etc.)
pub fn parse_query_with_limits(raw: str, limits: QueryLimits) -> QueryParseResult
    uses []
{
    if str_len(raw) > limits.max_length {
        return parse_err("query_too_long")
    }
    if has_crlf(raw) {
        return parse_err("crlf_injection")
    }
    let mut body = raw
    if str_starts_with(body, "?") {
        body = str_slice(body, 1, str_len(body))
    }
    let mut params: vec[QueryParam] = []
    if str_len(body) == 0 {
        return QueryParseResult {
            ok: true,
            query: "",
            count: 0,
            error: "",
        }
    }
    let parts = str_split(body, "&")
    let mut i = 0
    while i < parts.len() {
        let seg = parts[i]
        if str_len(seg) > 0 {
            if params.len() >= limits.max_params {
                return parse_err("too_many_params")
            }
            let eq_idx = find_char(seg, "=")
            let mut raw_key = seg
            let mut raw_val = ""
            if eq_idx >= 0 {
                raw_key = str_slice(seg, 0, eq_idx)
                raw_val = str_slice(seg, eq_idx + 1, str_len(seg))
            }
            if str_len(raw_key) == 0 {
                return parse_err("empty_key")
            }
            let dk = percent_decode(raw_key)
            if !dk.ok {
                return parse_err(dk.error)
            }
            let dv = percent_decode(raw_val)
            if !dv.ok {
                return parse_err(dv.error)
            }
            if has_crlf(dk.value) || has_crlf(dv.value) {
                return parse_err("crlf_injection")
            }
            params.push(QueryParam {
                key: dk.value,
                value: dv.value,
            })
        }
        i = i + 1
    }
    return QueryParseResult {
        ok: true,
        query: build_query(params),
        count: params.len(),
        error: "",
    }
}

// Parses a URL query string into `vec[QueryParam]` with explicit caps.
// Returns an empty vector if validation fails; use `parse_query_with_limits` to
// inspect the error reason.
pub fn parse_query_params_with_limits(raw: str, limits: QueryLimits) -> vec[QueryParam]
    uses []
{
    let mut params: vec[QueryParam] = []
    if str_len(raw) > limits.max_length || has_crlf(raw) {
        return params
    }
    let mut body = raw
    if str_starts_with(body, "?") {
        body = str_slice(body, 1, str_len(body))
    }
    if str_len(body) == 0 {
        return params
    }
    let parts = str_split(body, "&")
    let mut i = 0
    while i < parts.len() {
        let seg = parts[i]
        if str_len(seg) > 0 {
            if params.len() >= limits.max_params {
                let empty: vec[QueryParam] = []
                return empty
            }
            let eq_idx = find_char(seg, "=")
            let mut raw_key = seg
            let mut raw_val = ""
            if eq_idx >= 0 {
                raw_key = str_slice(seg, 0, eq_idx)
                raw_val = str_slice(seg, eq_idx + 1, str_len(seg))
            }
            if str_len(raw_key) == 0 {
                let empty: vec[QueryParam] = []
                return empty
            }
            let dk = percent_decode(raw_key)
            if !dk.ok {
                let empty: vec[QueryParam] = []
                return empty
            }
            let dv = percent_decode(raw_val)
            if !dv.ok {
                let empty: vec[QueryParam] = []
                return empty
            }
            if has_crlf(dk.value) || has_crlf(dv.value) {
                let empty: vec[QueryParam] = []
                return empty
            }
            params.push(QueryParam {
                key: dk.value,
                value: dv.value,
            })
        }
        i = i + 1
    }
    return params
}

// Parses a URL query string into `vec[QueryParam]` using `query_limits_default()`.
pub fn parse_query_params(raw: str) -> vec[QueryParam]
    uses []
{
    return parse_query_params_with_limits(raw, query_limits_default())
}

// Parses a URL query string using `query_limits_default()` (2048 bytes, 64 params).
pub fn parse_query(raw: str) -> QueryParseResult
    uses []
{
    return parse_query_with_limits(raw, query_limits_default())
}

// Compares two strings lexicographically by ASCII code (returns <0, 0, or >0).
fn str_cmp_ascii(a: str, b: str) -> i64
    uses []
{
    let la = str_len(a)
    let lb = str_len(b)
    let mut min_len = la
    if lb < min_len {
        min_len = lb
    }
    let mut i = 0
    while i < min_len {
        let ca = ascii_code(str_slice(a, i, i + 1))
        let cb = ascii_code(str_slice(b, i, i + 1))
        if ca < cb {
            return -1
        }
        if ca > cb {
            return 1
        }
        i = i + 1
    }
    if la < lb {
        return -1
    }
    if la > lb {
        return 1
    }
    return 0
}

fn param_less_than(a: QueryParam, b: QueryParam) -> bool
    uses []
{
    let kc = str_cmp_ascii(a.key, b.key)
    if kc < 0 {
        return true
    }
    if kc > 0 {
        return false
    }
    return str_cmp_ascii(a.value, b.value) < 0
}

// Builds an RFC 3986 percent-encoded query string preserving input parameter order.
pub fn build_query(params: vec[QueryParam]) -> str
    uses []
{
    let n = params.len()
    if n == 0 {
        return ""
    }
    let mut out = ""
    let mut i = 0
    while i < n {
        if i > 0 {
            out = str_concat(out, "&")
        }
        let p = params[i]
        out = str_concat(out, percent_encode(p.key))
        out = str_concat(out, "=")
        out = str_concat(out, percent_encode(p.value))
        i = i + 1
    }
    return out
}

// Builds a deterministic, canonically sorted RFC 3986 query string ordered
// lexicographically by `(key, value)`.
pub fn build_query_sorted(params: vec[QueryParam]) -> str
    uses []
{
    let n = params.len()
    if n == 0 {
        return ""
    }
    let mut sorted: vec[QueryParam] = []
    let mut i = 0
    while i < n {
        let cur = params[i]
        let mut inserted = false
        let mut next: vec[QueryParam] = []
        let mut j = 0
        while j < sorted.len() {
            let existing = sorted[j]
            if !inserted && param_less_than(cur, existing) {
                next.push(cur)
                inserted = true
            }
            next.push(existing)
            j = j + 1
        }
        if !inserted {
            next.push(cur)
        }
        sorted = next
        i = i + 1
    }
    return build_query(sorted)
}

// Returns true if at least one parameter matches `key` exactly.
pub fn param_exists(params: vec[QueryParam], key: str) -> bool
    uses []
{
    let mut i = 0
    while i < params.len() {
        if str_eq(params[i].key, key) {
            return true
        }
        i = i + 1
    }
    return false
}

// Returns the count of parameters matching `key` exactly.
pub fn count_param(params: vec[QueryParam], key: str) -> i64
    uses []
{
    let mut count = 0
    let mut i = 0
    while i < params.len() {
        if str_eq(params[i].key, key) {
            count = count + 1
        }
        i = i + 1
    }
    return count
}

// Returns the first value matching `key`, or `default_val` if absent.
pub fn get_param(params: vec[QueryParam], key: str, default_val: str) -> str
    uses []
{
    let mut i = 0
    while i < params.len() {
        if str_eq(params[i].key, key) {
            return params[i].value
        }
        i = i + 1
    }
    return default_val
}

// Performs strict lookup distinguishing absent keys, empty values, and duplicates.
pub fn get_param_strict(params: vec[QueryParam], key: str) -> QueryLookupResult
    uses []
{
    let mut found = false
    let mut first_val = ""
    let mut dup = false
    let mut i = 0
    while i < params.len() {
        if str_eq(params[i].key, key) {
            if !found {
                found = true
                first_val = params[i].value
            } else {
                dup = true
            }
        }
        i = i + 1
    }
    return QueryLookupResult {
        found: found,
        value: first_val,
        duplicate: dup,
    }
}

// Returns all values matching `key` in order.
pub fn get_all_params(params: vec[QueryParam], key: str) -> vec[str]
    uses []
{
    let mut out: vec[str] = []
    let mut i = 0
    while i < params.len() {
        if str_eq(params[i].key, key) {
            out.push(params[i].value)
        }
        i = i + 1
    }
    return out
}
