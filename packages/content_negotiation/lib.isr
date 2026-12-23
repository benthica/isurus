mod content_negotiation

// Pure zero-capability RFC 9110 Accept & Accept-Language parser and matcher
// for Isurus.
//
// Security properties:
// - Zero capabilities (`uses []` / `[policy] allow = []`)
// - Strict q-value parsing in 0..1000 integer millis (rejects invalid q values)
// - Specificity scoring (`type/subtype` > `type/*` > `*/*`) plus parameter count
// - Accept-Language exact, prefix/base fallback, and wildcard matching
// - Deterministic tie-breaking (q, specificity, param/length, header position, offered index)
// - Vary header helper with case-insensitive deduplication and `*` absorption
// - Fail-closed CRLF rejection on all header and candidate inputs

pub struct MediaRange {
    media_type: str,
    subtype: str,
    q: i64,
    specificity: i64,
    param_count: i64,
    position: i64,
}

pub struct AcceptParseResult {
    ok: bool,
    count: i64,
    error: str,
}

pub struct LanguageRange {
    tag: str,
    q: i64,
    position: i64,
}

pub struct AcceptLanguageParseResult {
    ok: bool,
    count: i64,
    error: str,
}

pub struct NegotiateResult {
    ok: bool,
    matched: bool,
    value: str,
    q: i64,
    specificity: i64,
    error: str,
}

pub struct VaryResult {
    ok: bool,
    value: str,
    error: str,
}

fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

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

// RFC 9110 §5.6.2 token character check (tchar).
fn is_tchar(ch: str) -> bool
    uses []
{
    let c = ascii_code(ch)
    if c >= 48 && c <= 57 { return true }
    if c >= 65 && c <= 90 { return true }
    if c >= 97 && c <= 122 { return true }
    if c == 33 || c == 35 || c == 36 || c == 37 || c == 38 || c == 39 { return true }
    if c == 42 || c == 43 || c == 45 || c == 46 || c == 94 || c == 95 { return true }
    if c == 96 || c == 124 || c == 126 { return true }
    return false
}

fn is_valid_token(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return false
    }
    let mut i = 0
    while i < n {
        if !is_tchar(str_slice(s, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

fn is_valid_lang_tag(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return false
    }
    if str_starts_with(s, "-") || str_ends_with(s, "-") {
        return false
    }
    let mut prev_dash = false
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        let c = ascii_code(ch)
        let is_alnum = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
        if is_alnum {
            prev_dash = false
        } else {
            if str_eq(ch, "-") && !prev_dash {
                prev_dash = true
            } else {
                return false
            }
        }
        i = i + 1
    }
    return true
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

// Parses an RFC 9110 §12.4.2 quality value into integer millis (0..1000).
// Returns -1 for any invalid input.
// Grammar: ( "0" [ "." 0*3DIGIT ] ) / ( "1" [ "." 0*3("0") ] )
pub fn parse_qvalue(raw: str) -> i64
    uses []
{
    let n = str_len(raw)
    if n == 0 || n > 5 {
        return -1
    }
    let first = str_slice(raw, 0, 1)
    if str_eq(first, "0") {
        if n == 1 {
            return 0
        }
        if !str_eq(str_slice(raw, 1, 2), ".") {
            return -1
        }
        let mut val = 0
        let mut scale = 100
        let mut i = 2
        while i < n {
            let d = digit_val(str_slice(raw, i, i + 1))
            if d < 0 {
                return -1
            }
            val = val + (d * scale)
            scale = scale / 10
            i = i + 1
        }
        return val
    }
    if str_eq(first, "1") {
        if n == 1 {
            return 1000
        }
        if !str_eq(str_slice(raw, 1, 2), ".") {
            return -1
        }
        let mut i = 2
        while i < n {
            if !str_eq(str_slice(raw, i, i + 1), "0") {
                return -1
            }
            i = i + 1
        }
        return 1000
    }
    return -1
}

fn accept_err(err: str) -> AcceptParseResult
    uses []
{
    return AcceptParseResult {
        ok: false,
        count: 0,
        error: err,
    }
}

fn lang_err(err: str) -> AcceptLanguageParseResult
    uses []
{
    return AcceptLanguageParseResult {
        ok: false,
        count: 0,
        error: err,
    }
}

fn neg_err(err: str) -> NegotiateResult
    uses []
{
    return NegotiateResult {
        ok: false,
        matched: false,
        value: "",
        q: 0,
        specificity: 0,
        error: err,
    }
}

fn neg_none() -> NegotiateResult
    uses []
{
    return NegotiateResult {
        ok: true,
        matched: false,
        value: "",
        q: 0,
        specificity: 0,
        error: "",
    }
}

fn vary_err(err: str) -> VaryResult
    uses []
{
    return VaryResult {
        ok: false,
        value: "",
        error: err,
    }
}

// Parses an RFC 9110 `Accept` header value into structured media ranges.
pub fn parse_accept(header: str) -> AcceptParseResult
    uses []
{
    if has_crlf(header) {
        return accept_err("crlf_injection")
    }
    let mut ranges: vec[MediaRange] = []
    let trimmed = str_trim(header)
    if str_len(trimmed) == 0 {
        return AcceptParseResult {
            ok: true,
            count: 0,
            error: "",
        }
    }
    let entries = str_split(trimmed, ",")
    let mut pos = 0
    let mut i = 0
    while i < entries.len() {
        let entry = str_trim(entries[i])
        if str_len(entry) > 0 {
            let parts = str_split(entry, ";")
            let media_part = str_trim(parts[0])
            let slash_idx = find_char(media_part, "/")
            if slash_idx <= 0 {
                return accept_err("invalid_media_range")
            }
            let raw_type = str_trim(str_slice(media_part, 0, slash_idx))
            let raw_sub = str_trim(str_slice(media_part, slash_idx + 1, str_len(media_part)))
            if find_char(raw_sub, "/") >= 0 {
                return accept_err("invalid_media_range")
            }
            let m_type = to_lower_ascii(raw_type)
            let m_sub = to_lower_ascii(raw_sub)
            if !is_valid_token(m_type) || !is_valid_token(m_sub) {
                return accept_err("invalid_media_range")
            }
            if str_eq(m_type, "*") && !str_eq(m_sub, "*") {
                return accept_err("invalid_media_range")
            }
            let mut spec = 3
            if str_eq(m_type, "*") && str_eq(m_sub, "*") {
                spec = 1
            } else {
                if str_eq(m_sub, "*") {
                    spec = 2
                }
            }
            let mut q = 1000
            let mut seen_q = false
            let mut param_count = 0
            let mut p = 1
            while p < parts.len() {
                let param = str_trim(parts[p])
                if str_len(param) > 0 {
                    let eq_idx = find_char(param, "=")
                    if eq_idx <= 0 {
                        return accept_err("invalid_param")
                    }
                    let pk = to_lower_ascii(str_trim(str_slice(param, 0, eq_idx)))
                    let pv = str_trim(str_slice(param, eq_idx + 1, str_len(param)))
                    if !is_valid_token(pk) || str_len(pv) == 0 {
                        return accept_err("invalid_param")
                    }
                    if str_eq(pk, "q") {
                        if seen_q {
                            return accept_err("duplicate_q")
                        }
                        let parsed_q = parse_qvalue(pv)
                        if parsed_q < 0 {
                            return accept_err("invalid_q")
                        }
                        q = parsed_q
                        seen_q = true
                    } else {
                        if !seen_q {
                            param_count = param_count + 1
                        }
                    }
                }
                p = p + 1
            }
            ranges.push(MediaRange {
                media_type: m_type,
                subtype: m_sub,
                q: q,
                specificity: spec,
                param_count: param_count,
                position: pos,
            })
            pos = pos + 1
        }
        i = i + 1
    }
    return AcceptParseResult {
        ok: true,
        count: ranges.len(),
        error: "",
    }
}

// Parses an RFC 9110 `Accept` header into `vec[MediaRange]`.
// Returns an empty vector on validation failure; use `parse_accept` to inspect errors.
pub fn parse_accept_ranges(header: str) -> vec[MediaRange]
    uses []
{
    let mut ranges: vec[MediaRange] = []
    let check = parse_accept(header)
    if !check.ok {
        return ranges
    }
    let trimmed = str_trim(header)
    if str_len(trimmed) == 0 {
        return ranges
    }
    let entries = str_split(trimmed, ",")
    let mut pos = 0
    let mut i = 0
    while i < entries.len() {
        let entry = str_trim(entries[i])
        if str_len(entry) > 0 {
            let parts = str_split(entry, ";")
            let media_part = str_trim(parts[0])
            let slash_idx = find_char(media_part, "/")
            let m_type = to_lower_ascii(str_trim(str_slice(media_part, 0, slash_idx)))
            let m_sub = to_lower_ascii(str_trim(str_slice(media_part, slash_idx + 1, str_len(media_part))))
            let mut spec = 3
            if str_eq(m_type, "*") && str_eq(m_sub, "*") {
                spec = 1
            } else {
                if str_eq(m_sub, "*") {
                    spec = 2
                }
            }
            let mut q = 1000
            let mut seen_q = false
            let mut param_count = 0
            let mut p = 1
            while p < parts.len() {
                let param = str_trim(parts[p])
                if str_len(param) > 0 {
                    let eq_idx = find_char(param, "=")
                    let pk = to_lower_ascii(str_trim(str_slice(param, 0, eq_idx)))
                    let pv = str_trim(str_slice(param, eq_idx + 1, str_len(param)))
                    if str_eq(pk, "q") {
                        q = parse_qvalue(pv)
                        seen_q = true
                    } else {
                        if !seen_q {
                            param_count = param_count + 1
                        }
                    }
                }
                p = p + 1
            }
            ranges.push(MediaRange {
                media_type: m_type,
                subtype: m_sub,
                q: q,
                specificity: spec,
                param_count: param_count,
                position: pos,
            })
            pos = pos + 1
        }
        i = i + 1
    }
    return ranges
}

fn media_range_matches(r: MediaRange, o_type: str, o_sub: str) -> bool
    uses []
{
    if r.specificity == 3 {
        return str_eq(r.media_type, o_type) && str_eq(r.subtype, o_sub)
    }
    if r.specificity == 2 {
        return str_eq(r.media_type, o_type)
    }
    return true
}

// Negotiates the best offered media type against an RFC 9110 `Accept` header.
// Tie-breaking: highest q, highest specificity, highest param_count,
// earliest header position, earliest offered index.
pub fn negotiate_media(accept_header: str, offered: vec[str]) -> NegotiateResult
    uses []
{
    if has_crlf(accept_header) {
        return neg_err("crlf_injection")
    }
    let mut j = 0
    while j < offered.len() {
        if has_crlf(offered[j]) {
            return neg_err("crlf_injection")
        }
        j = j + 1
    }
    if offered.len() == 0 {
        return neg_none()
    }
    let parsed = parse_accept(accept_header)
    if !parsed.ok {
        return neg_err(parsed.error)
    }
    if parsed.count == 0 && str_len(str_trim(accept_header)) == 0 {
        return NegotiateResult {
            ok: true,
            matched: true,
            value: offered[0],
            q: 1000,
            specificity: 1,
            error: "",
        }
    }
    let ranges = parse_accept_ranges(accept_header)
    let mut best_found = false
    let mut best_val = ""
    let mut best_q = -1
    let mut best_spec = -1
    let mut best_params = -1
    let mut best_pos = 1000000
    let mut i = 0
    while i < offered.len() {
        let raw_o = str_trim(offered[i])
        let slash_idx = find_char(raw_o, "/")
        if slash_idx <= 0 {
            return neg_err("invalid_offered")
        }
        let o_type = to_lower_ascii(str_trim(str_slice(raw_o, 0, slash_idx)))
        let o_sub = to_lower_ascii(str_trim(str_slice(raw_o, slash_idx + 1, str_len(raw_o))))
        if find_char(o_sub, "/") >= 0 || !is_valid_token(o_type) || !is_valid_token(o_sub) {
            return neg_err("invalid_offered")
        }
        if str_eq(o_type, "*") || str_eq(o_sub, "*") {
            return neg_err("invalid_offered")
        }
        // Find most specific governing range for this offered media type.
        let mut r_matched = false
        let mut r_q = -1
        let mut r_spec = -1
        let mut r_params = -1
        let mut r_pos = 1000000
        let mut k = 0
        while k < ranges.len() {
            let r = ranges[k]
            if media_range_matches(r, o_type, o_sub) {
                let mut better_range = false
                if !r_matched {
                    better_range = true
                } else {
                    if r.specificity > r_spec {
                        better_range = true
                    } else {
                        if r.specificity == r_spec && r.param_count > r_params {
                            better_range = true
                        } else {
                            if r.specificity == r_spec && r.param_count == r_params && r.q > r_q {
                                better_range = true
                            } else {
                                if r.specificity == r_spec && r.param_count == r_params && r.q == r_q && r.position < r_pos {
                                    better_range = true
                                }
                            }
                        }
                    }
                }
                if better_range {
                    r_matched = true
                    r_q = r.q
                    r_spec = r.specificity
                    r_params = r.param_count
                    r_pos = r.position
                }
            }
            k = k + 1
        }
        if r_matched && r_q > 0 {
            let mut better_offer = false
            if !best_found {
                better_offer = true
            } else {
                if r_q > best_q {
                    better_offer = true
                } else {
                    if r_q == best_q && r_spec > best_spec {
                        better_offer = true
                    } else {
                        if r_q == best_q && r_spec == best_spec && r_params > best_params {
                            better_offer = true
                        } else {
                            if r_q == best_q && r_spec == best_spec && r_params == best_params && r_pos < best_pos {
                                better_offer = true
                            }
                        }
                    }
                }
            }
            if better_offer {
                best_found = true
                best_val = offered[i]
                best_q = r_q
                best_spec = r_spec
                best_params = r_params
                best_pos = r_pos
            }
        }
        i = i + 1
    }
    if !best_found {
        return neg_none()
    }
    return NegotiateResult {
        ok: true,
        matched: true,
        value: best_val,
        q: best_q,
        specificity: best_spec,
        error: "",
    }
}

// Parses an RFC 9110 `Accept-Language` header value into structured ranges.
pub fn parse_accept_language(header: str) -> AcceptLanguageParseResult
    uses []
{
    if has_crlf(header) {
        return lang_err("crlf_injection")
    }
    let mut ranges: vec[LanguageRange] = []
    let trimmed = str_trim(header)
    if str_len(trimmed) == 0 {
        return AcceptLanguageParseResult {
            ok: true,
            count: 0,
            error: "",
        }
    }
    let entries = str_split(trimmed, ",")
    let mut pos = 0
    let mut i = 0
    while i < entries.len() {
        let entry = str_trim(entries[i])
        if str_len(entry) > 0 {
            let parts = str_split(entry, ";")
            let tag = to_lower_ascii(str_trim(parts[0]))
            if !str_eq(tag, "*") && !is_valid_lang_tag(tag) {
                return lang_err("invalid_language_tag")
            }
            let mut q = 1000
            let mut seen_q = false
            let mut p = 1
            while p < parts.len() {
                let param = str_trim(parts[p])
                if str_len(param) > 0 {
                    let eq_idx = find_char(param, "=")
                    if eq_idx <= 0 {
                        return lang_err("invalid_param")
                    }
                    let pk = to_lower_ascii(str_trim(str_slice(param, 0, eq_idx)))
                    let pv = str_trim(str_slice(param, eq_idx + 1, str_len(param)))
                    if !str_eq(pk, "q") {
                        return lang_err("invalid_param")
                    }
                    if seen_q {
                        return lang_err("duplicate_q")
                    }
                    let parsed_q = parse_qvalue(pv)
                    if parsed_q < 0 {
                        return lang_err("invalid_q")
                    }
                    q = parsed_q
                    seen_q = true
                }
                p = p + 1
            }
            ranges.push(LanguageRange {
                tag: tag,
                q: q,
                position: pos,
            })
            pos = pos + 1
        }
        i = i + 1
    }
    return AcceptLanguageParseResult {
        ok: true,
        count: ranges.len(),
        error: "",
    }
}

// Parses an RFC 9110 `Accept-Language` header into `vec[LanguageRange]`.
// Returns an empty vector on validation failure; use `parse_accept_language` to inspect errors.
pub fn parse_accept_language_ranges(header: str) -> vec[LanguageRange]
    uses []
{
    let mut ranges: vec[LanguageRange] = []
    let check = parse_accept_language(header)
    if !check.ok {
        return ranges
    }
    let trimmed = str_trim(header)
    if str_len(trimmed) == 0 {
        return ranges
    }
    let entries = str_split(trimmed, ",")
    let mut pos = 0
    let mut i = 0
    while i < entries.len() {
        let entry = str_trim(entries[i])
        if str_len(entry) > 0 {
            let parts = str_split(entry, ";")
            let tag = to_lower_ascii(str_trim(parts[0]))
            let mut q = 1000
            let mut p = 1
            while p < parts.len() {
                let param = str_trim(parts[p])
                if str_len(param) > 0 {
                    let eq_idx = find_char(param, "=")
                    let pk = to_lower_ascii(str_trim(str_slice(param, 0, eq_idx)))
                    let pv = str_trim(str_slice(param, eq_idx + 1, str_len(param)))
                    if str_eq(pk, "q") {
                        q = parse_qvalue(pv)
                    }
                }
                p = p + 1
            }
            ranges.push(LanguageRange {
                tag: tag,
                q: q,
                position: pos,
            })
            pos = pos + 1
        }
        i = i + 1
    }
    return ranges
}

// Returns match specificity for a language range vs an offered language tag:
// 4 = exact match, 3 = range is prefix of offered (`en` matches `en-US`),
// 2 = offered is prefix of range (`en-US` matches `en`), 1 = `*`, 0 = no match.
fn lang_match_specificity(range_tag: str, offered_tag: str) -> i64
    uses []
{
    if str_eq(range_tag, offered_tag) {
        return 4
    }
    if str_eq(range_tag, "*") {
        return 1
    }
    let range_prefix = str_concat(range_tag, "-")
    if str_starts_with(offered_tag, range_prefix) {
        return 3
    }
    let offered_prefix = str_concat(offered_tag, "-")
    if str_starts_with(range_tag, offered_prefix) {
        return 2
    }
    return 0
}

// Negotiates the best offered language tag against an RFC 9110 `Accept-Language` header.
// Tie-breaking: highest q, highest specificity (exact > prefix > base > `*`),
// longest range tag, earliest header position, earliest offered index.
pub fn negotiate_language(header: str, offered: vec[str]) -> NegotiateResult
    uses []
{
    if has_crlf(header) {
        return neg_err("crlf_injection")
    }
    let mut j = 0
    while j < offered.len() {
        if has_crlf(offered[j]) {
            return neg_err("crlf_injection")
        }
        j = j + 1
    }
    if offered.len() == 0 {
        return neg_none()
    }
    let parsed = parse_accept_language(header)
    if !parsed.ok {
        return neg_err(parsed.error)
    }
    if parsed.count == 0 && str_len(str_trim(header)) == 0 {
        return NegotiateResult {
            ok: true,
            matched: true,
            value: offered[0],
            q: 1000,
            specificity: 1,
            error: "",
        }
    }
    let ranges = parse_accept_language_ranges(header)
    let mut best_found = false
    let mut best_val = ""
    let mut best_q = -1
    let mut best_spec = -1
    let mut best_len = -1
    let mut best_pos = 1000000
    let mut i = 0
    while i < offered.len() {
        let o_tag = to_lower_ascii(str_trim(offered[i]))
        if !is_valid_lang_tag(o_tag) {
            return neg_err("invalid_offered")
        }
        let mut r_matched = false
        let mut r_q = -1
        let mut r_spec = -1
        let mut r_len = -1
        let mut r_pos = 1000000
        let mut k = 0
        while k < ranges.len() {
            let r = ranges[k]
            let sp = lang_match_specificity(r.tag, o_tag)
            if sp > 0 {
                let tlen = str_len(r.tag)
                let mut better_range = false
                if !r_matched {
                    better_range = true
                } else {
                    if sp > r_spec {
                        better_range = true
                    } else {
                        if sp == r_spec && tlen > r_len {
                            better_range = true
                        } else {
                            if sp == r_spec && tlen == r_len && r.q > r_q {
                                better_range = true
                            } else {
                                if sp == r_spec && tlen == r_len && r.q == r_q && r.position < r_pos {
                                    better_range = true
                                }
                            }
                        }
                    }
                }
                if better_range {
                    r_matched = true
                    r_q = r.q
                    r_spec = sp
                    r_len = tlen
                    r_pos = r.position
                }
            }
            k = k + 1
        }
        if r_matched && r_q > 0 {
            let mut better_offer = false
            if !best_found {
                better_offer = true
            } else {
                if r_q > best_q {
                    better_offer = true
                } else {
                    if r_q == best_q && r_spec > best_spec {
                        better_offer = true
                    } else {
                        if r_q == best_q && r_spec == best_spec && r_len > best_len {
                            better_offer = true
                        } else {
                            if r_q == best_q && r_spec == best_spec && r_len == best_len && r_pos < best_pos {
                                better_offer = true
                            }
                        }
                    }
                }
            }
            if better_offer {
                best_found = true
                best_val = offered[i]
                best_q = r_q
                best_spec = r_spec
                best_len = r_len
                best_pos = r_pos
            }
        }
        i = i + 1
    }
    if !best_found {
        return neg_none()
    }
    return NegotiateResult {
        ok: true,
        matched: true,
        value: best_val,
        q: best_q,
        specificity: best_spec,
        error: "",
    }
}

fn contains_ci(items: vec[str], needle: str) -> bool
    uses []
{
    let nlow = to_lower_ascii(needle)
    let mut i = 0
    while i < items.len() {
        if str_eq(to_lower_ascii(items[i]), nlow) {
            return true
        }
        i = i + 1
    }
    return false
}

// Merges additional header field names into an existing `Vary` header value.
// Deduplicates case-insensitively, preserves first-seen casing, absorbs `*`,
// and rejects CRLF or invalid HTTP token names.
pub fn vary_merge(existing: str, additions: vec[str]) -> VaryResult
    uses []
{
    if has_crlf(existing) {
        return vary_err("crlf_injection")
    }
    let mut out: vec[str] = []
    let ex_trim = str_trim(existing)
    if str_len(ex_trim) > 0 {
        let parts = str_split(ex_trim, ",")
        let mut i = 0
        while i < parts.len() {
            let tok = str_trim(parts[i])
            if str_len(tok) > 0 {
                if !is_valid_token(tok) {
                    return vary_err("invalid_vary_token")
                }
                if str_eq(tok, "*") {
                    return VaryResult { ok: true, value: "*", error: "" }
                }
                if !contains_ci(out, tok) {
                    out.push(tok)
                }
            }
            i = i + 1
        }
    }
    let mut j = 0
    while j < additions.len() {
        let raw_add = additions[j]
        if has_crlf(raw_add) {
            return vary_err("crlf_injection")
        }
        let tok = str_trim(raw_add)
        if str_len(tok) > 0 {
            if !is_valid_token(tok) {
                return vary_err("invalid_vary_token")
            }
            if str_eq(tok, "*") {
                return VaryResult { ok: true, value: "*", error: "" }
            }
            if !contains_ci(out, tok) {
                out.push(tok)
            }
        }
        j = j + 1
    }
    let mut joined = ""
    let mut k = 0
    while k < out.len() {
        if k > 0 {
            joined = str_concat(joined, ", ")
        }
        joined = str_concat(joined, out[k])
        k = k + 1
    }
    return VaryResult {
        ok: true,
        value: joined,
        error: "",
    }
}

// Adds a single header field name to an existing `Vary` header value.
pub fn vary_add(existing: str, header_name: str) -> VaryResult
    uses []
{
    let mut additions: vec[str] = []
    additions.push(header_name)
    return vary_merge(existing, additions)
}
