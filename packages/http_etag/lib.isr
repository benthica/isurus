mod http_etag

// RFC 9110 ETag, If-None-Match, and If-Match conditional request evaluator.
// Zero-capability (`allow = []`) pure package with strict entity-tag validation,
// weak vs strong comparison semantics, quoted-comma list parsing, and CRLF
// injection guards.

pub struct ETag {
    weak: bool,
    opaque: str,
}

pub struct Header {
    name: str,
    value: str,
}

pub struct EtagParseResult {
    ok: bool,
    etag: ETag,
    err: str,
}

pub struct BuildResult {
    ok: bool,
    value: str,
    err: str,
}

pub struct ListResult {
    ok: bool,
    is_wildcard: bool,
    count: i64,
    err: str,
}

pub struct EvalResult {
    ok: bool,
    status: i64,
    matched: bool,
    err: str,
}

fn empty_etag() -> ETag
    uses []
{
    return ETag { weak: false, opaque: "" }
}

fn parse_ok(tag: ETag) -> EtagParseResult
    uses []
{
    return EtagParseResult { ok: true, etag: tag, err: "" }
}

fn parse_err(code: str) -> EtagParseResult
    uses []
{
    return EtagParseResult { ok: false, etag: empty_etag(), err: code }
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

fn list_err(code: str) -> ListResult
    uses []
{
    return ListResult { ok: false, is_wildcard: false, count: 0, err: code }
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

fn starts_with(s: str, prefix: str) -> bool
    uses []
{
    let n = str_len(s)
    let p = str_len(prefix)
    if p > n {
        return false
    }
    return str_eq(str_slice(s, 0, p), prefix)
}

fn ends_with(s: str, suffix: str) -> bool
    uses []
{
    let n = str_len(s)
    let p = str_len(suffix)
    if p > n {
        return false
    }
    return str_eq(str_slice(s, n - p, n), suffix)
}

// RFC 9110 §8.8.3: etagc = %x21 / %x23-7E (VCHAR except double quotes).
// Rejects CR, LF, double quotes, spaces, tabs, and control characters.
fn is_etagc(ch: str) -> bool
    uses []
{
    let allowed = "!#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"
    return str_len(ch) == 1 && str_contains(allowed, ch)
}

// Returns true if every character in `opaque` is a valid RFC 9110 `etagc`.
// An empty string is valid (e.g. `""` or `W/""`).
pub fn is_valid_opaque_tag(opaque: str) -> bool
    uses []
{
    if has_crlf(opaque) {
        return false
    }
    let n = str_len(opaque)
    let mut i = 0
    while i < n {
        if !is_etagc(str_slice(opaque, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

// ── ETag parsing & formatting ─────────────────────────────────────────────────

// Parses a single RFC 9110 entity-tag (`"..."` or case-sensitive `W/"..."`).
// Rejects surrounding unquoted junk, lowercase `w/`, CRLF, quotes inside the
// opaque tag, and whitespace/control characters.
pub fn parse_etag(raw: str) -> EtagParseResult
    uses []
{
    if has_crlf(raw) {
        return parse_err("crlf_injection")
    }
    let n = str_len(raw)
    if n < 2 {
        return parse_err("invalid_etag")
    }

    let mut weak = false
    let mut start = 0
    if starts_with(raw, "W/") {
        weak = true
        start = 2
    }

    if n - start < 2 {
        return parse_err("invalid_etag")
    }

    let quoted = str_slice(raw, start, n)
    if !starts_with(quoted, "\"") || !ends_with(quoted, "\"") {
        return parse_err("invalid_etag")
    }

    let qlen = str_len(quoted)
    let opaque = str_slice(quoted, 1, qlen - 1)
    if !is_valid_opaque_tag(opaque) {
        return parse_err("invalid_opaque_tag")
    }

    return parse_ok(ETag { weak: weak, opaque: opaque })
}

// Returns true if `raw` is a valid RFC 9110 entity-tag.
pub fn is_valid_etag(raw: str) -> bool
    uses []
{
    let res = parse_etag(raw)
    return res.ok
}

// Formats an `ETag` as `"..."` (strong) or `W/"..."` (weak) after validating `opaque`.
pub fn format_etag(tag: ETag) -> BuildResult
    uses []
{
    if !is_valid_opaque_tag(tag.opaque) {
        return build_err("invalid_opaque_tag")
    }
    let quoted = str_concat(str_concat("\"", tag.opaque), "\"")
    if tag.weak {
        return build_ok(str_concat("W/", quoted))
    }
    return build_ok(quoted)
}

// Formats a strong entity-tag (`"..."`).
pub fn format_strong_etag(opaque: str) -> BuildResult
    uses []
{
    return format_etag(ETag { weak: false, opaque: opaque })
}

// Formats a weak entity-tag (`W/"..."`).
pub fn format_weak_etag(opaque: str) -> BuildResult
    uses []
{
    return format_etag(ETag { weak: true, opaque: opaque })
}

// Builds an `ETag` HTTP header if `tag` is valid.
pub fn etag_header(tag: ETag) -> opt[Header]
    uses []
{
    let res = format_etag(tag)
    if !res.ok {
        return None
    }
    return Some(Header { name: "ETag", value: res.value })
}

// Formats a `Header` as `Name: Value`.
pub fn format_header_line(h: Header) -> str
    uses []
{
    return str_concat(str_concat(h.name, ": "), h.value)
}

// ── RFC 9110 §8.8.3.2 comparison ──────────────────────────────────────────────

// Strong comparison: both tags must be strong (not weak) and have identical opaque-tags.
pub fn etag_strong_eq(a: ETag, b: ETag) -> bool
    uses []
{
    if a.weak || b.weak {
        return false
    }
    return str_eq(a.opaque, b.opaque)
}

// Weak comparison: opaque-tags must match regardless of the weak indicator.
pub fn etag_weak_eq(a: ETag, b: ETag) -> bool
    uses []
{
    return str_eq(a.opaque, b.opaque)
}

// Parses two raw entity-tags and performs RFC 9110 strong comparison.
// Returns false if either tag is malformed.
pub fn strong_match(a_raw: str, b_raw: str) -> bool
    uses []
{
    let a = parse_etag(a_raw)
    let b = parse_etag(b_raw)
    if !a.ok || !b.ok {
        return false
    }
    return etag_strong_eq(a.etag, b.etag)
}

// Parses two raw entity-tags and performs RFC 9110 weak comparison.
// Returns false if either tag is malformed.
pub fn weak_match(a_raw: str, b_raw: str) -> bool
    uses []
{
    let a = parse_etag(a_raw)
    let b = parse_etag(b_raw)
    if !a.ok || !b.ok {
        return false
    }
    return etag_weak_eq(a.etag, b.etag)
}

// ── Conditional header list parsing ───────────────────────────────────────────

// Validates an `If-None-Match` or `If-Match` header value:
// - Empty string returns `ok: true`, `is_wildcard: false`, `count: 0` (header absent).
// - `"*"` returns `ok: true`, `is_wildcard: true`, `count: 0`.
// - Comma-separated entity-tags are split outside double quotes so tags like `"a,b"`
//   remain intact.
// - Rejects CR/LF injection, unclosed quotes, `"*"` mixed with tags, empty non-empty
//   comma-only lists, and malformed tags.
pub fn validate_etag_list(header_value: str) -> ListResult
    uses []
{
    if has_crlf(header_value) {
        return list_err("crlf_injection")
    }
    let trimmed = str_trim(header_value)
    if str_len(trimmed) == 0 {
        return ListResult { ok: true, is_wildcard: false, count: 0, err: "" }
    }
    if str_eq(trimmed, "*") {
        return ListResult { ok: true, is_wildcard: true, count: 0, err: "" }
    }

    let n = str_len(trimmed)
    let mut in_quotes = false
    let mut start = 0
    let mut count = 0
    let mut i = 0
    while i <= n {
        let at_end = i == n
        let mut is_sep = at_end
        if !at_end {
            let ch = str_slice(trimmed, i, i + 1)
            if str_eq(ch, "\"") {
                in_quotes = !in_quotes
            } else if str_eq(ch, ",") && !in_quotes {
                is_sep = true
            }
        }
        if is_sep {
            if at_end && in_quotes {
                return list_err("unclosed_quote")
            }
            let segment = str_trim(str_slice(trimmed, start, i))
            if str_len(segment) > 0 {
                if str_eq(segment, "*") {
                    return list_err("wildcard_in_list")
                }
                let parsed = parse_etag(segment)
                if !parsed.ok {
                    return list_err(parsed.err)
                }
                count = count + 1
            }
            start = i + 1
        }
        i = i + 1
    }

    if in_quotes {
        return list_err("unclosed_quote")
    }
    if count == 0 {
        return list_err("empty_etag_list")
    }
    return ListResult { ok: true, is_wildcard: false, count: count, err: "" }
}

// Parses a comma-separated `If-None-Match` or `If-Match` header value into `ETag` entries.
// Fails closed (returns empty vec) on CR/LF, wildcard `"*"`, unclosed quotes, or any
// malformed element.
pub fn parse_etag_list(header_value: str) -> vec[ETag]
    uses []
{
    let mut tags: vec[ETag] = []
    let check = validate_etag_list(header_value)
    if !check.ok || check.is_wildcard || check.count == 0 {
        return tags
    }

    let trimmed = str_trim(header_value)
    let n = str_len(trimmed)
    let mut in_quotes = false
    let mut start = 0
    let mut i = 0
    while i <= n {
        let at_end = i == n
        let mut is_sep = at_end
        if !at_end {
            let ch = str_slice(trimmed, i, i + 1)
            if str_eq(ch, "\"") {
                in_quotes = !in_quotes
            } else if str_eq(ch, ",") && !in_quotes {
                is_sep = true
            }
        }
        if is_sep {
            let segment = str_trim(str_slice(trimmed, start, i))
            if str_len(segment) > 0 {
                let parsed = parse_etag(segment)
                if parsed.ok {
                    tags.push(parsed.etag)
                }
            }
            start = i + 1
        }
        i = i + 1
    }
    return tags
}

// ── Conditional request evaluators (RFC 9110 §13.1.1 & §13.1.2) ───────────────

// Evaluates `If-None-Match` using RFC 9110 weak comparison.
// - Empty header: `ok: true, status: 200, matched: false`
// - Match (including `*`): `ok: true, status: 304, matched: true`
// - No match: `ok: true, status: 200, matched: false`
// - Malformed/CRLF header or ETag: `ok: false, status: 400, matched: false`
pub fn eval_if_none_match(header_value: str, current_etag: str) -> EvalResult
    uses []
{
    if has_crlf(header_value) {
        return eval_err("crlf_injection")
    }
    if str_len(str_trim(header_value)) == 0 {
        return eval_ok(200, false)
    }

    let cur = parse_etag(current_etag)
    if !cur.ok {
        return eval_err(cur.err)
    }

    let check = validate_etag_list(header_value)
    if !check.ok {
        return eval_err(check.err)
    }
    if check.is_wildcard {
        return eval_ok(304, true)
    }

    let tags = parse_etag_list(header_value)
    let count = tags.len()
    let mut i = 0
    while i < count {
        if etag_weak_eq(tags[i], cur.etag) {
            return eval_ok(304, true)
        }
        i = i + 1
    }
    return eval_ok(200, false)
}

// Evaluates `If-None-Match` with HTTP method awareness (RFC 9110 §13.1.2):
// returns `304` on match for `GET`/`HEAD`, and `412` on match for other methods.
pub fn eval_if_none_match_method(method: str, header_value: str, current_etag: str) -> EvalResult
    uses []
{
    let res = eval_if_none_match(header_value, current_etag)
    if !res.ok || !res.matched {
        return res
    }
    if str_eq(method, "GET") || str_eq(method, "HEAD") {
        return eval_ok(304, true)
    }
    return eval_ok(412, true)
}

// Evaluates `If-Match` using RFC 9110 strong comparison.
// - Empty header: `ok: true, status: 200, matched: false`
// - Match (including `*`): `ok: true, status: 200, matched: true`
// - No match (including weak tag mismatch): `ok: true, status: 412, matched: false`
// - Malformed/CRLF header or ETag: `ok: false, status: 400, matched: false`
pub fn eval_if_match(header_value: str, current_etag: str) -> EvalResult
    uses []
{
    if has_crlf(header_value) {
        return eval_err("crlf_injection")
    }
    if str_len(str_trim(header_value)) == 0 {
        return eval_ok(200, false)
    }

    let cur = parse_etag(current_etag)
    if !cur.ok {
        return eval_err(cur.err)
    }

    let check = validate_etag_list(header_value)
    if !check.ok {
        return eval_err(check.err)
    }
    if check.is_wildcard {
        return eval_ok(200, true)
    }

    let tags = parse_etag_list(header_value)
    let count = tags.len()
    let mut i = 0
    while i < count {
        if etag_strong_eq(tags[i], cur.etag) {
            return eval_ok(200, true)
        }
        i = i + 1
    }
    return eval_ok(412, false)
}
