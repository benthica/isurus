mod http_range

// RFC 9110 Range byte-range header parser and Content-Range header builder.
// Zero-capability (`allow = []`) pure package with overflow-safe parsing and
// bounds resolution, strict `bytes` unit enforcement, multi-range cap, and
// CRLF injection guards.

fn i64_max() -> i64
    uses []
{
    return 9223372036854775807
}

pub fn default_max_ranges() -> i64
    uses []
    post(r) => r > 0
{
    return 16
}

pub fn status_partial_content() -> i64
    uses []
{
    return 206
}

pub fn status_range_not_satisfiable() -> i64
    uses []
{
    return 416
}

// ── Character & injection guards ──────────────────────────────────────────────

pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

fn is_ows(ch: str) -> bool
    uses []
{
    return str_eq(ch, " ") || str_eq(ch, "\t")
}

fn is_ascii_digit(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("0123456789", ch)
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

fn is_bytes_unit(unit: str) -> bool
    uses []
{
    if str_len(unit) != 5 {
        return false
    }
    let c0 = str_slice(unit, 0, 1)
    let c1 = str_slice(unit, 1, 2)
    let c2 = str_slice(unit, 2, 3)
    let c3 = str_slice(unit, 3, 4)
    let c4 = str_slice(unit, 4, 5)
    let ok0 = str_eq(c0, "b") || str_eq(c0, "B")
    let ok1 = str_eq(c1, "y") || str_eq(c1, "Y")
    let ok2 = str_eq(c2, "t") || str_eq(c2, "T")
    let ok3 = str_eq(c3, "e") || str_eq(c3, "E")
    let ok4 = str_eq(c4, "s") || str_eq(c4, "S")
    return ok0 && ok1 && ok2 && ok3 && ok4
}

fn find_char(s: str, target: str) -> i64
    uses []
{
    let n = str_len(s)
    let mut i: i64 = 0
    while i < n {
        if str_eq(str_slice(s, i, i + 1), target) {
            return i
        }
        i = i + 1
    }
    return -1
}

// ── Overflow-safe decimal integer parser ──────────────────────────────────────

struct U63ParseResult {
    ok: bool,
    value: i64,
    err: str,
}

fn parse_nonneg_i64(s: str) -> U63ParseResult
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return U63ParseResult { ok: false, value: 0, err: "empty_number" }
    }
    let mut acc: i64 = 0
    let mut i: i64 = 0
    let max_val = i64_max()
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if !is_ascii_digit(ch) {
            return U63ParseResult { ok: false, value: 0, err: "invalid_digit" }
        }
        let d = digit_value(ch)
        if acc > (max_val - d) / 10 {
            return U63ParseResult { ok: false, value: 0, err: "integer_overflow" }
        }
        acc = acc * 10 + d
        i = i + 1
    }
    return U63ParseResult { ok: true, value: acc, err: "" }
}

// ── Types ─────────────────────────────────────────────────────────────────────

// Parsed RFC 9110 byte-range-spec.
// `kind` is one of: "closed" (start..=end), "open" (start..), "suffix" (last suffix_len bytes).
pub struct ByteRangeSpec {
    kind: str,
    start: i64,
    end: i64,
    suffix_len: i64,
}

pub struct RangeParseResult {
    ok: bool,
    unit: str,
    kind: str,
    start: i64,
    end: i64,
    suffix_len: i64,
    count: i64,
    err: str,
}

pub struct ResolvedRange {
    ok: bool,
    status: i64,
    start: i64,
    end: i64,
    total_len: i64,
    length: i64,
    content_range: str,
    err: str,
}

pub struct ResolveListResult {
    ok: bool,
    status: i64,
    count: i64,
    content_range: str,
    err: str,
}

struct SpecParseResult {
    ok: bool,
    spec: ByteRangeSpec,
    err: str,
}

fn empty_spec() -> ByteRangeSpec
    uses []
{
    return ByteRangeSpec { kind: "", start: 0, end: 0, suffix_len: 0 }
}

fn parse_err(code: str) -> RangeParseResult
    uses []
{
    return RangeParseResult {
        ok: false,
        unit: "",
        kind: "",
        start: 0,
        end: 0,
        suffix_len: 0,
        count: 0,
        err: code,
    }
}

// ── Range-spec parser ─────────────────────────────────────────────────────────

fn parse_range_spec(raw: str) -> SpecParseResult
    uses []
{
    let part = trim_ows(raw)
    if str_len(part) == 0 {
        return SpecParseResult { ok: false, spec: empty_spec(), err: "empty_range_spec" }
    }
    let dash = find_char(part, "-")
    if dash < 0 {
        return SpecParseResult { ok: false, spec: empty_spec(), err: "missing_dash" }
    }
    let left = str_slice(part, 0, dash)
    let right = str_slice(part, dash + 1, str_len(part))
    if find_char(right, "-") >= 0 {
        return SpecParseResult { ok: false, spec: empty_spec(), err: "invalid_range_syntax" }
    }
    let left_len = str_len(left)
    let right_len = str_len(right)
    if left_len == 0 && right_len == 0 {
        return SpecParseResult { ok: false, spec: empty_spec(), err: "empty_range_bounds" }
    }
    // Suffix range: -<suffix_len>
    if left_len == 0 {
        let s = parse_nonneg_i64(right)
        if !s.ok {
            return SpecParseResult { ok: false, spec: empty_spec(), err: s.err }
        }
        return SpecParseResult {
            ok: true,
            spec: ByteRangeSpec { kind: "suffix", start: 0, end: 0, suffix_len: s.value },
            err: "",
        }
    }
    let start_res = parse_nonneg_i64(left)
    if !start_res.ok {
        return SpecParseResult { ok: false, spec: empty_spec(), err: start_res.err }
    }
    // Open-ended range: <start>-
    if right_len == 0 {
        return SpecParseResult {
            ok: true,
            spec: ByteRangeSpec { kind: "open", start: start_res.value, end: 0, suffix_len: 0 },
            err: "",
        }
    }
    // Closed range: <start>-<end>
    let end_res = parse_nonneg_i64(right)
    if !end_res.ok {
        return SpecParseResult { ok: false, spec: empty_spec(), err: end_res.err }
    }
    if start_res.value > end_res.value {
        return SpecParseResult { ok: false, spec: empty_spec(), err: "reversed_range" }
    }
    return SpecParseResult {
        ok: true,
        spec: ByteRangeSpec { kind: "closed", start: start_res.value, end: end_res.value, suffix_len: 0 },
        err: "",
    }
}

// ── Top-level Range header parser ─────────────────────────────────────────────

// Parses an RFC 9110 `Range` header value (e.g. "bytes=0-99", "bytes=100-", "bytes=-50").
// Rejects CRLF injection, non-`bytes` units, reversed ranges, malformed specs, integer
// overflow, and multi-range sets exceeding `max_ranges`.
pub fn parse_range(header: str, max_ranges: i64) -> RangeParseResult
    uses []
{
    if max_ranges <= 0 {
        return parse_err("invalid_max_ranges")
    }
    if has_crlf(header) {
        return parse_err("crlf_detected")
    }
    let trimmed = trim_ows(header)
    if str_len(trimmed) == 0 {
        return parse_err("empty_header")
    }
    let eq = find_char(trimmed, "=")
    if eq < 0 {
        return parse_err("missing_equals")
    }
    let unit = trim_ows(str_slice(trimmed, 0, eq))
    if !is_bytes_unit(unit) {
        return parse_err("unsupported_unit")
    }
    let rest = trim_ows(str_slice(trimmed, eq + 1, str_len(trimmed)))
    if str_len(rest) == 0 {
        return parse_err("empty_range_set")
    }

    let mut out: vec[ByteRangeSpec] = []
    let mut count: i64 = 0
    let mut seg_start: i64 = 0
    let n = str_len(rest)
    let mut i: i64 = 0
    while i <= n {
        let is_delim = i == n || str_eq(str_slice(rest, i, i + 1), ",")
        if is_delim {
            count = count + 1
            if count > max_ranges {
                return parse_err("too_many_ranges")
            }
            let part = str_slice(rest, seg_start, i)
            let sp = parse_range_spec(part)
            if !sp.ok {
                return parse_err(sp.err)
            }
            out.push(sp.spec)
            seg_start = i + 1
        }
        i = i + 1
    }
    let first = out[0]
    return RangeParseResult {
        ok: true,
        unit: "bytes",
        kind: first.kind,
        start: first.start,
        end: first.end,
        suffix_len: first.suffix_len,
        count: count,
        err: "",
    }
}

// Parses all byte-range specs in `header` up to `max_ranges`. Returns an empty vec on any error.
pub fn parse_all_ranges(header: str, max_ranges: i64) -> vec[ByteRangeSpec]
    uses []
{
    let empty: vec[ByteRangeSpec] = []
    if max_ranges <= 0 || has_crlf(header) {
        return empty
    }
    let trimmed = trim_ows(header)
    if str_len(trimmed) == 0 {
        return empty
    }
    let eq = find_char(trimmed, "=")
    if eq < 0 {
        return empty
    }
    let unit = trim_ows(str_slice(trimmed, 0, eq))
    if !is_bytes_unit(unit) {
        return empty
    }
    let rest = trim_ows(str_slice(trimmed, eq + 1, str_len(trimmed)))
    if str_len(rest) == 0 {
        return empty
    }

    let mut out: vec[ByteRangeSpec] = []
    let mut count: i64 = 0
    let mut seg_start: i64 = 0
    let n = str_len(rest)
    let mut i: i64 = 0
    while i <= n {
        let is_delim = i == n || str_eq(str_slice(rest, i, i + 1), ",")
        if is_delim {
            count = count + 1
            if count > max_ranges {
                return empty
            }
            let part = str_slice(rest, seg_start, i)
            let sp = parse_range_spec(part)
            if !sp.ok {
                return empty
            }
            out.push(sp.spec)
            seg_start = i + 1
        }
        i = i + 1
    }
    return out
}

pub fn parse_range_default(header: str) -> RangeParseResult
    uses []
{
    return parse_range(header, default_max_ranges())
}

pub fn parse_single_range(header: str) -> RangeParseResult
    uses []
{
    return parse_range(header, 1)
}

// ── Content-Range formatters ──────────────────────────────────────────────────

// Formats RFC 9110 `206 Partial Content` value: `bytes <start>-<end>/<total_len>`.
pub fn format_content_range(start: i64, end: i64, total_len: i64) -> str
    uses []
{
    let a = str_concat("bytes ", i64_to_str(start))
    let b = str_concat(a, "-")
    let c = str_concat(b, i64_to_str(end))
    let d = str_concat(c, "/")
    return str_concat(d, i64_to_str(total_len))
}

// Formats RFC 9110 `416 Range Not Satisfiable` value: `bytes */<total_len>`.
pub fn format_content_range_unsatisfiable(total_len: i64) -> str
    uses []
{
    return str_concat("bytes */", i64_to_str(total_len))
}

// Formats full header line: `Content-Range: bytes <start>-<end>/<total_len>`.
pub fn format_content_range_header(start: i64, end: i64, total_len: i64) -> str
    uses []
{
    return str_concat("Content-Range: ", format_content_range(start, end, total_len))
}

// Formats full header line: `Content-Range: bytes */<total_len>`.
pub fn format_unsatisfiable_header(total_len: i64) -> str
    uses []
{
    return str_concat("Content-Range: ", format_content_range_unsatisfiable(total_len))
}

// ── Bounds resolution against total_len ───────────────────────────────────────

fn unsatisfiable(total_len: i64, err_code: str) -> ResolvedRange
    uses []
{
    return ResolvedRange {
        ok: false,
        status: status_range_not_satisfiable(),
        start: 0,
        end: 0,
        total_len: total_len,
        length: 0,
        content_range: format_content_range_unsatisfiable(total_len),
        err: err_code,
    }
}

fn satisfied(start: i64, end: i64, total_len: i64) -> ResolvedRange
    uses []
{
    // Caller guarantees 0 <= start <= end <= total_len - 1 < i64_max().
    // Computing `(end - start) + 1` avoids overflow even near i64_max().
    let length = (end - start) + 1
    return ResolvedRange {
        ok: true,
        status: status_partial_content(),
        start: start,
        end: end,
        total_len: total_len,
        length: length,
        content_range: format_content_range(start, end, total_len),
        err: "",
    }
}

// Resolves a single `ByteRangeSpec` against `total_len` with overflow-safe bounds math.
// Returns `206 Partial Content` on success or `416 Range Not Satisfiable` otherwise.
pub fn resolve_range_spec(spec: ByteRangeSpec, total_len: i64) -> ResolvedRange
    uses []
{
    if total_len < 0 {
        return ResolvedRange {
            ok: false,
            status: status_range_not_satisfiable(),
            start: 0,
            end: 0,
            total_len: total_len,
            length: 0,
            content_range: "",
            err: "invalid_total_len",
        }
    }
    if total_len == 0 {
        return unsatisfiable(0, "range_not_satisfiable")
    }
    let last_byte = total_len - 1

    if str_eq(spec.kind, "closed") {
        if spec.start < 0 || spec.end < 0 {
            return unsatisfiable(total_len, "negative_bound")
        }
        if spec.start > spec.end {
            return unsatisfiable(total_len, "reversed_range")
        }
        if spec.start >= total_len {
            return unsatisfiable(total_len, "range_not_satisfiable")
        }
        let mut r_end = spec.end
        if r_end > last_byte {
            r_end = last_byte
        }
        return satisfied(spec.start, r_end, total_len)
    }

    if str_eq(spec.kind, "open") {
        if spec.start < 0 {
            return unsatisfiable(total_len, "negative_bound")
        }
        if spec.start >= total_len {
            return unsatisfiable(total_len, "range_not_satisfiable")
        }
        return satisfied(spec.start, last_byte, total_len)
    }

    if str_eq(spec.kind, "suffix") {
        if spec.suffix_len <= 0 {
            return unsatisfiable(total_len, "range_not_satisfiable")
        }
        if spec.suffix_len >= total_len {
            return satisfied(0, last_byte, total_len)
        }
        return satisfied(total_len - spec.suffix_len, last_byte, total_len)
    }

    return unsatisfiable(total_len, "invalid_range_kind")
}

// Parses `header` and resolves the first byte range against `total_len`.
pub fn parse_and_resolve_first(header: str, total_len: i64, max_ranges: i64) -> ResolvedRange
    uses []
{
    let parsed = parse_range(header, max_ranges)
    if !parsed.ok {
        if total_len >= 0 {
            return unsatisfiable(total_len, parsed.err)
        }
        return ResolvedRange {
            ok: false,
            status: status_range_not_satisfiable(),
            start: 0,
            end: 0,
            total_len: total_len,
            length: 0,
            content_range: "",
            err: parsed.err,
        }
    }
    let first = ByteRangeSpec {
        kind: parsed.kind,
        start: parsed.start,
        end: parsed.end,
        suffix_len: parsed.suffix_len,
    }
    return resolve_range_spec(first, total_len)
}

// Parses and returns the byte-range spec at 0-based `index` (validated up to `max_ranges`).
pub fn resolve_range_at(header: str, total_len: i64, max_ranges: i64, index: i64) -> ResolvedRange
    uses []
{
    if total_len < 0 {
        return ResolvedRange {
            ok: false,
            status: status_range_not_satisfiable(),
            start: 0,
            end: 0,
            total_len: total_len,
            length: 0,
            content_range: "",
            err: "invalid_total_len",
        }
    }
    if index < 0 {
        return unsatisfiable(total_len, "index_out_of_bounds")
    }
    if max_ranges <= 0 {
        return unsatisfiable(total_len, "invalid_max_ranges")
    }
    if has_crlf(header) {
        return unsatisfiable(total_len, "crlf_detected")
    }
    let trimmed = trim_ows(header)
    if str_len(trimmed) == 0 {
        return unsatisfiable(total_len, "empty_header")
    }
    let eq = find_char(trimmed, "=")
    if eq < 0 {
        return unsatisfiable(total_len, "missing_equals")
    }
    let unit = trim_ows(str_slice(trimmed, 0, eq))
    if !is_bytes_unit(unit) {
        return unsatisfiable(total_len, "unsupported_unit")
    }
    let rest = trim_ows(str_slice(trimmed, eq + 1, str_len(trimmed)))
    if str_len(rest) == 0 {
        return unsatisfiable(total_len, "empty_range_set")
    }

    let mut found = false
    let mut target = empty_spec()
    let mut count: i64 = 0
    let mut seg_start: i64 = 0
    let n = str_len(rest)
    let mut i: i64 = 0
    while i <= n {
        let is_delim = i == n || str_eq(str_slice(rest, i, i + 1), ",")
        if is_delim {
            count = count + 1
            if count > max_ranges {
                return unsatisfiable(total_len, "too_many_ranges")
            }
            let part = str_slice(rest, seg_start, i)
            let sp = parse_range_spec(part)
            if !sp.ok {
                return unsatisfiable(total_len, sp.err)
            }
            if count - 1 == index {
                target = sp.spec
                found = true
            }
            seg_start = i + 1
        }
        i = i + 1
    }
    if !found {
        return unsatisfiable(total_len, "index_out_of_bounds")
    }
    return resolve_range_spec(target, total_len)
}

// Parses `header` and validates/resolves all byte ranges against `total_len`.
// If any spec is unsatisfiable, returns 416 with `Content-Range: bytes */total_len`.
pub fn parse_and_resolve_all(header: str, total_len: i64, max_ranges: i64) -> ResolveListResult
    uses []
{
    if total_len < 0 {
        return ResolveListResult {
            ok: false,
            status: status_range_not_satisfiable(),
            count: 0,
            content_range: "",
            err: "invalid_total_len",
        }
    }
    let parsed = parse_range(header, max_ranges)
    if !parsed.ok {
        return ResolveListResult {
            ok: false,
            status: status_range_not_satisfiable(),
            count: 0,
            content_range: format_content_range_unsatisfiable(total_len),
            err: parsed.err,
        }
    }
    let mut i: i64 = 0
    let mut summary_cr = ""
    while i < parsed.count {
        let r = resolve_range_at(header, total_len, max_ranges, i)
        if !r.ok {
            return ResolveListResult {
                ok: false,
                status: status_range_not_satisfiable(),
                count: 0,
                content_range: format_content_range_unsatisfiable(total_len),
                err: r.err,
            }
        }
        if i == 0 && parsed.count == 1 {
            summary_cr = r.content_range
        }
        i = i + 1
    }
    return ResolveListResult {
        ok: true,
        status: status_partial_content(),
        count: parsed.count,
        content_range: summary_cr,
        err: "",
    }
}
