mod pagination

// Safe cursor and offset pagination helpers with RFC 8288 Link header builder.
// Zero-capability (`allow = []`) pure package with overflow-safe arithmetic,
// strict cursor validation, and CRLF / delimiter injection guards.

fn i64_max() -> i64
    uses []
{
    return 9223372036854775807
}

pub fn default_max_cursor_len() -> i64
    uses []
    post(r) => r > 0
{
    return 256
}

// ── Character & injection guards ──────────────────────────────────────────────

pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

fn is_ascii_digit(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("0123456789", ch)
}

fn is_ascii_lower(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("abcdefghijklmnopqrstuvwxyz", ch)
}

fn is_ascii_upper(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ", ch)
}

fn is_ascii_alpha(ch: str) -> bool
    uses []
{
    return is_ascii_lower(ch) || is_ascii_upper(ch)
}

// Allowed opaque cursor characters: URL-safe ASCII (A-Z, a-z, 0-9, '-', '_', '.', '~', '=').
fn is_url_safe_cursor_char(ch: str) -> bool
    uses []
{
    return is_ascii_alpha(ch)
        || is_ascii_digit(ch)
        || str_eq(ch, "-")
        || str_eq(ch, "_")
        || str_eq(ch, ".")
        || str_eq(ch, "~")
        || str_eq(ch, "=")
}

// Rejects empty URLs, CRLF, angle brackets, quotes, commas, semicolons, and whitespace.
pub fn is_safe_base_url(url: str) -> bool
    uses []
{
    if str_len(url) == 0 {
        return false
    }
    if has_crlf(url) {
        return false
    }
    if str_contains(url, "<") || str_contains(url, ">") || str_contains(url, "\"") {
        return false
    }
    if str_contains(url, ",") || str_contains(url, ";") {
        return false
    }
    if str_contains(url, " ") || str_contains(url, "\t") {
        return false
    }
    return true
}

// ── Limit clamping & offset math ──────────────────────────────────────────────

pub struct OffsetResult {
    ok: bool,
    page: i64,
    limit: i64,
    offset: i64,
    err: str,
}

// Clamps `limit` into `[eff_min, eff_max]`, ensuring `eff_min >= 1` and `eff_max >= eff_min`.
pub fn clamp_limit(limit: i64, min_limit: i64, max_limit: i64) -> i64
    uses []
    post(r) => r >= 1
{
    let mut lo = min_limit
    if lo < 1 {
        lo = 1
    }
    let mut hi = max_limit
    if hi < lo {
        hi = lo
    }
    if limit < lo {
        return lo
    }
    if limit > hi {
        return hi
    }
    return limit
}

// Computes overflow-safe `offset = (page - 1) * clamped_limit`.
// Fails closed on `page < 1` or when multiplication would overflow `i64`.
pub fn compute_offset(page: i64, limit: i64, min_limit: i64, max_limit: i64) -> OffsetResult
    uses []
{
    let clamped = clamp_limit(limit, min_limit, max_limit)
    if page < 1 {
        return OffsetResult {
            ok: false,
            page: page,
            limit: clamped,
            offset: 0,
            err: "invalid_page",
        }
    }
    let zero_based = page - 1
    if zero_based > i64_max() / clamped {
        return OffsetResult {
            ok: false,
            page: page,
            limit: clamped,
            offset: 0,
            err: "offset_overflow",
        }
    }
    return OffsetResult {
        ok: true,
        page: page,
        limit: clamped,
        offset: zero_based * clamped,
        err: "",
    }
}

// Overflow-safe ceiling division `ceil(total_items / limit)`.
// Returns 0 when `total_items <= 0` or `limit <= 0`.
pub fn total_pages(total_items: i64, limit: i64) -> i64
    uses []
    post(r) => r >= 0
{
    if total_items <= 0 || limit <= 0 {
        return 0
    }
    return ((total_items - 1) / limit) + 1
}

// ── Opaque cursor validation ──────────────────────────────────────────────────

pub struct CursorResult {
    ok: bool,
    cursor: str,
    err: str,
}

// Validates an opaque cursor token: non-empty, no CRLF, length <= max_len,
// and strictly URL-safe ASCII characters.
pub fn validate_cursor(cursor: str, max_len: i64) -> CursorResult
    uses []
{
    if max_len <= 0 {
        return CursorResult { ok: false, cursor: "", err: "invalid_max_len" }
    }
    let n = str_len(cursor)
    if n == 0 {
        return CursorResult { ok: false, cursor: "", err: "empty_cursor" }
    }
    if has_crlf(cursor) {
        return CursorResult { ok: false, cursor: "", err: "crlf_detected" }
    }
    if n > max_len {
        return CursorResult { ok: false, cursor: "", err: "cursor_too_long" }
    }
    let mut i: i64 = 0
    while i < n {
        let ch = str_slice(cursor, i, i + 1)
        if !is_url_safe_cursor_char(ch) {
            return CursorResult { ok: false, cursor: "", err: "invalid_cursor_char" }
        }
        i = i + 1
    }
    return CursorResult { ok: true, cursor: cursor, err: "" }
}

pub fn is_valid_cursor(cursor: str, max_len: i64) -> bool
    uses []
{
    let res = validate_cursor(cursor, max_len)
    return res.ok
}

// ── PageMeta ──────────────────────────────────────────────────────────────────

pub struct PageMeta {
    ok: bool,
    page: i64,
    limit: i64,
    offset: i64,
    total_items: i64,
    total_pages: i64,
    has_next: bool,
    has_prev: bool,
    next_page: i64,
    prev_page: i64,
    err: str,
}

// Builds pagination metadata for an offset-paginated response.
pub fn build_page_meta(page: i64, limit: i64, min_limit: i64, max_limit: i64, total_items: i64) -> PageMeta
    uses []
{
    if total_items < 0 {
        return PageMeta {
            ok: false,
            page: page,
            limit: clamp_limit(limit, min_limit, max_limit),
            offset: 0,
            total_items: total_items,
            total_pages: 0,
            has_next: false,
            has_prev: false,
            next_page: 0,
            prev_page: 0,
            err: "invalid_total_items",
        }
    }
    let off = compute_offset(page, limit, min_limit, max_limit)
    if !off.ok {
        return PageMeta {
            ok: false,
            page: off.page,
            limit: off.limit,
            offset: 0,
            total_items: total_items,
            total_pages: 0,
            has_next: false,
            has_prev: false,
            next_page: 0,
            prev_page: 0,
            err: off.err,
        }
    }
    let tp = total_pages(total_items, off.limit)
    let has_prev = page > 1
    let mut prev_page: i64 = 0
    if has_prev {
        prev_page = page - 1
    }
    let has_next = page < tp
    let mut next_page: i64 = 0
    if has_next {
        next_page = page + 1
    }
    return PageMeta {
        ok: true,
        page: off.page,
        limit: off.limit,
        offset: off.offset,
        total_items: total_items,
        total_pages: tp,
        has_next: has_next,
        has_prev: has_prev,
        next_page: next_page,
        prev_page: prev_page,
        err: "",
    }
}

// ── RFC 8288 Link header builder ──────────────────────────────────────────────

pub struct LinkBuildResult {
    ok: bool,
    value: str,
    err: str,
}

fn link_ok(value: str) -> LinkBuildResult
    uses []
{
    return LinkBuildResult { ok: true, value: value, err: "" }
}

fn link_err(code: str) -> LinkBuildResult
    uses []
{
    return LinkBuildResult { ok: false, value: "", err: code }
}

fn query_sep(base_url: str) -> str
    uses []
{
    if str_contains(base_url, "?") {
        return "&"
    }
    return "?"
}

fn append_link_part(acc: str, part: str) -> str
    uses []
{
    if str_len(acc) == 0 {
        return part
    }
    return str_concat(str_concat(acc, ", "), part)
}

fn format_link_entry(url: str, rel: str) -> str
    uses []
{
    let a = str_concat("<", url)
    let b = str_concat(a, ">; rel=\"")
    let c = str_concat(b, rel)
    return str_concat(c, "\"")
}

pub fn build_page_url(base_url: str, page: i64, limit: i64) -> str
    uses []
{
    let sep = query_sep(base_url)
    let a = str_concat(base_url, sep)
    let b = str_concat(a, "page=")
    let c = str_concat(b, i64_to_str(page))
    let d = str_concat(c, "&limit=")
    return str_concat(d, i64_to_str(limit))
}

pub fn build_cursor_url(base_url: str, cursor: str, limit: i64) -> str
    uses []
{
    let sep = query_sep(base_url)
    let a = str_concat(base_url, sep)
    let b = str_concat(a, "cursor=")
    let c = str_concat(b, cursor)
    let d = str_concat(c, "&limit=")
    return str_concat(d, i64_to_str(limit))
}

// Builds an RFC 8288 Link header value for offset pagination.
// Emits `first`, `prev` (if has_prev), `next` (if has_next), and `last` when `total_pages > 0`.
pub fn build_link_header_value(base_url: str, meta: PageMeta) -> LinkBuildResult
    uses []
{
    if !meta.ok {
        return link_err("invalid_page_meta")
    }
    if !is_safe_base_url(base_url) {
        return link_err("invalid_base_url")
    }
    if meta.total_pages <= 0 {
        return link_ok("")
    }
    let mut out = format_link_entry(build_page_url(base_url, 1, meta.limit), "first")
    if meta.has_prev {
        out = append_link_part(out, format_link_entry(build_page_url(base_url, meta.prev_page, meta.limit), "prev"))
    }
    if meta.has_next {
        out = append_link_part(out, format_link_entry(build_page_url(base_url, meta.next_page, meta.limit), "next"))
    }
    out = append_link_part(out, format_link_entry(build_page_url(base_url, meta.total_pages, meta.limit), "last"))
    return link_ok(out)
}

// Returns the full `Link: ...` header line for offset pagination, or `""` when no links apply.
pub fn format_link_header(base_url: str, meta: PageMeta) -> LinkBuildResult
    uses []
{
    let res = build_link_header_value(base_url, meta)
    if !res.ok {
        return res
    }
    if str_len(res.value) == 0 {
        return res
    }
    return link_ok(str_concat("Link: ", res.value))
}

// Builds an RFC 8288 Link header value for cursor pagination.
// Empty `prev_cursor` or `next_cursor` omits that relation; non-empty cursors are validated.
pub fn build_cursor_link_header_value(
    base_url: str,
    prev_cursor: str,
    next_cursor: str,
    limit: i64,
    max_cursor_len: i64
) -> LinkBuildResult
    uses []
{
    if !is_safe_base_url(base_url) {
        return link_err("invalid_base_url")
    }
    if limit < 1 {
        return link_err("invalid_limit")
    }
    let mut out = ""
    if str_len(prev_cursor) > 0 {
        let p = validate_cursor(prev_cursor, max_cursor_len)
        if !p.ok {
            return link_err(p.err)
        }
        out = append_link_part(out, format_link_entry(build_cursor_url(base_url, p.cursor, limit), "prev"))
    }
    if str_len(next_cursor) > 0 {
        let n = validate_cursor(next_cursor, max_cursor_len)
        if !n.ok {
            return link_err(n.err)
        }
        out = append_link_part(out, format_link_entry(build_cursor_url(base_url, n.cursor, limit), "next"))
    }
    return link_ok(out)
}
