mod otel_trace

// W3C Trace Context Level 1/2 parsed `traceparent` value.
pub struct TraceContext {
    version: str,
    trace_id: str,
    span_id: str,
    trace_flags: str,
}

// Result of parsing or deriving a `traceparent` header.
pub struct TraceParseResult {
    ok: bool,
    ctx: TraceContext,
    header: str,
    err: str,
}

// Result of validating/parsing a single `tracestate` list-member (`key=value`).
pub struct TracestateEntryResult {
    ok: bool,
    key: str,
    value: str,
    err: str,
}

// Returns an empty/zero TraceContext (invalid sentinel).
pub fn empty_trace_context() -> TraceContext
    uses []
{
    return TraceContext {
        version: "",
        trace_id: "",
        span_id: "",
        trace_flags: "",
    }
}

// Returns true if every byte in `s` is a lowercase hexadecimal digit [0-9a-f].
// Empty strings return false.
pub fn is_lower_hex(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n <= 0 {
        return false
    }
    let hex_chars = "0123456789abcdef"
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if !str_contains(hex_chars, ch) {
            return false
        }
        i = i + 1
    }
    return true
}

// Returns true if `s` is non-empty and consists solely of '0' characters.
pub fn is_all_zero_hex(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n <= 0 {
        return false
    }
    let mut i = 0
    while i < n {
        if !str_eq(str_slice(s, i, i + 1), "0") {
            return false
        }
        i = i + 1
    }
    return true
}

// Returns true if `s` contains CR or LF characters (header injection safety).
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// Converts a single lowercase hex character to its integer value 0..15, or -1 if invalid.
fn hex_nibble(ch: str) -> i64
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
    if str_eq(ch, "a") { return 10 }
    if str_eq(ch, "b") { return 11 }
    if str_eq(ch, "c") { return 12 }
    if str_eq(ch, "d") { return 13 }
    if str_eq(ch, "e") { return 14 }
    if str_eq(ch, "f") { return 15 }
    return -1
}

// Converts a value in 0..15 to a lowercase hex digit.
fn nibble_to_hex(v: i64) -> str
    uses []
{
    let digits = "0123456789abcdef"
    let idx = v % 16
    let mut safe_idx = idx
    if idx < 0 {
        safe_idx = idx + 16
    }
    return str_slice(digits, safe_idx, safe_idx + 1)
}

// Validates a W3C version field: strictly "00" (rejects "ff" and other versions).
pub fn is_valid_version(version: str) -> bool
    uses []
{
    return str_eq(version, "00")
}

// Validates a W3C trace-id: 32 lowercase hex chars, not all zero.
pub fn is_valid_trace_id(trace_id: str) -> bool
    uses []
{
    if str_len(trace_id) != 32 {
        return false
    }
    if !is_lower_hex(trace_id) {
        return false
    }
    return !is_all_zero_hex(trace_id)
}

// Validates a W3C span-id (parent-id): 16 lowercase hex chars, not all zero.
pub fn is_valid_span_id(span_id: str) -> bool
    uses []
{
    if str_len(span_id) != 16 {
        return false
    }
    if !is_lower_hex(span_id) {
        return false
    }
    return !is_all_zero_hex(span_id)
}

// Validates W3C trace-flags: 2 lowercase hex chars.
pub fn is_valid_trace_flags(flags: str) -> bool
    uses []
{
    if str_len(flags) != 2 {
        return false
    }
    return is_lower_hex(flags)
}

// Returns true if `flags` is valid 2-char lowercase hex and bit 0 (sampled) is set.
pub fn is_sampled_flags(flags: str) -> bool
    uses []
{
    if !is_valid_trace_flags(flags) {
        return false
    }
    let lo = hex_nibble(str_slice(flags, 1, 2))
    return (lo % 2) == 1
}

// Returns true if the parsed context has the sampled flag bit set.
pub fn is_sampled(ctx: TraceContext) -> bool
    uses []
{
    return is_sampled_flags(ctx.trace_flags)
}

// Returns a copy of `ctx` with the sampled flag bit set or cleared.
// Other defined/future flag bits in the byte are preserved.
pub fn with_sampled(ctx: TraceContext, sampled: bool) -> TraceContext
    uses []
{
    if !is_valid_trace_flags(ctx.trace_flags) {
        return ctx
    }
    let hi = str_slice(ctx.trace_flags, 0, 1)
    let lo = hex_nibble(str_slice(ctx.trace_flags, 1, 2))
    let is_odd = (lo % 2) == 1
    let mut new_lo = lo
    if sampled && !is_odd {
        new_lo = lo + 1
    }
    if !sampled && is_odd {
        new_lo = lo - 1
    }
    let new_flags = str_concat(hi, nibble_to_hex(new_lo))
    return TraceContext {
        version: ctx.version,
        trace_id: ctx.trace_id,
        span_id: ctx.span_id,
        trace_flags: new_flags,
    }
}

// Formats a TraceContext as `00-<32hex>-<16hex>-<2hex>`.
// Returns "" if any field fails strict W3C validation.
pub fn format_traceparent(ctx: TraceContext) -> str
    uses []
{
    if !is_valid_version(ctx.version) {
        return ""
    }
    if !is_valid_trace_id(ctx.trace_id) {
        return ""
    }
    if !is_valid_span_id(ctx.span_id) {
        return ""
    }
    if !is_valid_trace_flags(ctx.trace_flags) {
        return ""
    }
    let p1 = str_concat(ctx.version, "-")
    let p2 = str_concat(p1, ctx.trace_id)
    let p3 = str_concat(p2, "-")
    let p4 = str_concat(p3, ctx.span_id)
    let p5 = str_concat(p4, "-")
    return str_concat(p5, ctx.trace_flags)
}

// Formats a version-00 `traceparent` header from its components.
// Returns "" if any component is invalid.
pub fn format_traceparent_parts(trace_id: str, span_id: str, trace_flags: str) -> str
    uses []
{
    let ctx = TraceContext {
        version: "00",
        trace_id: trace_id,
        span_id: span_id,
        trace_flags: trace_flags,
    }
    return format_traceparent(ctx)
}

// Strictly parses a W3C `traceparent` header of the exact form:
//   00-<32 lowercase hex>-<16 lowercase hex>-<2 lowercase hex>
// Rejects CRLF, wrong length, bad delimiters, invalid/non-00 version,
// uppercase hex, non-hex characters, all-zero trace_id, and all-zero span_id.
pub fn parse_traceparent(header: str) -> TraceParseResult
    uses []
{
    if has_crlf(header) {
        return TraceParseResult {
            ok: false,
            ctx: empty_trace_context(),
            header: "",
            err: "crlf_in_header",
        }
    }
    if str_len(header) != 55 {
        return TraceParseResult {
            ok: false,
            ctx: empty_trace_context(),
            header: "",
            err: "invalid_length",
        }
    }
    if !str_eq(str_slice(header, 2, 3), "-")
        || !str_eq(str_slice(header, 35, 36), "-")
        || !str_eq(str_slice(header, 52, 53), "-") {
        return TraceParseResult {
            ok: false,
            ctx: empty_trace_context(),
            header: "",
            err: "invalid_delimiter",
        }
    }

    let version = str_slice(header, 0, 2)
    let trace_id = str_slice(header, 3, 35)
    let span_id = str_slice(header, 36, 52)
    let trace_flags = str_slice(header, 53, 55)

    if !is_lower_hex(version) {
        return TraceParseResult {
            ok: false,
            ctx: empty_trace_context(),
            header: "",
            err: "invalid_version",
        }
    }
    if !is_valid_version(version) {
        return TraceParseResult {
            ok: false,
            ctx: empty_trace_context(),
            header: "",
            err: "unsupported_version",
        }
    }
    if str_len(trace_id) != 32 || !is_lower_hex(trace_id) {
        return TraceParseResult {
            ok: false,
            ctx: empty_trace_context(),
            header: "",
            err: "invalid_trace_id",
        }
    }
    if is_all_zero_hex(trace_id) {
        return TraceParseResult {
            ok: false,
            ctx: empty_trace_context(),
            header: "",
            err: "zero_trace_id",
        }
    }
    if str_len(span_id) != 16 || !is_lower_hex(span_id) {
        return TraceParseResult {
            ok: false,
            ctx: empty_trace_context(),
            header: "",
            err: "invalid_span_id",
        }
    }
    if is_all_zero_hex(span_id) {
        return TraceParseResult {
            ok: false,
            ctx: empty_trace_context(),
            header: "",
            err: "zero_span_id",
        }
    }
    if !is_valid_trace_flags(trace_flags) {
        return TraceParseResult {
            ok: false,
            ctx: empty_trace_context(),
            header: "",
            err: "invalid_flags",
        }
    }

    let ctx = TraceContext {
        version: version,
        trace_id: trace_id,
        span_id: span_id,
        trace_flags: trace_flags,
    }
    return TraceParseResult {
        ok: true,
        ctx: ctx,
        header: header,
        err: "",
    }
}

// Creates a child TraceContext sharing `parent`'s trace_id and trace_flags
// with the caller-supplied `new_span_id`.
pub fn child_span(parent: TraceContext, new_span_id: str) -> TraceParseResult
    uses []
{
    let parent_fmt = format_traceparent(parent)
    if str_eq(parent_fmt, "") {
        return TraceParseResult {
            ok: false,
            ctx: empty_trace_context(),
            header: "",
            err: "invalid_parent",
        }
    }
    if !is_valid_span_id(new_span_id) {
        return TraceParseResult {
            ok: false,
            ctx: empty_trace_context(),
            header: "",
            err: "invalid_child_span_id",
        }
    }
    let child = TraceContext {
        version: "00",
        trace_id: parent.trace_id,
        span_id: new_span_id,
        trace_flags: parent.trace_flags,
    }
    return TraceParseResult {
        ok: true,
        ctx: child,
        header: format_traceparent(child),
        err: "",
    }
}

// Parses `parent_header` and formats a child-span `traceparent` header.
// Returns "" if `parent_header` or `new_span_id` is invalid.
pub fn next_child_traceparent(parent_header: str, new_span_id: str) -> str
    uses []
{
    let parsed = parse_traceparent(parent_header)
    if !parsed.ok {
        return ""
    }
    let child = child_span(parsed.ctx, new_span_id)
    if !child.ok {
        return ""
    }
    return child.header
}

// Deterministically derives a valid non-zero 16-char lowercase hex span ID
// from a parent span ID and a seed integer (pure 0-cap helper, not CSPRNG).
pub fn derive_child_span_id(parent_span_id: str, seed: i64) -> str
    uses []
{
    if !is_valid_span_id(parent_span_id) {
        return ""
    }
    let mut state = seed
    if seed < 0 {
        state = 0 - seed
    }
    if state == 0 {
        state = 1
    }
    let mut out = ""
    let mut i = 0
    while i < 16 {
        let p_nib = hex_nibble(str_slice(parent_span_id, i, i + 1))
        let mixed = ((state * 13) + (p_nib * 7) + i + 1) % 16
        let mut safe_m = mixed
        if mixed < 0 {
            safe_m = mixed + 16
        }
        out = str_concat(out, nibble_to_hex(safe_m))
        state = (state * 31 + safe_m + p_nib + 5) % 1000003
        i = i + 1
    }
    if is_all_zero_hex(out) {
        out = "0000000000000001"
    }
    return out
}

// ---- W3C tracestate validation helpers ----

fn is_lc_alpha(ch: str) -> bool
    uses []
{
    return str_contains("abcdefghijklmnopqrstuvwxyz", ch)
}

fn is_lc_alpha_or_digit(ch: str) -> bool
    uses []
{
    return str_contains("abcdefghijklmnopqrstuvwxyz0123456789", ch)
}

fn is_key_char(ch: str) -> bool
    uses []
{
    return str_contains("abcdefghijklmnopqrstuvwxyz0123456789_-*/", ch)
}

fn is_valid_simple_key(key: str) -> bool
    uses []
{
    let n = str_len(key)
    if n <= 0 || n > 256 {
        return false
    }
    if !is_lc_alpha(str_slice(key, 0, 1)) {
        return false
    }
    let mut i = 1
    while i < n {
        if !is_key_char(str_slice(key, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

fn is_valid_tenant_id(tenant: str) -> bool
    uses []
{
    let n = str_len(tenant)
    if n <= 0 || n > 241 {
        return false
    }
    if !is_lc_alpha_or_digit(str_slice(tenant, 0, 1)) {
        return false
    }
    let mut i = 1
    while i < n {
        if !is_key_char(str_slice(tenant, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

fn is_valid_system_id(system_id: str) -> bool
    uses []
{
    let n = str_len(system_id)
    if n <= 0 || n > 14 {
        return false
    }
    if !is_lc_alpha(str_slice(system_id, 0, 1)) {
        return false
    }
    let mut i = 1
    while i < n {
        if !is_key_char(str_slice(system_id, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

fn find_char_index(s: str, target: str) -> i64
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

// Validates a W3C `tracestate` key:
// - simple-key: [a-z][a-z0-9_\-*/]{0,255}
// - multi-tenant-key: [a-z0-9][a-z0-9_\-*/]{0,240}@[a-z][a-z0-9_\-*/]{0,13}
pub fn is_valid_tracestate_key(key: str) -> bool
    uses []
{
    if has_crlf(key) {
        return false
    }
    let n = str_len(key)
    if n <= 0 || n > 256 {
        return false
    }
    let at_idx = find_char_index(key, "@")
    if at_idx < 0 {
        return is_valid_simple_key(key)
    }
    let tenant = str_slice(key, 0, at_idx)
    let system_id = str_slice(key, at_idx + 1, n)
    if find_char_index(system_id, "@") >= 0 {
        return false
    }
    return is_valid_tenant_id(tenant) && is_valid_system_id(system_id)
}

fn is_printable_tracestate_char(ch: str) -> bool
    uses []
{
    // Printable ASCII 0x20..0x7E excluding ',' and '='.
    let allowed = " !\"#$%&'()*+-./0123456789:;<>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"
    return str_contains(allowed, ch)
}

// Validates a W3C `tracestate` value:
// - non-empty, length <= 256
// - printable ASCII 0x20..0x7E excluding ',' and '='
// - must not end with space (' ')
// - rejects CR/LF and control characters
pub fn is_valid_tracestate_value(val: str) -> bool
    uses []
{
    if has_crlf(val) {
        return false
    }
    let n = str_len(val)
    if n <= 0 || n > 256 {
        return false
    }
    if str_eq(str_slice(val, n - 1, n), " ") {
        return false
    }
    let mut i = 0
    while i < n {
        if !is_printable_tracestate_char(str_slice(val, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

fn trim_ows(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut start = 0
    while start < n {
        let ch = str_slice(s, start, start + 1)
        if !str_eq(ch, " ") && !str_eq(ch, "\t") {
            break
        }
        start = start + 1
    }
    let mut end = n
    while end > start {
        let ch = str_slice(s, end - 1, end)
        if !str_eq(ch, " ") && !str_eq(ch, "\t") {
            break
        }
        end = end - 1
    }
    return str_slice(s, start, end)
}

// Parses and validates a single `tracestate` entry (`key=value`).
pub fn parse_tracestate_entry(entry: str) -> TracestateEntryResult
    uses []
{
    if has_crlf(entry) {
        return TracestateEntryResult { ok: false, key: "", value: "", err: "crlf_in_entry" }
    }
    let n = str_len(entry)
    if n <= 0 {
        return TracestateEntryResult { ok: false, key: "", value: "", err: "empty_entry" }
    }
    if n > 513 {
        return TracestateEntryResult { ok: false, key: "", value: "", err: "entry_too_long" }
    }
    let eq_idx = find_char_index(entry, "=")
    if eq_idx <= 0 {
        return TracestateEntryResult { ok: false, key: "", value: "", err: "missing_equals" }
    }
    let key = str_slice(entry, 0, eq_idx)
    let val = str_slice(entry, eq_idx + 1, n)
    if !is_valid_tracestate_key(key) {
        return TracestateEntryResult { ok: false, key: "", value: "", err: "invalid_key" }
    }
    if !is_valid_tracestate_value(val) {
        return TracestateEntryResult { ok: false, key: "", value: "", err: "invalid_value" }
    }
    return TracestateEntryResult { ok: true, key: key, value: val, err: "" }
}

// Formats a `key=value` `tracestate` entry, or returns "" if invalid.
pub fn format_tracestate_entry(key: str, val: str) -> str
    uses []
{
    if !is_valid_tracestate_key(key) || !is_valid_tracestate_value(val) {
        return ""
    }
    return str_concat(str_concat(key, "="), val)
}

fn contains_str(items: vec[str], target: str) -> bool
    uses []
{
    let mut i = 0
    while i < items.len() {
        if str_eq(items[i], target) {
            return true
        }
        i = i + 1
    }
    return false
}

// Validates a full comma-separated W3C `tracestate` header value:
// - rejects CR/LF
// - rejects more than 32 non-empty list-members
// - validates each member's key and value
// - rejects duplicate keys
pub fn validate_tracestate(header: str) -> bool
    uses []
{
    if has_crlf(header) {
        return false
    }
    let n = str_len(header)
    if n == 0 {
        return true
    }
    let mut seen: vec[str] = []
    let mut count = 0
    let mut start = 0
    let mut i = 0
    while i <= n {
        let at_end = i == n
        let mut is_comma = false
        if !at_end {
            is_comma = str_eq(str_slice(header, i, i + 1), ",")
        }
        if at_end || is_comma {
            let part = trim_ows(str_slice(header, start, i))
            if str_len(part) > 0 {
                let res = parse_tracestate_entry(part)
                if !res.ok {
                    return false
                }
                if contains_str(seen, res.key) {
                    return false
                }
                seen.push(res.key)
                count = count + 1
                if count > 32 {
                    return false
                }
            }
            start = i + 1
        }
        i = i + 1
    }
    return true
}
