mod http_security_headers

// Zero-capability (`allow = []`) HTTP security response header builder and
// CRLF-safe validator for Isurus.
//
// Covers:
// - Strict API and web preset header bundles
// - Content-Security-Policy (CSP)
// - Strict-Transport-Security (HSTS: max-age, includeSubDomains, preload)
// - X-Content-Type-Options: nosniff
// - X-Frame-Options (DENY / SAMEORIGIN)
// - Referrer-Policy (standard policy allowlist)
// - Permissions-Policy
// - CRLF / control character / token validation
// - Safe header line and header block formatting

pub struct Header {
    name: str,
    value: str,
}

pub struct BuildResult {
    ok: bool,
    value: str,
    err: str,
}

pub struct HeaderResult {
    ok: bool,
    header: Header,
    err: str,
}

pub struct BlockResult {
    ok: bool,
    value: str,
    err: str,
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

fn header_ok(name: str, value: str) -> HeaderResult
    uses []
{
    return HeaderResult {
        ok: true,
        header: Header { name: name, value: value },
        err: "",
    }
}

fn header_err(code: str) -> HeaderResult
    uses []
{
    return HeaderResult {
        ok: false,
        header: Header { name: "", value: "" },
        err: code,
    }
}

fn block_ok(value: str) -> BlockResult
    uses []
{
    return BlockResult { ok: true, value: value, err: "" }
}

fn block_err(code: str) -> BlockResult
    uses []
{
    return BlockResult { ok: false, value: "", err: code }
}

// ── Bounds & character safety guards ──────────────────────────────────────────

// Maximum safe HSTS max-age value (2^31 - 1 seconds, ~68 years).
pub fn max_hsts_seconds() -> i64
    uses []
{
    return 2147483647
}

// Minimum HSTS max-age required for browser preload list inclusion (1 year).
pub fn min_preload_max_age() -> i64
    uses []
{
    return 31536000
}

// Returns true if `s` contains CR or LF characters.
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

fn is_printable_ascii_or_space(ch: str) -> bool
    uses []
{
    if str_len(ch) != 1 {
        return false
    }
    let allowed = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"
    return str_contains(allowed, ch)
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

fn is_ascii_alpha(ch: str) -> bool
    uses []
{
    if str_len(ch) != 1 {
        return false
    }
    return str_contains("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", ch)
}

fn is_token_char(ch: str) -> bool
    uses []
{
    if str_len(ch) != 1 {
        return false
    }
    if is_ascii_alpha(ch) || digit_value(ch) >= 0 {
        return true
    }
    return str_contains("!#$%&'*+-.^_`|~", ch)
}

fn ascii_lower_char(ch: str) -> str
    uses []
{
    let upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    let lower = "abcdefghijklmnopqrstuvwxyz"
    let mut i = 0
    while i < 26 {
        if str_eq(ch, str_slice(upper, i, i + 1)) {
            return str_slice(lower, i, i + 1)
        }
        i = i + 1
    }
    return ch
}

fn ascii_lower(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut out = ""
    let mut i = 0
    while i < n {
        out = str_concat(out, ascii_lower_char(str_slice(s, i, i + 1)))
        i = i + 1
    }
    return out
}

// Returns true if `s` contains any ASCII control character (including CR, LF,
// HTAB, NUL, DEL) or non-ASCII byte.
pub fn has_control_char(s: str) -> bool
    uses []
{
    let n = str_len(s)
    let mut i = 0
    while i < n {
        if !is_printable_ascii_or_space(str_slice(s, i, i + 1)) {
            return true
        }
        i = i + 1
    }
    return false
}

// Validates `s` against CRLF and control characters.
// Returns `ok = true` with `value = s` when safe, or an error code otherwise.
pub fn check_safe_text(s: str) -> BuildResult
    uses []
{
    if has_crlf(s) {
        return build_err("crlf_injection")
    }
    if has_control_char(s) {
        return build_err("control_char")
    }
    return build_ok(s)
}

// Returns true if `name` is a non-empty RFC 9110 HTTP header token with no
// whitespace, CR/LF, colons, or control characters.
pub fn is_valid_header_name(name: str) -> bool
    uses []
{
    let n = str_len(name)
    if n == 0 {
        return false
    }
    let mut i = 0
    while i < n {
        if !is_token_char(str_slice(name, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

// Returns true if `value` is non-empty (after trimming) and contains only
// printable ASCII or space characters (no CR, LF, NUL, HTAB, DEL, or controls).
pub fn is_valid_header_value(value: str) -> bool
    uses []
{
    if str_len(str_trim(value)) == 0 {
        return false
    }
    if has_crlf(value) || has_control_char(value) {
        return false
    }
    return true
}

// Constructs and validates a generic response header safely.
pub fn make_header(name: str, value: str) -> HeaderResult
    uses []
{
    if has_crlf(name) || has_crlf(value) {
        return header_err("crlf_injection")
    }
    if has_control_char(name) || has_control_char(value) {
        return header_err("control_char")
    }
    if !is_valid_header_name(name) {
        return header_err("invalid_header_name")
    }
    let trimmed = str_trim(value)
    if str_len(trimmed) == 0 {
        return header_err("empty_header_value")
    }
    return header_ok(name, trimmed)
}

// Overflow-safe non-negative integer parser bounded to `[0, 2147483647]`.
pub fn parse_max_age_seconds(raw: str) -> opt[i64]
    uses []
{
    let n = str_len(raw)
    if n == 0 {
        return None
    }
    let max_val = max_hsts_seconds()
    let mut acc: i64 = 0
    let mut i = 0
    while i < n {
        let d = digit_value(str_slice(raw, i, i + 1))
        if d < 0 {
            return None
        }
        if acc > (max_val - d) / 10 {
            return None
        }
        acc = acc * 10 + d
        i = i + 1
    }
    return Some(acc)
}

// ── Strict-Transport-Security (HSTS) ──────────────────────────────────────────

// Builds a validated HSTS header value (`max-age=<n>[; includeSubDomains][; preload]`).
// Preload requires `max_age >= 31536000` and `include_subdomains == true`.
pub fn build_hsts_value(max_age: i64, include_subdomains: bool, preload: bool) -> BuildResult
    uses []
{
    if max_age < 0 {
        return build_err("negative_max_age")
    }
    if max_age > max_hsts_seconds() {
        return build_err("overflow_max_age")
    }
    if preload {
        if !include_subdomains {
            return build_err("preload_requires_subdomains")
        }
        if max_age < min_preload_max_age() {
            return build_err("preload_max_age_too_low")
        }
    }
    let mut out = str_concat("max-age=", i64_to_str(max_age))
    if include_subdomains {
        out = str_concat(out, "; includeSubDomains")
    }
    if preload {
        out = str_concat(out, "; preload")
    }
    return build_ok(out)
}

pub fn hsts_header(max_age: i64, include_subdomains: bool, preload: bool) -> HeaderResult
    uses []
{
    let built = build_hsts_value(max_age, include_subdomains, preload)
    if !built.ok {
        return header_err(built.err)
    }
    return header_ok("Strict-Transport-Security", built.value)
}

// Strict 1-year HSTS with includeSubDomains and preload.
pub fn hsts_strict_preload_header() -> Header
    uses []
{
    return Header {
        name: "Strict-Transport-Security",
        value: "max-age=31536000; includeSubDomains; preload",
    }
}

// Validates an existing `Strict-Transport-Security` header value.
pub fn validate_hsts_value(value: str) -> BuildResult
    uses []
{
    let safety = check_safe_text(value)
    if !safety.ok {
        return safety
    }
    let trimmed = str_trim(value)
    if str_len(trimmed) == 0 {
        return build_err("empty_hsts")
    }
    let parts = str_split(trimmed, ";")
    let count = parts.len()
    let mut has_max_age = false
    let mut max_age: i64 = 0
    let mut has_subdomains = false
    let mut has_preload = false
    let mut i = 0
    while i < count {
        let part = str_trim(parts[i])
        if str_len(part) == 0 {
            return build_err("empty_hsts_directive")
        }
        let lower = ascii_lower(part)
        if str_starts_with(lower, "max-age=") {
            if has_max_age {
                return build_err("duplicate_max_age")
            }
            let num_raw = str_slice(part, 8, str_len(part))
            match parse_max_age_seconds(num_raw) {
                Some(v) => {
                    has_max_age = true
                    max_age = v
                },
                None => {
                    return build_err("invalid_max_age")
                },
            }
        } else if str_eq(lower, "includesubdomains") {
            has_subdomains = true
        } else if str_eq(lower, "preload") {
            has_preload = true
        } else {
            return build_err("unknown_hsts_directive")
        }
        i = i + 1
    }
    if !has_max_age {
        return build_err("missing_max_age")
    }
    return build_hsts_value(max_age, has_subdomains, has_preload)
}

// ── Content-Security-Policy (CSP) ─────────────────────────────────────────────

// Strict API CSP: blocks all active/embedded content and framing.
pub fn csp_strict_api_value() -> str
    uses []
{
    return "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
}

// Strict web CSP: same-origin default with strict framing and base/form rules.
pub fn csp_strict_web_value() -> str
    uses []
{
    return "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
}

pub fn csp_strict_api_header() -> Header
    uses []
{
    return Header { name: "Content-Security-Policy", value: csp_strict_api_value() }
}

pub fn csp_strict_web_header() -> Header
    uses []
{
    return Header { name: "Content-Security-Policy", value: csp_strict_web_value() }
}

// Validates a `Content-Security-Policy` directive string for CRLF/control safety
// and basic directive syntax (non-empty directive name, no leading/double empty).
pub fn validate_csp_value(value: str) -> BuildResult
    uses []
{
    let safety = check_safe_text(value)
    if !safety.ok {
        return safety
    }
    let trimmed = str_trim(value)
    if str_len(trimmed) == 0 {
        return build_err("empty_csp")
    }
    let parts = str_split(trimmed, ";")
    let count = parts.len()
    let mut non_empty: i64 = 0
    let mut i = 0
    while i < count {
        let directive = str_trim(parts[i])
        if str_len(directive) == 0 {
            if i < count - 1 {
                return build_err("empty_csp_directive")
            }
        } else {
            let mut sp_idx: i64 = -1
            let dlen = str_len(directive)
            let mut j = 0
            while j < dlen {
                if str_eq(str_slice(directive, j, j + 1), " ") {
                    sp_idx = j
                    break
                }
                j = j + 1
            }
            let mut name = directive
            if sp_idx >= 0 {
                name = str_slice(directive, 0, sp_idx)
            }
            if !is_valid_header_name(name) {
                return build_err("invalid_csp_directive_name")
            }
            non_empty = non_empty + 1
        }
        i = i + 1
    }
    if non_empty == 0 {
        return build_err("empty_csp")
    }
    return build_ok(trimmed)
}

// Builds a validated `Content-Security-Policy` header from a raw policy string.
pub fn csp_header(value: str) -> HeaderResult
    uses []
{
    let validated = validate_csp_value(value)
    if !validated.ok {
        return header_err(validated.err)
    }
    return header_ok("Content-Security-Policy", validated.value)
}

// Appends a single directive to a CSP policy string after validating both.
pub fn csp_append_directive(policy: str, directive_name: str, directive_value: str) -> BuildResult
    uses []
{
    let s1 = check_safe_text(policy)
    if !s1.ok {
        return s1
    }
    let s2 = check_safe_text(directive_name)
    if !s2.ok {
        return s2
    }
    let s3 = check_safe_text(directive_value)
    if !s3.ok {
        return s3
    }
    let dname = ascii_lower(str_trim(directive_name))
    if !is_valid_header_name(dname) {
        return build_err("invalid_csp_directive_name")
    }
    let dval = str_trim(directive_value)
    if str_contains(dval, ";") {
        return build_err("invalid_csp_directive_value")
    }
    let mut entry = dname
    if str_len(dval) > 0 {
        entry = str_concat(str_concat(dname, " "), dval)
    }
    let base = str_trim(policy)
    if str_len(base) == 0 {
        return build_ok(entry)
    }
    return build_ok(str_concat(str_concat(base, "; "), entry))
}

// ── X-Content-Type-Options ────────────────────────────────────────────────────

pub fn x_content_type_options_nosniff() -> Header
    uses []
{
    return Header { name: "X-Content-Type-Options", value: "nosniff" }
}

pub fn validate_x_content_type_options(value: str) -> BuildResult
    uses []
{
    let safety = check_safe_text(value)
    if !safety.ok {
        return safety
    }
    let lower = ascii_lower(str_trim(value))
    if str_eq(lower, "nosniff") {
        return build_ok("nosniff")
    }
    return build_err("invalid_x_content_type_options")
}

// ── X-Frame-Options ───────────────────────────────────────────────────────────

pub fn x_frame_options_deny() -> Header
    uses []
{
    return Header { name: "X-Frame-Options", value: "DENY" }
}

pub fn x_frame_options_sameorigin() -> Header
    uses []
{
    return Header { name: "X-Frame-Options", value: "SAMEORIGIN" }
}

pub fn validate_x_frame_options(value: str) -> BuildResult
    uses []
{
    let safety = check_safe_text(value)
    if !safety.ok {
        return safety
    }
    let lower = ascii_lower(str_trim(value))
    if str_eq(lower, "deny") {
        return build_ok("DENY")
    }
    if str_eq(lower, "sameorigin") {
        return build_ok("SAMEORIGIN")
    }
    return build_err("invalid_x_frame_options")
}

pub fn x_frame_options_header(value: str) -> HeaderResult
    uses []
{
    let validated = validate_x_frame_options(value)
    if !validated.ok {
        return header_err(validated.err)
    }
    return header_ok("X-Frame-Options", validated.value)
}

// ── Referrer-Policy ───────────────────────────────────────────────────────────

pub fn is_valid_referrer_policy(value: str) -> bool
    uses []
{
    if has_crlf(value) || has_control_char(value) {
        return false
    }
    let lower = ascii_lower(str_trim(value))
    return str_eq(lower, "no-referrer")
        || str_eq(lower, "no-referrer-when-downgrade")
        || str_eq(lower, "origin")
        || str_eq(lower, "origin-when-cross-origin")
        || str_eq(lower, "same-origin")
        || str_eq(lower, "strict-origin")
        || str_eq(lower, "strict-origin-when-cross-origin")
        || str_eq(lower, "unsafe-url")
}

pub fn validate_referrer_policy(value: str) -> BuildResult
    uses []
{
    let safety = check_safe_text(value)
    if !safety.ok {
        return safety
    }
    let lower = ascii_lower(str_trim(value))
    if is_valid_referrer_policy(lower) {
        return build_ok(lower)
    }
    return build_err("invalid_referrer_policy")
}

pub fn referrer_policy_header(value: str) -> HeaderResult
    uses []
{
    let validated = validate_referrer_policy(value)
    if !validated.ok {
        return header_err(validated.err)
    }
    return header_ok("Referrer-Policy", validated.value)
}

pub fn referrer_policy_no_referrer() -> Header
    uses []
{
    return Header { name: "Referrer-Policy", value: "no-referrer" }
}

pub fn referrer_policy_strict_origin_when_cross_origin() -> Header
    uses []
{
    return Header {
        name: "Referrer-Policy",
        value: "strict-origin-when-cross-origin",
    }
}

// ── Permissions-Policy ────────────────────────────────────────────────────────

pub fn permissions_policy_strict_value() -> str
    uses []
{
    return "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"
}

pub fn permissions_policy_strict_header() -> Header
    uses []
{
    return Header {
        name: "Permissions-Policy",
        value: permissions_policy_strict_value(),
    }
}

pub fn validate_permissions_policy(value: str) -> BuildResult
    uses []
{
    let safety = check_safe_text(value)
    if !safety.ok {
        return safety
    }
    let trimmed = str_trim(value)
    if str_len(trimmed) == 0 {
        return build_err("empty_permissions_policy")
    }
    let parts = str_split(trimmed, ",")
    let count = parts.len()
    let mut i = 0
    while i < count {
        let entry = str_trim(parts[i])
        if str_len(entry) == 0 {
            return build_err("empty_permissions_entry")
        }
        let mut eq_idx: i64 = -1
        let elen = str_len(entry)
        let mut j = 0
        while j < elen {
            if str_eq(str_slice(entry, j, j + 1), "=") {
                eq_idx = j
                break
            }
            j = j + 1
        }
        if eq_idx <= 0 || eq_idx >= elen - 1 {
            return build_err("invalid_permissions_entry")
        }
        let feature = str_trim(str_slice(entry, 0, eq_idx))
        let allowlist = str_trim(str_slice(entry, eq_idx + 1, elen))
        if !is_valid_header_name(feature) || str_len(allowlist) == 0 {
            return build_err("invalid_permissions_entry")
        }
        i = i + 1
    }
    return build_ok(trimmed)
}

pub fn permissions_policy_header(value: str) -> HeaderResult
    uses []
{
    let validated = validate_permissions_policy(value)
    if !validated.ok {
        return header_err(validated.err)
    }
    return header_ok("Permissions-Policy", validated.value)
}

// ── Strict preset bundles ─────────────────────────────────────────────────────

// Strict default security response headers for HTTP/JSON APIs.
pub fn strict_api_headers() -> vec[Header]
    uses []
{
    let mut headers: vec[Header] = []
    headers.push(csp_strict_api_header())
    headers.push(hsts_strict_preload_header())
    headers.push(x_content_type_options_nosniff())
    headers.push(x_frame_options_deny())
    headers.push(referrer_policy_no_referrer())
    headers.push(permissions_policy_strict_header())
    return headers
}

// Strict default security response headers for HTML web applications.
pub fn strict_web_headers() -> vec[Header]
    uses []
{
    let mut headers: vec[Header] = []
    headers.push(csp_strict_web_header())
    headers.push(hsts_strict_preload_header())
    headers.push(x_content_type_options_nosniff())
    headers.push(x_frame_options_deny())
    headers.push(referrer_policy_strict_origin_when_cross_origin())
    headers.push(permissions_policy_strict_header())
    return headers
}

// ── Header validation & block formatting ──────────────────────────────────────

// Validates a single header struct for CRLF, controls, token name, and value.
pub fn validate_header(h: Header) -> BuildResult
    uses []
{
    if has_crlf(h.name) || has_crlf(h.value) {
        return build_err("crlf_injection")
    }
    if has_control_char(h.name) || has_control_char(h.value) {
        return build_err("control_char")
    }
    if !is_valid_header_name(h.name) {
        return build_err("invalid_header_name")
    }
    if str_len(str_trim(h.value)) == 0 {
        return build_err("empty_header_value")
    }
    return build_ok(str_concat(str_concat(h.name, ": "), str_trim(h.value)))
}

// Validates a single header and returns `Name: Value` on success.
pub fn format_header_line_safe(h: Header) -> BuildResult
    uses []
{
    return validate_header(h)
}

// Formats a header as `Name: Value` (assumes caller validated `h`).
pub fn format_header_line(h: Header) -> str
    uses []
{
    return str_concat(str_concat(h.name, ": "), h.value)
}

// Validates all headers and formats them as a CRLF-terminated HTTP header block.
pub fn format_headers_crlf(headers: vec[Header]) -> BlockResult
    uses []
{
    let mut out = ""
    let count = headers.len()
    let mut i = 0
    while i < count {
        let line = validate_header(headers[i])
        if !line.ok {
            return block_err(line.err)
        }
        out = str_concat(out, line.value)
        out = str_concat(out, "\r\n")
        i = i + 1
    }
    return block_ok(out)
}

// Validates all headers and formats them as an LF-separated header block.
pub fn format_headers_lf(headers: vec[Header]) -> BlockResult
    uses []
{
    let mut out = ""
    let count = headers.len()
    let mut i = 0
    while i < count {
        let line = validate_header(headers[i])
        if !line.ok {
            return block_err(line.err)
        }
        out = str_concat(out, line.value)
        out = str_concat(out, "\n")
        i = i + 1
    }
    return block_ok(out)
}
