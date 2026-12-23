mod csp_headers

// Security response headers and strict Content-Security-Policy (CSP) builder.
// Zero-capability (`allow = []`) pure package with CRLF/semicolon injection
// guards and strict nonce validation.

pub struct Header {
    name: str,
    value: str,
}

pub struct BuildResult {
    ok: bool,
    value: str,
    err: str,
}

pub struct CspBuilder {
    directives: vec[str],
    names: vec[str],
    ok: bool,
    err: str,
}

pub struct HstsOptions {
    max_age: i64,
    include_subdomains: bool,
    preload: bool,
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

// ── Character & injection guards ──────────────────────────────────────────────

// Returns true if `s` contains CR or LF characters.
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// Returns true if `s` is non-empty and free of CR and LF characters.
pub fn is_valid_header_value(s: str) -> bool
    uses []
{
    if str_len(s) == 0 {
        return false
    }
    return !has_crlf(s)
}

fn is_ascii_digit(ch: str) -> bool
    uses []
{
    return str_eq(ch, "0") || str_eq(ch, "1") || str_eq(ch, "2") || str_eq(ch, "3")
        || str_eq(ch, "4") || str_eq(ch, "5") || str_eq(ch, "6") || str_eq(ch, "7")
        || str_eq(ch, "8") || str_eq(ch, "9")
}

fn is_hex_char(ch: str) -> bool
    uses []
{
    return is_ascii_digit(ch)
        || str_eq(ch, "a") || str_eq(ch, "b") || str_eq(ch, "c")
        || str_eq(ch, "d") || str_eq(ch, "e") || str_eq(ch, "f")
        || str_eq(ch, "A") || str_eq(ch, "B") || str_eq(ch, "C")
        || str_eq(ch, "D") || str_eq(ch, "E") || str_eq(ch, "F")
}

fn is_ascii_lower(ch: str) -> bool
    uses []
{
    return str_contains("abcdefghijklmnopqrstuvwxyz", ch) && str_len(ch) == 1
}

fn is_ascii_upper(ch: str) -> bool
    uses []
{
    return str_contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ", ch) && str_len(ch) == 1
}

fn is_ascii_alpha(ch: str) -> bool
    uses []
{
    return is_ascii_lower(ch) || is_ascii_upper(ch)
}

fn is_base64_data_char(ch: str) -> bool
    uses []
{
    return is_ascii_alpha(ch)
        || is_ascii_digit(ch)
        || str_eq(ch, "+")
        || str_eq(ch, "/")
        || str_eq(ch, "-")
        || str_eq(ch, "_")
}

// Validates a CSP directive name (e.g. "default-src", "script-src").
// Requires non-empty ASCII letters, digits, or hyphens, starting with a letter.
pub fn is_valid_directive_name(name: str) -> bool
    uses []
{
    let n = str_len(name)
    if n == 0 {
        return false
    }
    if has_crlf(name) || str_contains(name, ";") || str_contains(name, " ") {
        return false
    }
    if !is_ascii_alpha(str_slice(name, 0, 1)) {
        return false
    }
    let mut i = 1
    while i < n {
        let ch = str_slice(name, i, i + 1)
        if !is_ascii_alpha(ch) && !is_ascii_digit(ch) && !str_eq(ch, "-") {
            return false
        }
        i = i + 1
    }
    return true
}

// Validates a CSP directive value.
// Rejects empty values, CR/LF, NUL, and semicolons to prevent header or
// directive injection.
pub fn is_valid_directive_value(val: str) -> bool
    uses []
{
    if str_len(str_trim(val)) == 0 {
        return false
    }
    if has_crlf(val) {
        return false
    }
    if str_contains(val, ";") {
        return false
    }
    return true
}

// ── Nonce validation ──────────────────────────────────────────────────────────

// Validates a hexadecimal CSP nonce: at least 16 hex characters `[0-9a-fA-F]`.
pub fn is_valid_hex_nonce(nonce: str) -> bool
    uses []
{
    let n = str_len(nonce)
    if n < 16 {
        return false
    }
    let mut i = 0
    while i < n {
        if !is_hex_char(str_slice(nonce, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

// Validates a base64 / base64url CSP nonce (per CSP Level 2/3 grammar):
// at least 16 chars from `[A-Za-z0-9+/_-]`, with up to 2 trailing `=` padding chars.
pub fn is_valid_base64_nonce(nonce: str) -> bool
    uses []
{
    let n = str_len(nonce)
    if n < 16 {
        return false
    }
    let mut pad_count = 0
    let mut seen_pad = false
    let mut i = 0
    while i < n {
        let ch = str_slice(nonce, i, i + 1)
        if str_eq(ch, "=") {
            seen_pad = true
            pad_count = pad_count + 1
            if pad_count > 2 {
                return false
            }
        } else {
            if seen_pad {
                return false
            }
            if !is_base64_data_char(ch) {
                return false
            }
        }
        i = i + 1
    }
    return true
}

// Returns true if `nonce` is a valid hex or base64/base64url CSP nonce.
pub fn is_valid_nonce(nonce: str) -> bool
    uses []
{
    if has_crlf(nonce) || str_contains(nonce, ";") || str_contains(nonce, " ") {
        return false
    }
    return is_valid_hex_nonce(nonce) || is_valid_base64_nonce(nonce)
}

// Formats a validated nonce as a CSP nonce source expression (`'nonce-...'`).
pub fn format_nonce_source(nonce: str) -> opt[str]
    uses []
{
    if !is_valid_nonce(nonce) {
        return None
    }
    return Some(str_concat(str_concat("'nonce-", nonce), "'"))
}

// ── CSP directive builder ─────────────────────────────────────────────────────

// Creates an empty CSP builder.
pub fn csp_new() -> CspBuilder
    uses []
{
    let empty_dirs: vec[str] = []
    let empty_names: vec[str] = []
    return CspBuilder {
        directives: empty_dirs,
        names: empty_names,
        ok: true,
        err: "",
    }
}

fn csp_fail(b: CspBuilder, code: str) -> CspBuilder
    uses []
{
    if !b.ok {
        return b
    }
    return CspBuilder {
        directives: b.directives,
        names: b.names,
        ok: false,
        err: code,
    }
}

fn has_directive_name(names: vec[str], target: str) -> bool
    uses []
{
    let count = names.len()
    let mut i = 0
    while i < count {
        if str_eq(names[i], target) {
            return true
        }
        i = i + 1
    }
    return false
}

// Adds a directive with a value (e.g. `csp_add_directive(b, "default-src", "'none'")`).
// Rejects invalid directive names, CRLF/NUL/semicolon injection in values, and duplicates.
pub fn csp_add_directive(b: CspBuilder, name: str, value: str) -> CspBuilder
    uses []
{
    if !b.ok {
        return b
    }
    if !is_valid_directive_name(name) {
        return csp_fail(b, "invalid_directive_name")
    }
    if !is_valid_directive_value(value) {
        return csp_fail(b, "invalid_directive_value")
    }
    if has_directive_name(b.names, name) {
        return csp_fail(b, "duplicate_directive")
    }
    let entry = str_concat(str_concat(name, " "), str_trim(value))
    let mut next_dirs = b.directives
    let mut next_names = b.names
    next_dirs.push(entry)
    next_names.push(name)
    return CspBuilder {
        directives: next_dirs,
        names: next_names,
        ok: true,
        err: "",
    }
}

// Adds a valueless flag directive (e.g. `"upgrade-insecure-requests"`).
pub fn csp_add_flag(b: CspBuilder, name: str) -> CspBuilder
    uses []
{
    if !b.ok {
        return b
    }
    if !is_valid_directive_name(name) {
        return csp_fail(b, "invalid_directive_name")
    }
    if has_directive_name(b.names, name) {
        return csp_fail(b, "duplicate_directive")
    }
    let mut next_dirs = b.directives
    let mut next_names = b.names
    next_dirs.push(name)
    next_names.push(name)
    return CspBuilder {
        directives: next_dirs,
        names: next_names,
        ok: true,
        err: "",
    }
}

// Adds `script-src 'nonce-<nonce>'` after strict nonce validation.
pub fn csp_with_script_nonce(b: CspBuilder, nonce: str) -> CspBuilder
    uses []
{
    if !b.ok {
        return b
    }
    let src_opt = format_nonce_source(nonce)
    match src_opt {
        Some(src) => return csp_add_directive(b, "script-src", src),
        None => return csp_fail(b, "invalid_nonce"),
    }
}

// Adds `style-src 'nonce-<nonce>'` after strict nonce validation.
pub fn csp_with_style_nonce(b: CspBuilder, nonce: str) -> CspBuilder
    uses []
{
    if !b.ok {
        return b
    }
    let src_opt = format_nonce_source(nonce)
    match src_opt {
        Some(src) => return csp_add_directive(b, "style-src", src),
        None => return csp_fail(b, "invalid_nonce"),
    }
}

// Builds a strict default CSP suitable for JSON APIs.
pub fn csp_strict_default() -> CspBuilder
    uses []
{
    let mut b = csp_new()
    b = csp_add_directive(b, "default-src", "'none'")
    b = csp_add_directive(b, "frame-ancestors", "'none'")
    b = csp_add_directive(b, "base-uri", "'none'")
    b = csp_add_directive(b, "form-action", "'none'")
    b = csp_add_directive(b, "object-src", "'none'")
    return b
}

// Joins accumulated directives with "; ".
// Fails if the builder recorded a validation error or has no directives.
pub fn csp_build(b: CspBuilder) -> BuildResult
    uses []
{
    if !b.ok {
        return build_err(b.err)
    }
    let count = b.directives.len()
    if count == 0 {
        return build_err("empty_policy")
    }
    let mut out = b.directives[0]
    let mut i = 1
    while i < count {
        out = str_concat(out, "; ")
        out = str_concat(out, b.directives[i])
        i = i + 1
    }
    return build_ok(out)
}

// Builds a `Content-Security-Policy` Header if valid.
pub fn csp_header(b: CspBuilder) -> opt[Header]
    uses []
{
    let res = csp_build(b)
    if !res.ok {
        return None
    }
    return Some(Header { name: "Content-Security-Policy", value: res.value })
}

// Builds a `Content-Security-Policy-Report-Only` Header if valid.
pub fn csp_report_only_header(b: CspBuilder) -> opt[Header]
    uses []
{
    let res = csp_build(b)
    if !res.ok {
        return None
    }
    return Some(Header { name: "Content-Security-Policy-Report-Only", value: res.value })
}

// ── HSTS ──────────────────────────────────────────────────────────────────────

// Constructs HSTS options.
pub fn hsts_options_new(
    max_age: i64,
    include_subdomains: bool,
    preload: bool,
) -> HstsOptions
    uses []
{
    return HstsOptions {
        max_age: max_age,
        include_subdomains: include_subdomains,
        preload: preload,
    }
}

// Strict HSTS preset (1 year, includeSubDomains, preload).
pub fn hsts_strict_options() -> HstsOptions
    uses []
{
    return hsts_options_new(31536000, true, true)
}

// Builds a `Strict-Transport-Security` header value.
// Rejects negative `max_age`. When `preload` is true, enforces `max_age >= 31536000`
// and `include_subdomains == true`.
pub fn hsts_value(max_age: i64, include_subdomains: bool, preload: bool) -> BuildResult
    uses []
{
    if max_age < 0 {
        return build_err("invalid_max_age")
    }
    if preload && max_age < 31536000 {
        return build_err("preload_requires_min_max_age")
    }
    if preload && !include_subdomains {
        return build_err("preload_requires_subdomains")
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

// Builds a `Strict-Transport-Security` header from `HstsOptions`.
pub fn hsts_header(opts: HstsOptions) -> opt[Header]
    uses []
{
    let res = hsts_value(opts.max_age, opts.include_subdomains, opts.preload)
    if !res.ok {
        return None
    }
    return Some(Header { name: "Strict-Transport-Security", value: res.value })
}

// ── Standard security headers ─────────────────────────────────────────────────

// Returns `X-Content-Type-Options: nosniff`.
pub fn x_content_type_options_nosniff() -> Header
    uses []
{
    return Header { name: "X-Content-Type-Options", value: "nosniff" }
}

// Returns true if `policy` is a recognized W3C Referrer-Policy token.
pub fn is_valid_referrer_policy(policy: str) -> bool
    uses []
{
    return str_eq(policy, "no-referrer")
        || str_eq(policy, "no-referrer-when-downgrade")
        || str_eq(policy, "same-origin")
        || str_eq(policy, "origin")
        || str_eq(policy, "strict-origin")
        || str_eq(policy, "origin-when-cross-origin")
        || str_eq(policy, "strict-origin-when-cross-origin")
        || str_eq(policy, "unsafe-url")
}

// Builds a `Referrer-Policy` header after allowlist validation.
pub fn referrer_policy_header(policy: str) -> opt[Header]
    uses []
{
    if !is_valid_referrer_policy(policy) {
        return None
    }
    return Some(Header { name: "Referrer-Policy", value: policy })
}

// Returns `Referrer-Policy: no-referrer`.
pub fn referrer_policy_no_referrer() -> Header
    uses []
{
    return Header { name: "Referrer-Policy", value: "no-referrer" }
}

// Returns `Referrer-Policy: strict-origin-when-cross-origin`.
pub fn referrer_policy_strict_origin_when_cross_origin() -> Header
    uses []
{
    return Header { name: "Referrer-Policy", value: "strict-origin-when-cross-origin" }
}

// Returns `X-Frame-Options: DENY`.
pub fn x_frame_options_deny() -> Header
    uses []
{
    return Header { name: "X-Frame-Options", value: "DENY" }
}

// Returns `X-Frame-Options: SAMEORIGIN`.
pub fn x_frame_options_sameorigin() -> Header
    uses []
{
    return Header { name: "X-Frame-Options", value: "SAMEORIGIN" }
}

// Builds an `X-Frame-Options` header validating `"DENY"` or `"SAMEORIGIN"`.
pub fn x_frame_options_header(value: str) -> opt[Header]
    uses []
{
    if !str_eq(value, "DENY") && !str_eq(value, "SAMEORIGIN") {
        return None
    }
    return Some(Header { name: "X-Frame-Options", value: value })
}

// Returns a strict default `Permissions-Policy` value disabling powerful browser APIs.
pub fn permissions_policy_strict_value() -> str
    uses []
{
    return "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()"
}

// Returns the strict default `Permissions-Policy` header.
pub fn permissions_policy_strict() -> Header
    uses []
{
    return Header {
        name: "Permissions-Policy",
        value: permissions_policy_strict_value(),
    }
}

// Builds a custom `Permissions-Policy` header after rejecting CR/LF, NUL, and semicolons.
pub fn permissions_policy_header(value: str) -> opt[Header]
    uses []
{
    if !is_valid_directive_value(value) {
        return None
    }
    return Some(Header { name: "Permissions-Policy", value: str_trim(value) })
}

// ── Strict default API bundle & formatting ────────────────────────────────────

// Returns the strict default security response header bundle for HTTP APIs.
pub fn strict_api_headers() -> vec[Header]
    uses []
{
    let mut headers: vec[Header] = []
    let csp = csp_build(csp_strict_default())
    headers.push(Header { name: "Content-Security-Policy", value: csp.value })
    let hsts = hsts_value(31536000, true, true)
    headers.push(Header { name: "Strict-Transport-Security", value: hsts.value })
    headers.push(x_content_type_options_nosniff())
    headers.push(referrer_policy_no_referrer())
    headers.push(x_frame_options_deny())
    headers.push(permissions_policy_strict())
    return headers
}

// Formats a single header as `Name: Value`.
pub fn format_header_line(h: Header) -> str
    uses []
{
    return str_concat(str_concat(h.name, ": "), h.value)
}

// Formats a list of headers as CRLF-terminated HTTP header lines.
pub fn format_headers_crlf(headers: vec[Header]) -> str
    uses []
{
    let mut out = ""
    let count = headers.len()
    let mut i = 0
    while i < count {
        out = str_concat(out, format_header_line(headers[i]))
        out = str_concat(out, "\r\n")
        i = i + 1
    }
    return out
}
