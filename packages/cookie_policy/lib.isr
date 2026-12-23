mod cookie_policy

// Secure Set-Cookie builder and Cookie request header parser.
// Zero-capability (`allow = []`) pure package with strict attribute validation,
// RFC 6265bis prefix enforcement (`__Host-`, `__Secure-`), and CRLF/semicolon
// injection guards.

pub struct Header {
    name: str,
    value: str,
}

pub struct BuildResult {
    ok: bool,
    value: str,
    err: str,
}

pub struct CookiePair {
    name: str,
    value: str,
}

pub struct SetCookieOptions {
    name: str,
    value: str,
    path: str,
    domain: str,
    max_age: opt[i64],
    secure: bool,
    http_only: bool,
    same_site: str,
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

// Returns true if `s` contains CR, LF, or semicolon characters.
pub fn has_injection(s: str) -> bool
    uses []
{
    return has_crlf(s) || str_contains(s, ";")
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

fn is_token_symbol(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("!#$%&'*+-.^_`|~", ch)
}

fn is_rfc6265_token_char(ch: str) -> bool
    uses []
{
    return is_ascii_alpha(ch) || is_ascii_digit(ch) || is_token_symbol(ch)
}

// Validates a cookie name as a non-empty RFC 6265 token.
// Rejects CR/LF, semicolons, spaces, `=`, quotes, and other separator chars.
pub fn is_valid_cookie_name(name: str) -> bool
    uses []
{
    let n = str_len(name)
    if n == 0 {
        return false
    }
    if has_injection(name) {
        return false
    }
    let mut i = 0
    while i < n {
        if !is_rfc6265_token_char(str_slice(name, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

// Validates a cookie value strictly.
// Allows empty string (e.g. for cookie deletion).
// Rejects CR/LF, semicolons, spaces, tabs, commas, double quotes, and backslashes.
pub fn is_valid_cookie_value(val: str) -> bool
    uses []
{
    if has_injection(val) {
        return false
    }
    if str_contains(val, " ") || str_contains(val, "\t")
        || str_contains(val, ",") || str_contains(val, "\"")
        || str_contains(val, "\\")
    {
        return false
    }
    return true
}

// Validates a cookie `Path` attribute.
// Empty string means omit `Path`. Non-empty paths must start with `/` and be
// free of CR/LF and semicolons.
pub fn is_valid_path(path: str) -> bool
    uses []
{
    if str_len(path) == 0 {
        return true
    }
    if has_injection(path) {
        return false
    }
    return starts_with(path, "/")
}

// Validates a cookie `Domain` attribute.
// Empty string means omit `Domain`. Non-empty domains may contain only
// `[A-Za-z0-9.-]`, must not start or end with `-`, and must not be `.` or `..`.
pub fn is_valid_domain(domain: str) -> bool
    uses []
{
    let n = str_len(domain)
    if n == 0 {
        return true
    }
    if has_injection(domain) || str_contains(domain, " ") || str_contains(domain, "/") {
        return false
    }
    if str_eq(domain, ".") || str_eq(domain, "..") {
        return false
    }
    if starts_with(domain, "-") || ends_with(domain, "-") {
        return false
    }
    let mut i = 0
    while i < n {
        let ch = str_slice(domain, i, i + 1)
        if !is_ascii_alpha(ch) && !is_ascii_digit(ch) && !str_eq(ch, ".") && !str_eq(ch, "-") {
            return false
        }
        i = i + 1
    }
    return true
}

// Returns true if `same_site` is empty (omitted) or one of `"Strict"`, `"Lax"`, `"None"`.
pub fn is_valid_same_site(same_site: str) -> bool
    uses []
{
    return str_eq(same_site, "")
        || str_eq(same_site, "Strict")
        || str_eq(same_site, "Lax")
        || str_eq(same_site, "None")
}

// ── Constructors ──────────────────────────────────────────────────────────────

// Constructs `SetCookieOptions` explicitly.
pub fn cookie_options_new(
    name: str,
    value: str,
    path: str,
    domain: str,
    max_age: opt[i64],
    secure: bool,
    http_only: bool,
    same_site: str,
) -> SetCookieOptions
    uses []
{
    return SetCookieOptions {
        name: name,
        value: value,
        path: path,
        domain: domain,
        max_age: max_age,
        secure: secure,
        http_only: http_only,
        same_site: same_site,
    }
}

// Strict session cookie preset: `Path=/`, `HttpOnly`, `Secure`, `SameSite=Strict`.
pub fn session_cookie_options(name: str, value: str) -> SetCookieOptions
    uses []
{
    return cookie_options_new(name, value, "/", "", None, true, true, "Strict")
}

// Strict `__Host-` session cookie preset: adds `__Host-` prefix if absent,
// sets `Path=/`, no `Domain`, `HttpOnly`, `Secure`, `SameSite=Strict`.
pub fn host_session_cookie_options(name: str, value: str) -> SetCookieOptions
    uses []
{
    let mut full_name = name
    if !starts_with(name, "__Host-") {
        full_name = str_concat("__Host-", name)
    }
    return cookie_options_new(full_name, value, "/", "", None, true, true, "Strict")
}

// Options to expire/clear a cookie (`value=""`, `Max-Age=0`).
pub fn delete_cookie_options(
    name: str,
    path: str,
    domain: str,
    secure: bool,
    http_only: bool,
    same_site: str,
) -> SetCookieOptions
    uses []
{
    return cookie_options_new(name, "", path, domain, Some(0), secure, http_only, same_site)
}

// ── Set-Cookie builder ────────────────────────────────────────────────────────

// Validates `opts` and builds a `Set-Cookie` header value.
// Enforces:
// - RFC 6265 token cookie name and injection-free value/path/domain
// - `SameSite` in `"" | "Strict" | "Lax" | "None"`
// - `Max-Age >= 0` when provided
// - `SameSite=None` requires `Secure`
// - `__Secure-` prefix requires `Secure`
// - `__Host-` prefix requires `Secure`, `Path=/`, and no `Domain`
pub fn build_set_cookie_value(opts: SetCookieOptions) -> BuildResult
    uses []
{
    if !is_valid_cookie_name(opts.name) {
        return build_err("invalid_name")
    }
    if !is_valid_cookie_value(opts.value) {
        return build_err("invalid_value")
    }
    if !is_valid_path(opts.path) {
        return build_err("invalid_path")
    }
    if !is_valid_domain(opts.domain) {
        return build_err("invalid_domain")
    }
    if !is_valid_same_site(opts.same_site) {
        return build_err("invalid_same_site")
    }
    match opts.max_age {
        Some(age) => {
            if age < 0 {
                return build_err("invalid_max_age")
            }
        },
        None => {},
    }
    if str_eq(opts.same_site, "None") && !opts.secure {
        return build_err("samesite_none_requires_secure")
    }
    if starts_with(opts.name, "__Secure-") && !opts.secure {
        return build_err("secure_prefix_requires_secure")
    }
    if starts_with(opts.name, "__Host-") {
        if !opts.secure {
            return build_err("host_prefix_requires_secure")
        }
        if !str_eq(opts.path, "/") {
            return build_err("host_prefix_requires_root_path")
        }
        if str_len(opts.domain) > 0 {
            return build_err("host_prefix_forbids_domain")
        }
    }

    let mut out = str_concat(str_concat(opts.name, "="), opts.value)
    if str_len(opts.path) > 0 {
        out = str_concat(str_concat(out, "; Path="), opts.path)
    }
    if str_len(opts.domain) > 0 {
        out = str_concat(str_concat(out, "; Domain="), opts.domain)
    }
    match opts.max_age {
        Some(age) => {
            out = str_concat(str_concat(out, "; Max-Age="), i64_to_str(age))
        },
        None => {},
    }
    if opts.http_only {
        out = str_concat(out, "; HttpOnly")
    }
    if opts.secure {
        out = str_concat(out, "; Secure")
    }
    if str_len(opts.same_site) > 0 {
        out = str_concat(str_concat(out, "; SameSite="), opts.same_site)
    }
    return build_ok(out)
}

// Builds a `Set-Cookie` Header if `opts` passes all validation rules.
pub fn set_cookie_header(opts: SetCookieOptions) -> opt[Header]
    uses []
{
    let res = build_set_cookie_value(opts)
    if !res.ok {
        return None
    }
    return Some(Header { name: "Set-Cookie", value: res.value })
}

// Formats a Header as `Name: Value`.
pub fn format_header_line(h: Header) -> str
    uses []
{
    return str_concat(str_concat(h.name, ": "), h.value)
}

// ── Cookie request header parser & lookup ─────────────────────────────────────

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

// Parses a `Cookie` request header value into validated `CookiePair` entries.
// Fails closed (returns empty vec) if the header contains CR or LF characters.
// Skips empty segments, segments without `=`, and pairs with invalid names.
pub fn parse_cookie_header(header_value: str) -> vec[CookiePair]
    uses []
{
    let mut pairs: vec[CookiePair] = []
    if str_len(header_value) == 0 || has_crlf(header_value) {
        return pairs
    }

    let n = str_len(header_value)
    let mut start = 0
    let mut i = 0
    while i <= n {
        let at_end = i == n
        let mut is_sep = at_end
        if !at_end {
            is_sep = str_eq(str_slice(header_value, i, i + 1), ";")
        }
        if is_sep {
            let segment = str_trim(str_slice(header_value, start, i))
            if str_len(segment) > 0 {
                let eq_idx = find_char_index(segment, "=")
                if eq_idx > 0 {
                    let name = str_trim(str_slice(segment, 0, eq_idx))
                    let val = str_trim(str_slice(segment, eq_idx + 1, str_len(segment)))
                    if is_valid_cookie_name(name) && !has_injection(val) {
                        pairs.push(CookiePair { name: name, value: val })
                    }
                }
            }
            start = i + 1
        }
        i = i + 1
    }
    return pairs
}

// Looks up the first cookie matching `name` (case-sensitive) in parsed pairs.
pub fn get_cookie_from_pairs(pairs: vec[CookiePair], name: str) -> opt[str]
    uses []
{
    let count = pairs.len()
    let mut i = 0
    while i < count {
        if str_eq(pairs[i].name, name) {
            return Some(pairs[i].value)
        }
        i = i + 1
    }
    return None
}

// Parses a `Cookie` header value and returns the first matching value for `name`.
pub fn get_cookie(header_value: str, name: str) -> opt[str]
    uses []
{
    return get_cookie_from_pairs(parse_cookie_header(header_value), name)
}

// Returns true if `header_value` contains a valid cookie named `name`.
pub fn has_cookie(header_value: str, name: str) -> bool
    uses []
{
    match get_cookie(header_value, name) {
        Some(_) => return true,
        None => return false,
    }
}
