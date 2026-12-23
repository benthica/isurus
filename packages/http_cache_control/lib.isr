mod http_cache_control

// RFC 9111 HTTP `Cache-Control` builder, parser, and safety validator.
// Zero-capability (`allow = []`) pure package with strict presets,
// non-negative overflow-safe delta-seconds bounds, conflict detection,
// and CRLF injection guards.

pub struct Header {
    name: str,
    value: str,
}

pub struct BuildResult {
    ok: bool,
    value: str,
    err: str,
}

pub struct CacheDirective {
    name: str,
    has_value: bool,
    value: str,
}

pub struct CacheControlParseResult {
    ok: bool,
    names: vec[str],
    has_values: vec[bool],
    values: vec[str],
    err: str,
}

pub struct CacheControlBuilder {
    is_public: bool,
    is_private: bool,
    no_cache: bool,
    no_store: bool,
    must_revalidate: bool,
    proxy_revalidate: bool,
    no_transform: bool,
    immutable: bool,
    must_understand: bool,
    has_max_age: bool,
    max_age: i64,
    has_s_maxage: bool,
    s_maxage: i64,
    has_stale_while_revalidate: bool,
    stale_while_revalidate: i64,
    has_stale_if_error: bool,
    stale_if_error: i64,
    ok: bool,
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

fn parse_ok(names: vec[str], has_values: vec[bool], values: vec[str]) -> CacheControlParseResult
    uses []
{
    return CacheControlParseResult {
        ok: true,
        names: names,
        has_values: has_values,
        values: values,
        err: "",
    }
}

fn parse_err(code: str) -> CacheControlParseResult
    uses []
{
    let empty_s: vec[str] = []
    let empty_b: vec[bool] = []
    let empty_v: vec[str] = []
    return CacheControlParseResult {
        ok: false,
        names: empty_s,
        has_values: empty_b,
        values: empty_v,
        err: code,
    }
}

// ── Bounds & character guards ─────────────────────────────────────────────────

// Maximum safe delta-seconds value per RFC 9111 §1.2.2 (2^31 - 1, ~68 years).
pub fn max_delta_seconds() -> i64
    uses []
{
    return 2147483647
}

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

// Returns true if `seconds` is within RFC 9111 overflow-safe bounds `[0, 2147483647]`.
pub fn is_valid_delta_seconds(seconds: i64) -> bool
    uses []
{
    return seconds >= 0 && seconds <= 2147483647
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

fn is_ascii_upper_char(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ", ch)
}

fn is_ascii_lower_char(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("abcdefghijklmnopqrstuvwxyz", ch)
}

fn is_ascii_alpha(ch: str) -> bool
    uses []
{
    return is_ascii_lower_char(ch) || is_ascii_upper_char(ch)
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

// Parses an RFC 9111 delta-seconds integer strictly in `[0, 2147483647]`
// without risking arithmetic overflow on arbitrarily long digit strings.
pub fn parse_delta_seconds(raw: str) -> opt[i64]
    uses []
{
    let n = str_len(raw)
    if n == 0 {
        return None
    }
    let max_val = max_delta_seconds()
    let mut acc: i64 = 0
    let mut i = 0
    while i < n {
        let ch = str_slice(raw, i, i + 1)
        let d = digit_value(ch)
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

// Validates an HTTP token (RFC 9110 §5.6.2) for directive names.
pub fn is_valid_token(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return false
    }
    let mut i = 0
    while i < n {
        if !is_token_char(str_slice(s, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

fn is_delta_seconds_directive(lower_name: str) -> bool
    uses []
{
    return str_eq(lower_name, "max-age")
        || str_eq(lower_name, "s-maxage")
        || str_eq(lower_name, "stale-while-revalidate")
        || str_eq(lower_name, "stale-if-error")
        || str_eq(lower_name, "min-fresh")
        || str_eq(lower_name, "max-stale")
}

// ── Builder ───────────────────────────────────────────────────────────────────

// Creates an empty `CacheControlBuilder`.
pub fn cc_new() -> CacheControlBuilder
    uses []
{
    return CacheControlBuilder {
        is_public: false,
        is_private: false,
        no_cache: false,
        no_store: false,
        must_revalidate: false,
        proxy_revalidate: false,
        no_transform: false,
        immutable: false,
        must_understand: false,
        has_max_age: false,
        max_age: 0,
        has_s_maxage: false,
        s_maxage: 0,
        has_stale_while_revalidate: false,
        stale_while_revalidate: 0,
        has_stale_if_error: false,
        stale_if_error: 0,
        ok: true,
        err: "",
    }
}

fn cc_fail(b: CacheControlBuilder, code: str) -> CacheControlBuilder
    uses []
{
    if !b.ok {
        return b
    }
    return CacheControlBuilder {
        is_public: b.is_public,
        is_private: b.is_private,
        no_cache: b.no_cache,
        no_store: b.no_store,
        must_revalidate: b.must_revalidate,
        proxy_revalidate: b.proxy_revalidate,
        no_transform: b.no_transform,
        immutable: b.immutable,
        must_understand: b.must_understand,
        has_max_age: b.has_max_age,
        max_age: b.max_age,
        has_s_maxage: b.has_s_maxage,
        s_maxage: b.s_maxage,
        has_stale_while_revalidate: b.has_stale_while_revalidate,
        stale_while_revalidate: b.stale_while_revalidate,
        has_stale_if_error: b.has_stale_if_error,
        stale_if_error: b.stale_if_error,
        ok: false,
        err: code,
    }
}

pub fn cc_public(b: CacheControlBuilder) -> CacheControlBuilder
    uses []
{
    if !b.ok {
        return b
    }
    if b.is_private {
        return cc_fail(b, "conflict_public_private")
    }
    if b.no_store {
        return cc_fail(b, "conflict_public_no_store")
    }
    return CacheControlBuilder {
        is_public: true,
        is_private: b.is_private,
        no_cache: b.no_cache,
        no_store: b.no_store,
        must_revalidate: b.must_revalidate,
        proxy_revalidate: b.proxy_revalidate,
        no_transform: b.no_transform,
        immutable: b.immutable,
        must_understand: b.must_understand,
        has_max_age: b.has_max_age,
        max_age: b.max_age,
        has_s_maxage: b.has_s_maxage,
        s_maxage: b.s_maxage,
        has_stale_while_revalidate: b.has_stale_while_revalidate,
        stale_while_revalidate: b.stale_while_revalidate,
        has_stale_if_error: b.has_stale_if_error,
        stale_if_error: b.stale_if_error,
        ok: true,
        err: "",
    }
}

pub fn cc_private(b: CacheControlBuilder) -> CacheControlBuilder
    uses []
{
    if !b.ok {
        return b
    }
    if b.is_public {
        return cc_fail(b, "conflict_public_private")
    }
    return CacheControlBuilder {
        is_public: b.is_public,
        is_private: true,
        no_cache: b.no_cache,
        no_store: b.no_store,
        must_revalidate: b.must_revalidate,
        proxy_revalidate: b.proxy_revalidate,
        no_transform: b.no_transform,
        immutable: b.immutable,
        must_understand: b.must_understand,
        has_max_age: b.has_max_age,
        max_age: b.max_age,
        has_s_maxage: b.has_s_maxage,
        s_maxage: b.s_maxage,
        has_stale_while_revalidate: b.has_stale_while_revalidate,
        stale_while_revalidate: b.stale_while_revalidate,
        has_stale_if_error: b.has_stale_if_error,
        stale_if_error: b.stale_if_error,
        ok: true,
        err: "",
    }
}

pub fn cc_no_cache(b: CacheControlBuilder) -> CacheControlBuilder
    uses []
{
    if !b.ok {
        return b
    }
    return CacheControlBuilder {
        is_public: b.is_public,
        is_private: b.is_private,
        no_cache: true,
        no_store: b.no_store,
        must_revalidate: b.must_revalidate,
        proxy_revalidate: b.proxy_revalidate,
        no_transform: b.no_transform,
        immutable: b.immutable,
        must_understand: b.must_understand,
        has_max_age: b.has_max_age,
        max_age: b.max_age,
        has_s_maxage: b.has_s_maxage,
        s_maxage: b.s_maxage,
        has_stale_while_revalidate: b.has_stale_while_revalidate,
        stale_while_revalidate: b.stale_while_revalidate,
        has_stale_if_error: b.has_stale_if_error,
        stale_if_error: b.stale_if_error,
        ok: true,
        err: "",
    }
}

pub fn cc_no_store(b: CacheControlBuilder) -> CacheControlBuilder
    uses []
{
    if !b.ok {
        return b
    }
    if b.is_public {
        return cc_fail(b, "conflict_public_no_store")
    }
    return CacheControlBuilder {
        is_public: b.is_public,
        is_private: b.is_private,
        no_cache: b.no_cache,
        no_store: true,
        must_revalidate: b.must_revalidate,
        proxy_revalidate: b.proxy_revalidate,
        no_transform: b.no_transform,
        immutable: b.immutable,
        must_understand: b.must_understand,
        has_max_age: b.has_max_age,
        max_age: b.max_age,
        has_s_maxage: b.has_s_maxage,
        s_maxage: b.s_maxage,
        has_stale_while_revalidate: b.has_stale_while_revalidate,
        stale_while_revalidate: b.stale_while_revalidate,
        has_stale_if_error: b.has_stale_if_error,
        stale_if_error: b.stale_if_error,
        ok: true,
        err: "",
    }
}

pub fn cc_must_revalidate(b: CacheControlBuilder) -> CacheControlBuilder
    uses []
{
    if !b.ok {
        return b
    }
    return CacheControlBuilder {
        is_public: b.is_public,
        is_private: b.is_private,
        no_cache: b.no_cache,
        no_store: b.no_store,
        must_revalidate: true,
        proxy_revalidate: b.proxy_revalidate,
        no_transform: b.no_transform,
        immutable: b.immutable,
        must_understand: b.must_understand,
        has_max_age: b.has_max_age,
        max_age: b.max_age,
        has_s_maxage: b.has_s_maxage,
        s_maxage: b.s_maxage,
        has_stale_while_revalidate: b.has_stale_while_revalidate,
        stale_while_revalidate: b.stale_while_revalidate,
        has_stale_if_error: b.has_stale_if_error,
        stale_if_error: b.stale_if_error,
        ok: true,
        err: "",
    }
}

pub fn cc_proxy_revalidate(b: CacheControlBuilder) -> CacheControlBuilder
    uses []
{
    if !b.ok {
        return b
    }
    return CacheControlBuilder {
        is_public: b.is_public,
        is_private: b.is_private,
        no_cache: b.no_cache,
        no_store: b.no_store,
        must_revalidate: b.must_revalidate,
        proxy_revalidate: true,
        no_transform: b.no_transform,
        immutable: b.immutable,
        must_understand: b.must_understand,
        has_max_age: b.has_max_age,
        max_age: b.max_age,
        has_s_maxage: b.has_s_maxage,
        s_maxage: b.s_maxage,
        has_stale_while_revalidate: b.has_stale_while_revalidate,
        stale_while_revalidate: b.stale_while_revalidate,
        has_stale_if_error: b.has_stale_if_error,
        stale_if_error: b.stale_if_error,
        ok: true,
        err: "",
    }
}

pub fn cc_no_transform(b: CacheControlBuilder) -> CacheControlBuilder
    uses []
{
    if !b.ok {
        return b
    }
    return CacheControlBuilder {
        is_public: b.is_public,
        is_private: b.is_private,
        no_cache: b.no_cache,
        no_store: b.no_store,
        must_revalidate: b.must_revalidate,
        proxy_revalidate: b.proxy_revalidate,
        no_transform: true,
        immutable: b.immutable,
        must_understand: b.must_understand,
        has_max_age: b.has_max_age,
        max_age: b.max_age,
        has_s_maxage: b.has_s_maxage,
        s_maxage: b.s_maxage,
        has_stale_while_revalidate: b.has_stale_while_revalidate,
        stale_while_revalidate: b.stale_while_revalidate,
        has_stale_if_error: b.has_stale_if_error,
        stale_if_error: b.stale_if_error,
        ok: true,
        err: "",
    }
}

pub fn cc_immutable(b: CacheControlBuilder) -> CacheControlBuilder
    uses []
{
    if !b.ok {
        return b
    }
    return CacheControlBuilder {
        is_public: b.is_public,
        is_private: b.is_private,
        no_cache: b.no_cache,
        no_store: b.no_store,
        must_revalidate: b.must_revalidate,
        proxy_revalidate: b.proxy_revalidate,
        no_transform: b.no_transform,
        immutable: true,
        must_understand: b.must_understand,
        has_max_age: b.has_max_age,
        max_age: b.max_age,
        has_s_maxage: b.has_s_maxage,
        s_maxage: b.s_maxage,
        has_stale_while_revalidate: b.has_stale_while_revalidate,
        stale_while_revalidate: b.stale_while_revalidate,
        has_stale_if_error: b.has_stale_if_error,
        stale_if_error: b.stale_if_error,
        ok: true,
        err: "",
    }
}

pub fn cc_must_understand(b: CacheControlBuilder) -> CacheControlBuilder
    uses []
{
    if !b.ok {
        return b
    }
    return CacheControlBuilder {
        is_public: b.is_public,
        is_private: b.is_private,
        no_cache: b.no_cache,
        no_store: b.no_store,
        must_revalidate: b.must_revalidate,
        proxy_revalidate: b.proxy_revalidate,
        no_transform: b.no_transform,
        immutable: b.immutable,
        must_understand: true,
        has_max_age: b.has_max_age,
        max_age: b.max_age,
        has_s_maxage: b.has_s_maxage,
        s_maxage: b.s_maxage,
        has_stale_while_revalidate: b.has_stale_while_revalidate,
        stale_while_revalidate: b.stale_while_revalidate,
        has_stale_if_error: b.has_stale_if_error,
        stale_if_error: b.stale_if_error,
        ok: true,
        err: "",
    }
}

pub fn cc_max_age(b: CacheControlBuilder, seconds: i64) -> CacheControlBuilder
    uses []
{
    if !b.ok {
        return b
    }
    if seconds < 0 {
        return cc_fail(b, "negative_max_age")
    }
    if seconds > max_delta_seconds() {
        return cc_fail(b, "overflow_max_age")
    }
    return CacheControlBuilder {
        is_public: b.is_public,
        is_private: b.is_private,
        no_cache: b.no_cache,
        no_store: b.no_store,
        must_revalidate: b.must_revalidate,
        proxy_revalidate: b.proxy_revalidate,
        no_transform: b.no_transform,
        immutable: b.immutable,
        must_understand: b.must_understand,
        has_max_age: true,
        max_age: seconds,
        has_s_maxage: b.has_s_maxage,
        s_maxage: b.s_maxage,
        has_stale_while_revalidate: b.has_stale_while_revalidate,
        stale_while_revalidate: b.stale_while_revalidate,
        has_stale_if_error: b.has_stale_if_error,
        stale_if_error: b.stale_if_error,
        ok: true,
        err: "",
    }
}

pub fn cc_s_maxage(b: CacheControlBuilder, seconds: i64) -> CacheControlBuilder
    uses []
{
    if !b.ok {
        return b
    }
    if seconds < 0 {
        return cc_fail(b, "negative_s_maxage")
    }
    if seconds > max_delta_seconds() {
        return cc_fail(b, "overflow_s_maxage")
    }
    return CacheControlBuilder {
        is_public: b.is_public,
        is_private: b.is_private,
        no_cache: b.no_cache,
        no_store: b.no_store,
        must_revalidate: b.must_revalidate,
        proxy_revalidate: b.proxy_revalidate,
        no_transform: b.no_transform,
        immutable: b.immutable,
        must_understand: b.must_understand,
        has_max_age: b.has_max_age,
        max_age: b.max_age,
        has_s_maxage: true,
        s_maxage: seconds,
        has_stale_while_revalidate: b.has_stale_while_revalidate,
        stale_while_revalidate: b.stale_while_revalidate,
        has_stale_if_error: b.has_stale_if_error,
        stale_if_error: b.stale_if_error,
        ok: true,
        err: "",
    }
}

pub fn cc_stale_while_revalidate(b: CacheControlBuilder, seconds: i64) -> CacheControlBuilder
    uses []
{
    if !b.ok {
        return b
    }
    if seconds < 0 {
        return cc_fail(b, "negative_stale_while_revalidate")
    }
    if seconds > max_delta_seconds() {
        return cc_fail(b, "overflow_stale_while_revalidate")
    }
    return CacheControlBuilder {
        is_public: b.is_public,
        is_private: b.is_private,
        no_cache: b.no_cache,
        no_store: b.no_store,
        must_revalidate: b.must_revalidate,
        proxy_revalidate: b.proxy_revalidate,
        no_transform: b.no_transform,
        immutable: b.immutable,
        must_understand: b.must_understand,
        has_max_age: b.has_max_age,
        max_age: b.max_age,
        has_s_maxage: b.has_s_maxage,
        s_maxage: b.s_maxage,
        has_stale_while_revalidate: true,
        stale_while_revalidate: seconds,
        has_stale_if_error: b.has_stale_if_error,
        stale_if_error: b.stale_if_error,
        ok: true,
        err: "",
    }
}

pub fn cc_stale_if_error(b: CacheControlBuilder, seconds: i64) -> CacheControlBuilder
    uses []
{
    if !b.ok {
        return b
    }
    if seconds < 0 {
        return cc_fail(b, "negative_stale_if_error")
    }
    if seconds > max_delta_seconds() {
        return cc_fail(b, "overflow_stale_if_error")
    }
    return CacheControlBuilder {
        is_public: b.is_public,
        is_private: b.is_private,
        no_cache: b.no_cache,
        no_store: b.no_store,
        must_revalidate: b.must_revalidate,
        proxy_revalidate: b.proxy_revalidate,
        no_transform: b.no_transform,
        immutable: b.immutable,
        must_understand: b.must_understand,
        has_max_age: b.has_max_age,
        max_age: b.max_age,
        has_s_maxage: b.has_s_maxage,
        s_maxage: b.s_maxage,
        has_stale_while_revalidate: b.has_stale_while_revalidate,
        stale_while_revalidate: b.stale_while_revalidate,
        has_stale_if_error: true,
        stale_if_error: seconds,
        ok: true,
        err: "",
    }
}

// Validates a `CacheControlBuilder` and returns the canonical comma-separated header value.
pub fn cc_build(b: CacheControlBuilder) -> BuildResult
    uses []
{
    if !b.ok {
        return build_err(b.err)
    }
    if b.is_public && b.is_private {
        return build_err("conflict_public_private")
    }
    if b.is_public && b.no_store {
        return build_err("conflict_public_no_store")
    }
    if b.has_max_age && !is_valid_delta_seconds(b.max_age) {
        return build_err("invalid_max_age")
    }
    if b.has_s_maxage && !is_valid_delta_seconds(b.s_maxage) {
        return build_err("invalid_s_maxage")
    }
    if b.has_stale_while_revalidate && !is_valid_delta_seconds(b.stale_while_revalidate) {
        return build_err("invalid_stale_while_revalidate")
    }
    if b.has_stale_if_error && !is_valid_delta_seconds(b.stale_if_error) {
        return build_err("invalid_stale_if_error")
    }

    let mut parts: vec[str] = []
    if b.is_public {
        parts.push("public")
    }
    if b.is_private {
        parts.push("private")
    }
    if b.no_store {
        parts.push("no-store")
    }
    if b.no_cache {
        parts.push("no-cache")
    }
    if b.must_understand {
        parts.push("must-understand")
    }
    if b.must_revalidate {
        parts.push("must-revalidate")
    }
    if b.proxy_revalidate {
        parts.push("proxy-revalidate")
    }
    if b.no_transform {
        parts.push("no-transform")
    }
    if b.has_max_age {
        parts.push(str_concat("max-age=", i64_to_str(b.max_age)))
    }
    if b.has_s_maxage {
        parts.push(str_concat("s-maxage=", i64_to_str(b.s_maxage)))
    }
    if b.has_stale_while_revalidate {
        parts.push(str_concat("stale-while-revalidate=", i64_to_str(b.stale_while_revalidate)))
    }
    if b.has_stale_if_error {
        parts.push(str_concat("stale-if-error=", i64_to_str(b.stale_if_error)))
    }
    if b.immutable {
        parts.push("immutable")
    }

    let count = parts.len()
    if count == 0 {
        return build_err("empty_policy")
    }
    let mut out = parts[0]
    let mut i = 1
    while i < count {
        out = str_concat(out, ", ")
        out = str_concat(out, parts[i])
        i = i + 1
    }
    return build_ok(out)
}

// Builds a `Cache-Control` Header if valid.
pub fn cc_header(b: CacheControlBuilder) -> opt[Header]
    uses []
{
    let res = cc_build(b)
    if !res.ok {
        return None
    }
    return Some(Header { name: "Cache-Control", value: res.value })
}

// ── Strict presets ────────────────────────────────────────────────────────────

// Strict preset for sensitive/personalized responses:
// `private, no-store, no-cache, must-revalidate, max-age=0`
pub fn no_store_private() -> CacheControlBuilder
    uses []
{
    let mut b = cc_new()
    b = cc_private(b)
    b = cc_no_store(b)
    b = cc_no_cache(b)
    b = cc_must_revalidate(b)
    b = cc_max_age(b, 0)
    return b
}

// Preset for content-hashed static assets:
// `public, max-age=<max_age>, immutable`
pub fn immutable_asset(max_age: i64) -> CacheControlBuilder
    uses []
{
    let mut b = cc_new()
    b = cc_public(b)
    b = cc_max_age(b, max_age)
    b = cc_immutable(b)
    return b
}

// Convenience preset for content-hashed assets with 1-year TTL (31536000s).
pub fn immutable_asset_one_year() -> CacheControlBuilder
    uses []
{
    return immutable_asset(31536000)
}

// Preset for shared/public cacheable responses that must revalidate after expiry:
// `public, must-revalidate, max-age=<max_age>, s-maxage=<s_maxage>`
pub fn revalidate_public(max_age: i64, s_maxage: i64) -> CacheControlBuilder
    uses []
{
    let mut b = cc_new()
    b = cc_public(b)
    b = cc_must_revalidate(b)
    b = cc_max_age(b, max_age)
    b = cc_s_maxage(b, s_maxage)
    return b
}

pub fn no_store_private_header() -> Header
    uses []
{
    let res = cc_build(no_store_private())
    return Header { name: "Cache-Control", value: res.value }
}

pub fn immutable_asset_header(max_age: i64) -> opt[Header]
    uses []
{
    return cc_header(immutable_asset(max_age))
}

pub fn revalidate_public_header(max_age: i64, s_maxage: i64) -> opt[Header]
    uses []
{
    return cc_header(revalidate_public(max_age, s_maxage))
}

// ── Header parser & safety validator ──────────────────────────────────────────

fn find_first_eq(s: str) -> i64
    uses []
{
    let n = str_len(s)
    let mut i = 0
    while i < n {
        if str_eq(str_slice(s, i, i + 1), "=") {
            return i
        }
        i = i + 1
    }
    return -1
}

// Splits a header value on `,` outside double-quoted strings.
// Returns `ok = false` on unclosed quotes.
fn split_directives_raw(s: str) -> vec[str]
    uses []
{
    let mut parts: vec[str] = []
    let n = str_len(s)
    let mut in_quotes = false
    let mut escaped = false
    let mut start = 0
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if in_quotes {
            if escaped {
                escaped = false
            } else if str_eq(ch, "\\") {
                escaped = true
            } else if str_eq(ch, "\"") {
                in_quotes = false
            }
        } else {
            if str_eq(ch, "\"") {
                in_quotes = true
            } else if str_eq(ch, ",") {
                parts.push(str_slice(s, start, i))
                start = i + 1
            }
        }
        i = i + 1
    }
    parts.push(str_slice(s, start, n))
    return parts
}

fn has_unclosed_quote(s: str) -> bool
    uses []
{
    let n = str_len(s)
    let mut in_quotes = false
    let mut escaped = false
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if in_quotes {
            if escaped {
                escaped = false
            } else if str_eq(ch, "\\") {
                escaped = true
            } else if str_eq(ch, "\"") {
                in_quotes = false
            }
        } else {
            if str_eq(ch, "\"") {
                in_quotes = true
            }
        }
        i = i + 1
    }
    return in_quotes
}

fn strip_outer_quotes(s: str) -> str
    uses []
{
    let n = str_len(s)
    if n >= 2 && str_eq(str_slice(s, 0, 1), "\"") && str_eq(str_slice(s, n - 1, n), "\"") {
        return str_slice(s, 1, n - 1)
    }
    return s
}

fn list_has_name(names: vec[str], target: str) -> bool
    uses []
{
    let target_l = ascii_lower(target)
    let count = names.len()
    let mut i = 0
    while i < count {
        if str_eq(ascii_lower(names[i]), target_l) {
            return true
        }
        i = i + 1
    }
    return false
}

// Parses and validates an RFC 9111 `Cache-Control` header value.
// Rejects CR/LF injection, unclosed quotes, invalid directive tokens,
// negative/overflowing delta-seconds, and conflicting directives
// (`public`+`private`, `public`+`no-store`).
pub fn parse_cache_control(header_value: str) -> CacheControlParseResult
    uses []
{
    if has_crlf(header_value) {
        return parse_err("crlf_injection")
    }
    let trimmed_all = str_trim(header_value)
    if str_len(trimmed_all) == 0 {
        return parse_err("empty_header")
    }
    if has_unclosed_quote(trimmed_all) {
        return parse_err("unclosed_quote")
    }

    let raw_parts = split_directives_raw(trimmed_all)
    let mut names: vec[str] = []
    let mut has_values: vec[bool] = []
    let mut values: vec[str] = []
    let count = raw_parts.len()
    let mut i = 0
    while i < count {
        let item = str_trim(raw_parts[i])
        if str_len(item) > 0 {
            let eq_idx = find_first_eq(item)
            if eq_idx < 0 {
                let name = ascii_lower(item)
                if !is_valid_token(name) {
                    return parse_err("invalid_directive_name")
                }
                names.push(name)
                has_values.push(false)
                values.push("")
            } else {
                let name = ascii_lower(str_trim(str_slice(item, 0, eq_idx)))
                if !is_valid_token(name) {
                    return parse_err("invalid_directive_name")
                }
                let raw_val = str_trim(str_slice(item, eq_idx + 1, str_len(item)))
                if str_len(raw_val) == 0 {
                    return parse_err("empty_directive_value")
                }
                let unquoted = strip_outer_quotes(raw_val)
                if is_delta_seconds_directive(name) {
                    match parse_delta_seconds(unquoted) {
                        Some(_) => {},
                        None => return parse_err("invalid_delta_seconds"),
                    }
                }
                names.push(name)
                has_values.push(true)
                values.push(unquoted)
            }
        }
        i = i + 1
    }

    if names.len() == 0 {
        return parse_err("empty_header")
    }

    let has_pub = list_has_name(names, "public")
    let has_priv = list_has_name(names, "private")
    let has_ns = list_has_name(names, "no-store")
    if has_pub && has_priv {
        return parse_err("conflict_public_private")
    }
    if has_pub && has_ns {
        return parse_err("conflict_public_no_store")
    }

    return parse_ok(names, has_values, values)
}

// Validates a raw `Cache-Control` header value string.
pub fn validate_cache_control_header(header_value: str) -> BuildResult
    uses []
{
    let parsed = parse_cache_control(header_value)
    if !parsed.ok {
        return build_err(parsed.err)
    }
    return build_ok(str_trim(header_value))
}

// ── Query helpers ─────────────────────────────────────────────────────────────

// Returns the number of parsed directives.
pub fn directive_count(parsed: CacheControlParseResult) -> i64
    uses []
{
    if !parsed.ok {
        return 0
    }
    return parsed.names.len()
}

// Returns true if the parsed header contains `name` (case-insensitive).
pub fn has_directive(parsed: CacheControlParseResult, name: str) -> bool
    uses []
{
    if !parsed.ok {
        return false
    }
    return list_has_name(parsed.names, name)
}

// Returns the value of directive `name` (case-insensitive) if present with a value.
pub fn get_directive_value(parsed: CacheControlParseResult, name: str) -> opt[str]
    uses []
{
    if !parsed.ok {
        return None
    }
    let target_l = ascii_lower(name)
    let count = parsed.names.len()
    let mut i = 0
    while i < count {
        if str_eq(ascii_lower(parsed.names[i]), target_l) && parsed.has_values[i] {
            return Some(parsed.values[i])
        }
        i = i + 1
    }
    return None
}

// Returns the parsed overflow-safe delta-seconds value of `name` (case-insensitive).
pub fn get_delta_seconds(parsed: CacheControlParseResult, name: str) -> opt[i64]
    uses []
{
    match get_directive_value(parsed, name) {
        Some(v) => return parse_delta_seconds(v),
        None => return None,
    }
}

// Returns true if the parsed header explicitly marks the response `public`
// without `private` or `no-store`.
pub fn is_cacheable_public(parsed: CacheControlParseResult) -> bool
    uses []
{
    return parsed.ok
        && has_directive(parsed, "public")
        && !has_directive(parsed, "private")
        && !has_directive(parsed, "no-store")
}

// Returns true if the parsed header contains `no-store`.
pub fn is_no_store(parsed: CacheControlParseResult) -> bool
    uses []
{
    return parsed.ok && has_directive(parsed, "no-store")
}

// Returns true if the parsed header contains `immutable`.
pub fn is_immutable(parsed: CacheControlParseResult) -> bool
    uses []
{
    return parsed.ok && has_directive(parsed, "immutable")
}

// Formats a single header as `Name: Value`.
pub fn format_header_line(h: Header) -> str
    uses []
{
    return str_concat(str_concat(h.name, ": "), h.value)
}
