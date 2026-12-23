mod mime_sniff

// Pure zero-capability safe upload MIME allowlist, nosniff policy, and
// Content-Disposition filename sanitizer for Isurus.
//
// Security properties:
// - Zero capabilities (`uses []` / `[policy] allow = []`)
// - Extension -> MIME allowlist lookup with explicit active-content denial
// - Denies dangerous active content types (`text/html`, `application/xhtml+xml`,
//   `image/svg+xml`, `application/javascript`, `text/javascript`, etc.)
// - Strict `Content-Disposition: attachment; filename="..."` sanitization
//   (strips path separators, `..`, quotes, semicolons, control chars, CRLF)
// - Strict `X-Content-Type-Options: nosniff` header validation
// - Fail-closed CRLF and control-character rejection on header/MIME inputs

pub struct MimeLookupResult {
    ok: bool,
    mime: str,
    error: str,
}

pub struct MimeCheckResult {
    ok: bool,
    mime: str,
    error: str,
}

pub struct DispositionResult {
    ok: bool,
    filename: str,
    header_value: str,
    error: str,
}

pub struct NosniffResult {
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

fn has_control_char(s: str) -> bool
    uses []
{
    let n = str_len(s)
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        let c = ascii_code(ch)
        if c < 32 || c > 126 {
            return true
        }
        i = i + 1
    }
    return false
}

fn trim_ows(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut start = 0
    while start < n {
        let ch = str_slice(s, start, start + 1)
        if str_eq(ch, " ") || str_eq(ch, "\t") {
            start = start + 1
        } else {
            break
        }
    }
    let mut end = n
    while end > start {
        let ch = str_slice(s, end - 1, end)
        if str_eq(ch, " ") || str_eq(ch, "\t") {
            end = end - 1
        } else {
            break
        }
    }
    return str_slice(s, start, end)
}

fn is_mime_tchar(ch: str) -> bool
    uses []
{
    let c = ascii_code(ch)
    if c >= 48 && c <= 57 { return true }
    if c >= 65 && c <= 90 { return true }
    if c >= 97 && c <= 122 { return true }
    if c == 33 || c == 35 || c == 36 || c == 38 || c == 43 || c == 45 || c == 46 || c == 94 || c == 95 { return true }
    return false
}

fn is_valid_mime_token(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return false
    }
    let mut i = 0
    while i < n {
        if !is_mime_tchar(str_slice(s, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

fn is_safe_filename_char(ch: str) -> bool
    uses []
{
    let c = ascii_code(ch)
    if c >= 48 && c <= 57 { return true }
    if c >= 65 && c <= 90 { return true }
    if c >= 97 && c <= 122 { return true }
    if c == 32 || c == 45 || c == 46 || c == 95 { return true }
    return false
}

fn normalize_mime_base(raw: str) -> str
    uses []
{
    let n = str_len(raw)
    let mut end = n
    let mut i = 0
    while i < n {
        if str_eq(str_slice(raw, i, i + 1), ";") {
            end = i
            break
        }
        i = i + 1
    }
    return to_lower_ascii(trim_ows(str_slice(raw, 0, end)))
}

fn is_valid_mime_type(mime: str) -> bool
    uses []
{
    let n = str_len(mime)
    let mut slash = -1
    let mut i = 0
    while i < n {
        if str_eq(str_slice(mime, i, i + 1), "/") {
            if slash != -1 {
                return false
            }
            slash = i
        }
        i = i + 1
    }
    if slash <= 0 || slash >= n - 1 {
        return false
    }
    let media_type = str_slice(mime, 0, slash)
    let subtype = str_slice(mime, slash + 1, n)
    return is_valid_mime_token(media_type) && is_valid_mime_token(subtype)
}

fn is_denied_active_mime_norm(norm: str) -> bool
    uses []
{
    if str_eq(norm, "text/html") { return true }
    if str_eq(norm, "application/xhtml+xml") { return true }
    if str_eq(norm, "image/svg+xml") { return true }
    if str_eq(norm, "application/javascript") { return true }
    if str_eq(norm, "text/javascript") { return true }
    if str_eq(norm, "application/x-javascript") { return true }
    if str_eq(norm, "application/ecmascript") { return true }
    if str_eq(norm, "text/ecmascript") { return true }
    if str_eq(norm, "text/xml") { return true }
    if str_eq(norm, "application/xml") { return true }
    return false
}

fn is_allowlisted_mime_norm(norm: str) -> bool
    uses []
{
    if str_eq(norm, "image/png") { return true }
    if str_eq(norm, "image/jpeg") { return true }
    if str_eq(norm, "image/gif") { return true }
    if str_eq(norm, "image/webp") { return true }
    if str_eq(norm, "image/avif") { return true }
    if str_eq(norm, "image/bmp") { return true }
    if str_eq(norm, "image/x-icon") { return true }
    if str_eq(norm, "application/pdf") { return true }
    if str_eq(norm, "text/plain") { return true }
    if str_eq(norm, "text/csv") { return true }
    if str_eq(norm, "application/json") { return true }
    if str_eq(norm, "text/markdown") { return true }
    if str_eq(norm, "application/rtf") { return true }
    if str_eq(norm, "application/msword") { return true }
    if str_eq(norm, "application/vnd.openxmlformats-officedocument.wordprocessingml.document") { return true }
    if str_eq(norm, "application/vnd.ms-excel") { return true }
    if str_eq(norm, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet") { return true }
    if str_eq(norm, "application/vnd.ms-powerpoint") { return true }
    if str_eq(norm, "application/vnd.openxmlformats-officedocument.presentationml.presentation") { return true }
    if str_eq(norm, "application/zip") { return true }
    if str_eq(norm, "application/gzip") { return true }
    if str_eq(norm, "audio/mpeg") { return true }
    if str_eq(norm, "audio/wav") { return true }
    if str_eq(norm, "audio/ogg") { return true }
    if str_eq(norm, "video/mp4") { return true }
    if str_eq(norm, "video/webm") { return true }
    return false
}

fn is_denied_active_ext_norm(ext: str) -> bool
    uses []
{
    if str_eq(ext, "html") { return true }
    if str_eq(ext, "htm") { return true }
    if str_eq(ext, "xhtml") { return true }
    if str_eq(ext, "xht") { return true }
    if str_eq(ext, "svg") { return true }
    if str_eq(ext, "svgz") { return true }
    if str_eq(ext, "js") { return true }
    if str_eq(ext, "mjs") { return true }
    if str_eq(ext, "cjs") { return true }
    if str_eq(ext, "xml") { return true }
    if str_eq(ext, "xsl") { return true }
    if str_eq(ext, "xslt") { return true }
    return false
}

fn strip_dir_prefix(path: str) -> str
    uses []
{
    let n = str_len(path)
    let mut start = 0
    let mut i = 0
    while i < n {
        let ch = str_slice(path, i, i + 1)
        if str_eq(ch, "/") || str_eq(ch, "\\") {
            start = i + 1
        }
        i = i + 1
    }
    return str_slice(path, start, n)
}

fn extract_extension(filename: str) -> str
    uses []
{
    let base = strip_dir_prefix(filename)
    let n = str_len(base)
    let mut dot = -1
    let mut i = 0
    while i < n {
        if str_eq(str_slice(base, i, i + 1), ".") {
            dot = i
        }
        i = i + 1
    }
    if dot <= 0 || dot >= n - 1 {
        return ""
    }
    return to_lower_ascii(str_slice(base, dot + 1, n))
}

fn collapse_dotdot(s: str) -> str
    uses []
{
    let mut cur = s
    while str_contains(cur, "..") {
        let n = str_len(cur)
        let mut out = ""
        let mut i = 0
        while i < n {
            if i + 1 < n && str_eq(str_slice(cur, i, i + 1), ".") && str_eq(str_slice(cur, i + 1, i + 2), ".") {
                i = i + 2
            } else {
                out = str_concat(out, str_slice(cur, i, i + 1))
                i = i + 1
            }
        }
        cur = out
    }
    return cur
}

fn trim_filename_edges(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut start = 0
    while start < n {
        let ch = str_slice(s, start, start + 1)
        if str_eq(ch, " ") || str_eq(ch, ".") {
            start = start + 1
        } else {
            break
        }
    }
    let mut end = n
    while end > start {
        let ch = str_slice(s, end - 1, end)
        if str_eq(ch, " ") || str_eq(ch, ".") {
            end = end - 1
        } else {
            break
        }
    }
    return str_slice(s, start, end)
}

// Returns true if the MIME type is a dangerous active content type that must
// never be served inline or accepted for untrusted user uploads.
pub fn is_dangerous_mime(mime: str) -> bool
    uses []
{
    if has_crlf(mime) || has_control_char(mime) {
        return true
    }
    let norm = normalize_mime_base(mime)
    return is_denied_active_mime_norm(norm)
}

// Looks up an allowlisted MIME type by extension (with or without leading `.`).
pub fn lookup_mime_by_ext(ext: str) -> MimeLookupResult
    uses []
{
    if has_crlf(ext) {
        return MimeLookupResult { ok: false, mime: "", error: "crlf_injection" }
    }
    if has_control_char(ext) {
        return MimeLookupResult { ok: false, mime: "", error: "control_char" }
    }
    let mut norm = to_lower_ascii(trim_ows(ext))
    if str_len(norm) > 0 && str_eq(str_slice(norm, 0, 1), ".") {
        norm = str_slice(norm, 1, str_len(norm))
    }
    if str_len(norm) == 0 {
        return MimeLookupResult { ok: false, mime: "", error: "no_extension" }
    }
    if is_denied_active_ext_norm(norm) {
        return MimeLookupResult { ok: false, mime: "", error: "denied_active_content" }
    }
    if str_eq(norm, "png") { return MimeLookupResult { ok: true, mime: "image/png", error: "" } }
    if str_eq(norm, "jpg") || str_eq(norm, "jpeg") { return MimeLookupResult { ok: true, mime: "image/jpeg", error: "" } }
    if str_eq(norm, "gif") { return MimeLookupResult { ok: true, mime: "image/gif", error: "" } }
    if str_eq(norm, "webp") { return MimeLookupResult { ok: true, mime: "image/webp", error: "" } }
    if str_eq(norm, "avif") { return MimeLookupResult { ok: true, mime: "image/avif", error: "" } }
    if str_eq(norm, "bmp") { return MimeLookupResult { ok: true, mime: "image/bmp", error: "" } }
    if str_eq(norm, "ico") { return MimeLookupResult { ok: true, mime: "image/x-icon", error: "" } }
    if str_eq(norm, "pdf") { return MimeLookupResult { ok: true, mime: "application/pdf", error: "" } }
    if str_eq(norm, "txt") { return MimeLookupResult { ok: true, mime: "text/plain", error: "" } }
    if str_eq(norm, "csv") { return MimeLookupResult { ok: true, mime: "text/csv", error: "" } }
    if str_eq(norm, "json") { return MimeLookupResult { ok: true, mime: "application/json", error: "" } }
    if str_eq(norm, "md") { return MimeLookupResult { ok: true, mime: "text/markdown", error: "" } }
    if str_eq(norm, "rtf") { return MimeLookupResult { ok: true, mime: "application/rtf", error: "" } }
    if str_eq(norm, "doc") { return MimeLookupResult { ok: true, mime: "application/msword", error: "" } }
    if str_eq(norm, "docx") { return MimeLookupResult { ok: true, mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", error: "" } }
    if str_eq(norm, "xls") { return MimeLookupResult { ok: true, mime: "application/vnd.ms-excel", error: "" } }
    if str_eq(norm, "xlsx") { return MimeLookupResult { ok: true, mime: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", error: "" } }
    if str_eq(norm, "ppt") { return MimeLookupResult { ok: true, mime: "application/vnd.ms-powerpoint", error: "" } }
    if str_eq(norm, "pptx") { return MimeLookupResult { ok: true, mime: "application/vnd.openxmlformats-officedocument.presentationml.presentation", error: "" } }
    if str_eq(norm, "zip") { return MimeLookupResult { ok: true, mime: "application/zip", error: "" } }
    if str_eq(norm, "gz") { return MimeLookupResult { ok: true, mime: "application/gzip", error: "" } }
    if str_eq(norm, "mp3") { return MimeLookupResult { ok: true, mime: "audio/mpeg", error: "" } }
    if str_eq(norm, "wav") { return MimeLookupResult { ok: true, mime: "audio/wav", error: "" } }
    if str_eq(norm, "ogg") { return MimeLookupResult { ok: true, mime: "audio/ogg", error: "" } }
    if str_eq(norm, "mp4") { return MimeLookupResult { ok: true, mime: "video/mp4", error: "" } }
    if str_eq(norm, "webm") { return MimeLookupResult { ok: true, mime: "video/webm", error: "" } }
    return MimeLookupResult { ok: false, mime: "", error: "unknown_extension" }
}

// Looks up an allowlisted MIME type from a filename's extension.
pub fn lookup_mime_for_filename(filename: str) -> MimeLookupResult
    uses []
{
    if str_len(filename) == 0 {
        return MimeLookupResult { ok: false, mime: "", error: "empty_filename" }
    }
    if has_crlf(filename) {
        return MimeLookupResult { ok: false, mime: "", error: "crlf_injection" }
    }
    if has_control_char(filename) {
        return MimeLookupResult { ok: false, mime: "", error: "control_char" }
    }
    let ext = extract_extension(filename)
    if str_len(ext) == 0 {
        return MimeLookupResult { ok: false, mime: "", error: "no_extension" }
    }
    return lookup_mime_by_ext(ext)
}

// Validates a declared upload Content-Type against the safe allowlist and
// explicitly denies dangerous active content types.
pub fn validate_upload_mime(mime: str) -> MimeCheckResult
    uses []
{
    if has_crlf(mime) {
        return MimeCheckResult { ok: false, mime: "", error: "crlf_injection" }
    }
    if has_control_char(mime) {
        return MimeCheckResult { ok: false, mime: "", error: "control_char" }
    }
    let norm = normalize_mime_base(mime)
    if !is_valid_mime_type(norm) {
        return MimeCheckResult { ok: false, mime: "", error: "invalid_mime" }
    }
    if is_denied_active_mime_norm(norm) {
        return MimeCheckResult { ok: false, mime: norm, error: "denied_active_content" }
    }
    if !is_allowlisted_mime_norm(norm) {
        return MimeCheckResult { ok: false, mime: norm, error: "not_allowlisted" }
    }
    return MimeCheckResult { ok: true, mime: norm, error: "" }
}

// Checks both filename extension and declared MIME type, requiring exact match.
pub fn is_safe_upload(filename: str, declared_mime: str) -> MimeCheckResult
    uses []
{
    let ext_res = lookup_mime_for_filename(filename)
    if !ext_res.ok {
        return MimeCheckResult { ok: false, mime: "", error: ext_res.error }
    }
    let mime_res = validate_upload_mime(declared_mime)
    if !mime_res.ok {
        return mime_res
    }
    if !str_eq(ext_res.mime, mime_res.mime) {
        return MimeCheckResult { ok: false, mime: mime_res.mime, error: "mime_mismatch" }
    }
    return MimeCheckResult { ok: true, mime: mime_res.mime, error: "" }
}

// Strictly sanitizes an untrusted filename for use in Content-Disposition.
// Strips path prefixes, `/`, `\`, `..`, quotes, control characters, CRLF,
// and non-allowlisted characters. Truncates to 128 characters.
pub fn sanitize_filename(raw: str) -> str
    uses []
{
    let base = strip_dir_prefix(raw)
    let n = str_len(base)
    let mut filtered = ""
    let mut i = 0
    while i < n {
        let ch = str_slice(base, i, i + 1)
        if is_safe_filename_char(ch) {
            filtered = str_concat(filtered, ch)
        }
        i = i + 1
    }
    let no_dotdot = collapse_dotdot(filtered)
    let trimmed = trim_filename_edges(no_dotdot)
    if str_len(trimmed) > 128 {
        return trim_filename_edges(str_slice(trimmed, 0, 128))
    }
    return trimmed
}

// Builds a strict `Content-Disposition: attachment; filename="..."` header value.
pub fn content_disposition_attachment(raw_filename: str) -> DispositionResult
    uses []
{
    if str_len(raw_filename) == 0 {
        return DispositionResult { ok: false, filename: "", header_value: "", error: "empty_filename" }
    }
    let safe = sanitize_filename(raw_filename)
    if str_len(safe) == 0 {
        return DispositionResult { ok: false, filename: "", header_value: "", error: "no_safe_chars" }
    }
    let hdr = str_concat("attachment; filename=\"", str_concat(safe, "\""))
    return DispositionResult { ok: true, filename: safe, header_value: hdr, error: "" }
}

// Returns the canonical X-Content-Type-Options header value.
pub fn nosniff_header_value() -> str
    uses []
{
    return "nosniff"
}

// Validates an X-Content-Type-Options header value strictly against `nosniff`.
pub fn check_nosniff(header_value: str) -> NosniffResult
    uses []
{
    if has_crlf(header_value) {
        return NosniffResult { ok: false, value: "", error: "crlf_injection" }
    }
    let trimmed = trim_ows(header_value)
    if str_len(trimmed) == 0 {
        return NosniffResult { ok: false, value: "", error: "missing_header" }
    }
    if has_control_char(trimmed) {
        return NosniffResult { ok: false, value: "", error: "invalid_nosniff" }
    }
    let norm = to_lower_ascii(trimmed)
    if !str_eq(norm, "nosniff") {
        return NosniffResult { ok: false, value: "", error: "invalid_nosniff" }
    }
    return NosniffResult { ok: true, value: "nosniff", error: "" }
}

pub fn is_nosniff_valid(header_value: str) -> bool
    uses []
{
    return check_nosniff(header_value).ok
}
