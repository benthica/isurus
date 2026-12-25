mod multipart

// Zero-capability multipart/form-data (RFC 7578 / RFC 2046) upload parser.
//
// Supported:
// - `Content-Type: multipart/form-data; boundary=...` extraction with optional quotes
// - RFC 2046 boundary syntax validation (1..=70 chars, no trailing space)
// - preamble/epilogue tolerance and strict CRLF delimiters
// - Content-Disposition `form-data` parsing with quoted-string escapes
// - name, optional filename, optional Content-Type, and text part body
// - bounded body, part count, header bytes, part bytes, name and filename sizes
// - fail-closed rejection of malformed headers, path separators in filenames,
//   duplicate Content-Disposition headers, and missing closing boundaries
//
// Limitation: Isurus `str` values are NUL-terminated, so part bodies are text
// (or UTF-8 / base64-encoded binary) and cannot contain literal NUL bytes.

pub struct MultipartLimits {
    max_body_bytes: i64,
    max_parts: i64,
    max_header_bytes: i64,
    max_part_bytes: i64,
    max_name_bytes: i64,
    max_filename_bytes: i64,
}

pub struct UploadPart {
    name: str,
    filename: str,
    content_type: str,
    data: str,
}

pub struct MultipartParseResult {
    ok: bool,
    parts: vec[UploadPart],
    error: str,
}

struct PartHeaders {
    ok: bool,
    name: str,
    filename: str,
    content_type: str,
    error: str,
}

struct DispParams {
    ok: bool,
    name: str,
    filename: str,
    has_name: bool,
    has_filename: bool,
    error: str,
}

// Strict default limits for HTTP uploads: 8 MiB body, 64 parts, 8 KiB headers
// per part, 8 MiB part data, 256 byte field names, 1024 byte filenames.
pub fn multipart_default_limits() -> MultipartLimits
    uses []
{
    return MultipartLimits {
        max_body_bytes: 8388608,
        max_parts: 64,
        max_header_bytes: 8192,
        max_part_bytes: 8388608,
        max_name_bytes: 256,
        max_filename_bytes: 1024,
    }
}

// Returns true when `boundary` matches RFC 2046 `bcharsnospace+( SPACE* bcharsnospace )?`
// with 1..=70 characters and does not end in a space.
pub fn is_valid_boundary(boundary: str) -> bool
{
    let n = str_len(boundary)
    if n < 1 || n > 70 {
        return false
    }
    let allowed = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'()+_,-./:=? "
    let mut i = 0
    while i < n {
        let ch = str_slice(boundary, i, i + 1)
        if !str_contains(allowed, ch) {
            return false
        }
        if str_eq(ch, "\r") || str_eq(ch, "\n") || str_eq(ch, "\t") {
            return false
        }
        i = i + 1
    }
    return !str_eq(str_slice(boundary, n - 1, n), " ")
}

fn mp_eq_ci(a: str, b: str) -> bool
{
    let la = str_len(a)
    if la != str_len(b) {
        return false
    }
    let mut i = 0
    while i < la {
        let ca = str_slice(a, i, i + 1)
        let cb = str_slice(b, i, i + 1)
        if !str_eq(mp_lower(ca), mp_lower(cb)) {
            return false
        }
        i = i + 1
    }
    return true
}

fn mp_lower(ch: str) -> str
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

fn mp_is_ws(ch: str) -> bool
{
    return str_eq(ch, " ") || str_eq(ch, "\t")
}

fn mp_is_token_char(ch: str) -> bool
{
    if str_len(ch) != 1 {
        return false
    }
    return str_contains("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&'*+-.^_`|~", ch)
}

fn mp_is_token(s: str) -> bool
{
    let n = str_len(s)
    if n == 0 {
        return false
    }
    let mut i = 0
    while i < n {
        if !mp_is_token_char(str_slice(s, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

// Byte-index substring search. Returns -1 when not found.
fn mp_find(hay: str, needle: str, start: i64) -> i64
{
    let hlen = str_len(hay)
    let nlen = str_len(needle)
    if nlen == 0 {
        if start >= 0 && start <= hlen {
            return start
        }
        return -1
    }
    if start < 0 {
        return mp_find(hay, needle, 0)
    }
    if start + nlen > hlen {
        return -1
    }
    let first = str_slice(needle, 0, 1)
    let mut i = start
    while i + nlen <= hlen {
        if str_eq(str_slice(hay, i, i + 1), first) {
            if str_eq(str_slice(hay, i, i + nlen), needle) {
                return i
            }
        }
        i = i + 1
    }
    return -1
}

fn mp_parse_result_err(msg: str) -> MultipartParseResult
{
    let empty: vec[UploadPart] = []
    return MultipartParseResult { ok: false, parts: empty, error: msg }
}

fn mp_trim_ows(s: str) -> str
{
    let n = str_len(s)
    let mut a = 0
    while a < n && mp_is_ws(str_slice(s, a, a + 1)) {
        a = a + 1
    }
    let mut b = n
    while b > a && mp_is_ws(str_slice(s, b - 1, b)) {
        b = b - 1
    }
    return str_slice(s, a, b)
}

// Extracts and validates the boundary parameter from a multipart/form-data
// Content-Type header value. Returns None for any other media type or a
// malformed/invalid boundary.
pub fn multipart_boundary(content_type: str) -> opt[str]
{
    if str_contains(content_type, "\r") || str_contains(content_type, "\n") {
        return None
    }
    if str_contains(content_type, "\t") {
        return None
    }
    let trimmed = mp_trim_ows(content_type)
    if str_len(trimmed) == 0 {
        return None
    }
    let parts = str_split(trimmed, ";")
    if parts.len() == 0 {
        return None
    }
    if !mp_eq_ci(mp_trim_ows(parts[0]), "multipart/form-data") {
        return None
    }
    let mut found = ""
    let mut has_boundary = false
    let mut i = 1
    while i < parts.len() {
        let param = mp_trim_ows(parts[i])
        if str_len(param) > 0 {
            let eq = mp_find(param, "=", 0)
            if eq <= 0 {
                return None
            }
            let key = mp_trim_ows(str_slice(param, 0, eq))
            let mut val = mp_trim_ows(str_slice(param, eq + 1, str_len(param)))
            if mp_eq_ci(key, "boundary") {
                if has_boundary {
                    return None
                }
                if str_len(val) >= 2 && str_starts_with(val, "\"") && str_ends_with(val, "\"") {
                    val = str_slice(val, 1, str_len(val) - 1)
                } else if str_contains(val, "\"") {
                    return None
                }
                if !is_valid_boundary(val) {
                    return None
                }
                found = val
                has_boundary = true
            }
        }
        i = i + 1
    }
    if !has_boundary {
        return None
    }
    return Some(found)
}

// Parses Content-Disposition parameters starting at the first `;`.
// Only `name` and `filename` are extracted; other parameters are validated
// and ignored. Quoted strings support backslash escapes for `"` and `\`.
fn mp_parse_disp_params(s: str, start: i64) -> DispParams
{
    let n = str_len(s)
    let mut pos = start
    let mut name = ""
    let mut filename = ""
    let mut has_name = false
    let mut has_filename = false
    while pos < n {
        while pos < n && mp_is_ws(str_slice(s, pos, pos + 1)) {
            pos = pos + 1
        }
        if pos >= n {
            break
        }
        if !str_eq(str_slice(s, pos, pos + 1), ";") {
            return DispParams {
                ok: false, name: "", filename: "", has_name: false, has_filename: false,
                error: "malformed_disposition_parameter",
            }
        }
        pos = pos + 1
        while pos < n && mp_is_ws(str_slice(s, pos, pos + 1)) {
            pos = pos + 1
        }
        let key_start = pos
        while pos < n {
            let ch = str_slice(s, pos, pos + 1)
            if str_eq(ch, "=") || str_eq(ch, ";") {
                break
            }
            pos = pos + 1
        }
        let key = mp_trim_ows(str_slice(s, key_start, pos))
        if !mp_is_token(key) {
            return DispParams {
                ok: false, name: "", filename: "", has_name: false, has_filename: false,
                error: "malformed_disposition_parameter",
            }
        }
        while pos < n && mp_is_ws(str_slice(s, pos, pos + 1)) {
            pos = pos + 1
        }
        if pos >= n || !str_eq(str_slice(s, pos, pos + 1), "=") {
            return DispParams {
                ok: false, name: "", filename: "", has_name: false, has_filename: false,
                error: "malformed_disposition_parameter",
            }
        }
        pos = pos + 1
        while pos < n && mp_is_ws(str_slice(s, pos, pos + 1)) {
            pos = pos + 1
        }
        let mut value = ""
        if pos < n && str_eq(str_slice(s, pos, pos + 1), "\"") {
            pos = pos + 1
            let mut closed = false
            let mut buf = ""
            while pos < n {
                let ch = str_slice(s, pos, pos + 1)
                if str_eq(ch, "\"") {
                    pos = pos + 1
                    closed = true
                    break
                }
                if str_eq(ch, "\\") {
                    pos = pos + 1
                    if pos >= n {
                        return DispParams {
                            ok: false, name: "", filename: "", has_name: false, has_filename: false,
                            error: "malformed_quoted_string",
                        }
                    }
                    let esc = str_slice(s, pos, pos + 1)
                    if !str_eq(esc, "\"") && !str_eq(esc, "\\") {
                        return DispParams {
                            ok: false, name: "", filename: "", has_name: false, has_filename: false,
                            error: "malformed_quoted_string",
                        }
                    }
                    buf = str_concat(buf, esc)
                    pos = pos + 1
                } else {
                    if str_eq(ch, "\r") || str_eq(ch, "\n") || str_eq(ch, "\t") {
                        return DispParams {
                            ok: false, name: "", filename: "", has_name: false, has_filename: false,
                            error: "invalid_quoted_string",
                        }
                    }
                    buf = str_concat(buf, ch)
                    pos = pos + 1
                }
            }
            if !closed {
                return DispParams {
                    ok: false, name: "", filename: "", has_name: false, has_filename: false,
                    error: "unterminated_quoted_string",
                }
            }
            value = buf
        } else {
            let val_start = pos
            while pos < n && !str_eq(str_slice(s, pos, pos + 1), ";") {
                pos = pos + 1
            }
            value = mp_trim_ows(str_slice(s, val_start, pos))
            if str_contains(value, "\"") || str_contains(value, "\r") || str_contains(value, "\n") || str_contains(value, "\t") {
                return DispParams {
                    ok: false, name: "", filename: "", has_name: false, has_filename: false,
                    error: "malformed_disposition_parameter",
                }
            }
        }
        if mp_eq_ci(key, "name") {
            if has_name {
                return DispParams {
                    ok: false, name: "", filename: "", has_name: false, has_filename: false,
                    error: "duplicate_name_parameter",
                }
            }
            name = value
            has_name = true
        } else if mp_eq_ci(key, "filename") {
            if has_filename {
                return DispParams {
                    ok: false, name: "", filename: "", has_name: false, has_filename: false,
                    error: "duplicate_filename_parameter",
                }
            }
            filename = value
            has_filename = true
        }
    }
    return DispParams {
        ok: true,
        name: name,
        filename: filename,
        has_name: has_name,
        has_filename: has_filename,
        error: "",
    }
}

fn mp_filename_ok(name: str, limits: MultipartLimits) -> bool
{
    if str_len(name) > limits.max_filename_bytes {
        return false
    }
    if str_eq(name, ".") || str_eq(name, "..") {
        return false
    }
    if str_contains(name, "/") || str_contains(name, "\\") {
        return false
    }
    if str_contains(name, "\r") || str_contains(name, "\n") || str_contains(name, "\t") {
        return false
    }
    return true
}

fn mp_parse_part_headers(block: str, limits: MultipartLimits) -> PartHeaders
{
    if str_len(block) == 0 {
        return PartHeaders {
            ok: false, name: "", filename: "", content_type: "", error: "missing_content_disposition",
        }
    }
    let lines = str_split(block, "\r\n")
    let mut has_disp = false
    let mut name = ""
    let mut filename = ""
    let mut content_type = "application/octet-stream"
    let mut i = 0
    while i < lines.len() {
        let line = lines[i]
        if str_contains(line, "\r") || str_contains(line, "\n") {
            return PartHeaders {
                ok: false, name: "", filename: "", content_type: "", error: "malformed_header_line",
            }
        }
        let colon = mp_find(line, ":", 0)
        if colon <= 0 {
            return PartHeaders {
                ok: false, name: "", filename: "", content_type: "", error: "malformed_header_line",
            }
        }
        let hname = str_slice(line, 0, colon)
        if !mp_is_token(hname) {
            return PartHeaders {
                ok: false, name: "", filename: "", content_type: "", error: "malformed_header_name",
            }
        }
        let hval = mp_trim_ows(str_slice(line, colon + 1, str_len(line)))
        if mp_eq_ci(hname, "content-disposition") {
            if has_disp {
                return PartHeaders {
                    ok: false, name: "", filename: "", content_type: "", error: "duplicate_content_disposition",
                }
            }
            has_disp = true
            let first_semi = mp_find(hval, ";", 0)
            let mut dtype = hval
            let mut params_at: i64 = -1
            if first_semi >= 0 {
                dtype = mp_trim_ows(str_slice(hval, 0, first_semi))
                params_at = first_semi
            }
            if !mp_eq_ci(dtype, "form-data") {
                return PartHeaders {
                    ok: false, name: "", filename: "", content_type: "", error: "invalid_disposition",
                }
            }
            if params_at >= 0 {
                let parsed = mp_parse_disp_params(hval, params_at)
                if !parsed.ok {
                    return PartHeaders {
                        ok: false, name: "", filename: "", content_type: "", error: parsed.error,
                    }
                }
                if !parsed.has_name {
                    return PartHeaders {
                        ok: false, name: "", filename: "", content_type: "", error: "missing_name_parameter",
                    }
                }
                name = parsed.name
                filename = parsed.filename
                if !parsed.has_filename {
                    filename = ""
                }
            } else {
                return PartHeaders {
                    ok: false, name: "", filename: "", content_type: "", error: "missing_name_parameter",
                }
            }
        } else if mp_eq_ci(hname, "content-type") {
            if str_len(hval) > 256 {
                return PartHeaders {
                    ok: false, name: "", filename: "", content_type: "", error: "content_type_too_long",
                }
            }
            if str_len(hval) > 0 {
                content_type = hval
            }
        }
        i = i + 1
    }
    if !has_disp {
        return PartHeaders {
            ok: false, name: "", filename: "", content_type: "", error: "missing_content_disposition",
        }
    }
    if str_len(name) == 0 {
        return PartHeaders {
            ok: false, name: "", filename: "", content_type: "", error: "missing_name_parameter",
        }
    }
    if str_len(name) > limits.max_name_bytes {
        return PartHeaders {
            ok: false, name: "", filename: "", content_type: "", error: "name_too_long",
        }
    }
    if str_contains(name, "\r") || str_contains(name, "\n") || str_contains(name, "\t") {
        return PartHeaders {
            ok: false, name: "", filename: "", content_type: "", error: "invalid_name",
        }
    }
    if !mp_filename_ok(filename, limits) {
        return PartHeaders {
            ok: false, name: "", filename: "", content_type: "", error: "invalid_filename",
        }
    }
    return PartHeaders {
        ok: true,
        name: name,
        filename: filename,
        content_type: content_type,
        error: "",
    }
}

// Finds the first boundary delimiter line at start of body or after CRLF.
// Returns the byte offset of `--boundary` or -1.
fn mp_find_initial_boundary(body: str, delim: str, from: i64) -> i64
{
    let mut search = from
    let mut done = false
    let mut result: i64 = -1
    while !done {
        let idx = mp_find(body, delim, search)
        if idx < 0 {
            done = true
        } else {
            let mut at_line_start = false
            if idx == 0 {
                at_line_start = true
            } else if idx >= 2 {
                if str_eq(str_slice(body, idx - 2, idx), "\r\n") {
                    at_line_start = true
                }
            }
            if at_line_start {
                result = idx
                done = true
            } else {
                search = idx + 1
            }
        }
    }
    return result
}

// Finds the next `\r\n--boundary` delimiter followed by CRLF or `--`.
// Boundary-like text embedded in part data is skipped.
fn mp_find_delimiter(body: str, marker: str, from: i64) -> i64
{
    let mut search = from
    let mlen = str_len(marker)
    let blen = str_len(body)
    let mut done = false
    let mut result: i64 = -1
    while !done {
        let idx = mp_find(body, marker, search)
        if idx < 0 {
            done = true
        } else {
            let after = idx + mlen
            if after + 2 <= blen {
                let tail = str_slice(body, after, after + 2)
                if str_eq(tail, "\r\n") || str_eq(tail, "--") {
                    result = idx
                    done = true
                } else {
                    search = idx + 1
                }
            } else {
                search = idx + 1
            }
        }
    }
    return result
}

// Parses a `multipart/form-data` body with the given boundary and limits.
pub fn multipart_parse(body: str, boundary: str, limits: MultipartLimits) -> MultipartParseResult
{
    if !is_valid_boundary(boundary) {
        return mp_parse_result_err("invalid_boundary")
    }
    if limits.max_parts <= 0 || limits.max_header_bytes <= 0 || limits.max_part_bytes <= 0 || limits.max_name_bytes <= 0 || limits.max_filename_bytes < 0 {
        return mp_parse_result_err("invalid_limits")
    }
    if str_len(body) > limits.max_body_bytes {
        return mp_parse_result_err("body_too_large")
    }
    let delim = str_concat("--", boundary)
    let dlen = str_len(delim)
    let body_len = str_len(body)
    let first = mp_find_initial_boundary(body, delim, 0)
    if first < 0 {
        return mp_parse_result_err("missing_boundary")
    }
    let after_first = first + dlen
    if after_first + 2 > body_len {
        return mp_parse_result_err("malformed_boundary")
    }
    if str_eq(str_slice(body, after_first, after_first + 2), "--") {
        let empty: vec[UploadPart] = []
        return MultipartParseResult { ok: true, parts: empty, error: "" }
    }
    if !str_eq(str_slice(body, after_first, after_first + 2), "\r\n") {
        return mp_parse_result_err("malformed_boundary")
    }
    let mut cursor = after_first + 2
    let mut parts: vec[UploadPart] = []
    while true {
        let headers_end = mp_find(body, "\r\n\r\n", cursor)
        if headers_end < 0 {
            return mp_parse_result_err("malformed_part_headers")
        }
        if headers_end - cursor > limits.max_header_bytes {
            return mp_parse_result_err("headers_too_large")
        }
        let header_block = str_slice(body, cursor, headers_end)
        let headers = mp_parse_part_headers(header_block, limits)
        if !headers.ok {
            return mp_parse_result_err(headers.error)
        }
        let data_start = headers_end + 4
        let marker = str_concat("\r\n", delim)
        let next_boundary = mp_find_delimiter(body, marker, data_start)
        if next_boundary < 0 {
            return mp_parse_result_err("missing_closing_boundary")
        }
        let part_len = next_boundary - data_start
        if part_len > limits.max_part_bytes {
            return mp_parse_result_err("part_too_large")
        }
        if parts.len() >= limits.max_parts {
            return mp_parse_result_err("too_many_parts")
        }
        let data = str_slice(body, data_start, next_boundary)
        parts.push(UploadPart {
            name: headers.name,
            filename: headers.filename,
            content_type: headers.content_type,
            data: data,
        })
        let after = next_boundary + str_len(marker)
        if after + 2 > body_len {
            return mp_parse_result_err("malformed_boundary")
        }
        let tail = str_slice(body, after, after + 2)
        if str_eq(tail, "--") {
            return MultipartParseResult { ok: true, parts: parts, error: "" }
        }
        if !str_eq(tail, "\r\n") {
            return mp_parse_result_err("malformed_boundary")
        }
        cursor = after + 2
    }
    return mp_parse_result_err("malformed_boundary")
}
