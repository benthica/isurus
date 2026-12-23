mod path_traversal_guard

// Pure zero-capability relative file/asset path validator and normalizer for Isurus.
//
// Security properties:
// - Zero capabilities (`uses []` / `[policy] allow = []`)
// - Rejects empty paths and paths that normalize to empty (`.`, `./`)
// - Rejects absolute paths (leading `/`, `%2f`, Windows drive letters like `C:`)
// - Rejects backslashes (`\` and percent-encoded `%5c`, case-insensitive)
// - Rejects parent-directory traversal (`..` segments, and `%2e`/`%2f`/`%5c` encoded, case-insensitive)
// - Rejects double-encoded sequences (`%25`)
// - Rejects literal and percent-encoded CRLF / control characters (`0x00..=0x1F`, `0x7F`)
// - Safely normalizes redundant `./` and `//` segments
// - Configurable maximum length and segment depth caps (defaults: length `1024`, depth `16`)
// - Optional case-insensitive file extension allowlist helper and policy check

pub struct PathPolicy {
    max_length: i64,
    max_depth: i64,
    allowed_extensions: vec[str],
}

pub struct PathCheckResult {
    ok: bool,
    normalized: str,
    depth: i64,
    extension: str,
    error: str,
}

fn check_ok(normalized: str, depth: i64, extension: str) -> PathCheckResult
    uses []
{
    return PathCheckResult {
        ok: true,
        normalized: normalized,
        depth: depth,
        extension: extension,
        error: "",
    }
}

fn check_err(err: str) -> PathCheckResult
    uses []
{
    return PathCheckResult {
        ok: false,
        normalized: "",
        depth: 0,
        extension: "",
        error: err,
    }
}

// Default policy: max_length = 1024, max_depth = 16, no extension restriction.
pub fn path_policy_default() -> PathPolicy
    uses []
{
    let exts: vec[str] = []
    return PathPolicy {
        max_length: 1024,
        max_depth: 16,
        allowed_extensions: exts,
    }
}

// Policy with default length/depth caps and an explicit case-insensitive extension allowlist.
pub fn path_policy_with_extensions(allowed_extensions: vec[str]) -> PathPolicy
    uses []
{
    return PathPolicy {
        max_length: 1024,
        max_depth: 16,
        allowed_extensions: allowed_extensions,
    }
}

// Constructs a custom path policy, clamping negative max_length and max_depth to 0.
pub fn path_policy_new(
    max_length: i64,
    max_depth: i64,
    allowed_extensions: vec[str]
) -> PathPolicy
    uses []
{
    let mut ml = max_length
    if ml < 0 {
        ml = 0
    }
    let mut md = max_depth
    if md < 0 {
        md = 0
    }
    return PathPolicy {
        max_length: ml,
        max_depth: md,
        allowed_extensions: allowed_extensions,
    }
}

fn is_printable_ascii(ch: str) -> bool
    uses []
{
    return ascii_printable_code(ch) >= 32
}

// Maps printable ASCII (0x20..0x7E) to its code, or -1 otherwise.
fn ascii_printable_code(ch: str) -> i64
    uses []
{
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

fn is_ascii_alpha(ch: str) -> bool
    uses []
{
    let code = ascii_printable_code(ch)
    return (code >= 65 && code <= 90) || (code >= 97 && code <= 122)
}

fn starts_with(s: str, prefix: str) -> bool
    uses []
{
    let pn = str_len(prefix)
    if str_len(s) < pn {
        return false
    }
    return str_eq(str_slice(s, 0, pn), prefix)
}

fn has_drive_prefix(s: str) -> bool
    uses []
{
    if str_len(s) < 2 {
        return false
    }
    return is_ascii_alpha(str_slice(s, 0, 1)) && str_eq(str_slice(s, 1, 2), ":")
}

fn check_controls(raw: str) -> str
    uses []
{
    if str_contains(raw, "\r") || str_contains(raw, "\n") {
        return "crlf_injection"
    }
    let n = str_len(raw)
    let mut i = 0
    while i < n {
        let ch = str_slice(raw, i, i + 1)
        if !is_printable_ascii(ch) {
            return "control_char"
        }
        i = i + 1
    }
    let lower = to_lower_ascii(raw)
    if str_contains(lower, "%0d") || str_contains(lower, "%0a") {
        return "crlf_injection"
    }
    if str_contains(lower, "%00") {
        return "control_char"
    }
    return ""
}

fn find_last_char(s: str, target: str) -> i64
    uses []
{
    let mut i = str_len(s) - 1
    while i >= 0 {
        if str_eq(str_slice(s, i, i + 1), target) {
            return i
        }
        i = i - 1
    }
    return -1
}

// Extracts lowercase file extension without leading dot, or "" if none.
// Dotfiles without a second dot (e.g. `.gitignore`) return "".
pub fn extract_extension(path: str) -> str
    uses []
{
    let slash_idx = find_last_char(path, "/")
    let mut base = path
    if slash_idx >= 0 {
        base = str_slice(path, slash_idx + 1, str_len(path))
    }
    let dot_idx = find_last_char(base, ".")
    if dot_idx <= 0 || dot_idx == str_len(base) - 1 {
        return ""
    }
    return to_lower_ascii(str_slice(base, dot_idx + 1, str_len(base)))
}

fn normalize_ext_token(ext: str) -> str
    uses []
{
    let lower = to_lower_ascii(ext)
    if starts_with(lower, ".") {
        return str_slice(lower, 1, str_len(lower))
    }
    return lower
}

// Returns true if `path` has a non-empty extension matching an entry in `allowed_extensions`
// (case-insensitive, optional leading `.` stripped from allowlist entries).
pub fn has_allowed_extension(path: str, allowed_extensions: vec[str]) -> bool
    uses []
{
    let ext = extract_extension(path)
    if str_len(ext) == 0 {
        return false
    }
    let mut i = 0
    while i < allowed_extensions.len() {
        let candidate = normalize_ext_token(allowed_extensions[i])
        if str_len(candidate) > 0 && str_eq(ext, candidate) {
            return true
        }
        i = i + 1
    }
    return false
}

// Validates and normalizes a relative file/asset path against `policy`.
pub fn validate_path_with_policy(raw: str, policy: PathPolicy) -> PathCheckResult
    uses []
{
    let n = str_len(raw)
    if n == 0 {
        return check_err("empty_path")
    }
    if n > policy.max_length {
        return check_err("path_too_long")
    }

    let ctl_err = check_controls(raw)
    if !str_eq(ctl_err, "") {
        return check_err(ctl_err)
    }

    if str_contains(raw, "\\") {
        return check_err("backslash_not_allowed")
    }

    let lower = to_lower_ascii(raw)

    // Reject double-encoding before checking single-encoded traversal/separator sequences.
    if str_contains(lower, "%25") {
        return check_err("double_encoding")
    }

    if str_contains(lower, "%5c") {
        return check_err("backslash_not_allowed")
    }

    if str_contains(lower, "%2e") || str_contains(lower, "%2f") {
        return check_err("encoded_traversal")
    }

    // Reject absolute paths (POSIX leading `/` or Windows drive prefix like `C:`).
    if starts_with(raw, "/") || has_drive_prefix(raw) {
        return check_err("absolute_path")
    }

    // Split on `/`, reject `..` segments, and normalize redundant `.` and empty segments.
    let mut normalized = ""
    let mut depth = 0
    let mut start = 0
    let mut i = 0
    while i <= n {
        let at_end = i == n
        let is_sep = !at_end && str_eq(str_slice(raw, i, i + 1), "/")
        if at_end || is_sep {
            let seg = str_slice(raw, start, i)
            if str_eq(seg, "..") {
                return check_err("parent_traversal")
            }
            if str_len(seg) > 0 && !str_eq(seg, ".") {
                if depth > 0 {
                    normalized = str_concat(normalized, "/")
                }
                normalized = str_concat(normalized, seg)
                depth = depth + 1
            }
            start = i + 1
        }
        i = i + 1
    }

    if depth == 0 {
        return check_err("empty_path")
    }
    if depth > policy.max_depth {
        return check_err("max_depth_exceeded")
    }

    let ext = extract_extension(normalized)
    if policy.allowed_extensions.len() > 0 && !has_allowed_extension(normalized, policy.allowed_extensions) {
        return check_err("disallowed_extension")
    }

    return check_ok(normalized, depth, ext)
}

// Validates and normalizes a relative path using `path_policy_default()`.
pub fn validate_path(raw: str) -> PathCheckResult
    uses []
{
    return validate_path_with_policy(raw, path_policy_default())
}

// Convenience boolean check using `path_policy_default()`.
pub fn is_safe_path(raw: str) -> bool
    uses []
{
    return validate_path(raw).ok
}

// Convenience boolean check using a custom `PathPolicy`.
pub fn is_safe_path_with_policy(raw: str, policy: PathPolicy) -> bool
    uses []
{
    return validate_path_with_policy(raw, policy).ok
}

// Returns the normalized path if it passes `path_policy_default()`, otherwise returns `fallback`.
pub fn normalize_safe_path(raw: str, fallback: str) -> str
    uses []
{
    let res = validate_path(raw)
    if res.ok {
        return res.normalized
    }
    return fallback
}
