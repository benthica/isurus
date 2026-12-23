mod sql_guard

// Zero-capability (`allow = []`) defense-in-depth SQL query safety guard.
// Complements parameterized queries by performing single-quoted string-aware
// lexical scanning (ANSI SQL `''` doubled-quote escaping) to enforce:
// - maximum query length cap
// - rejection of unclosed single-quoted strings and unclosed block comments
// - rejection of SQL comments (`--`, `/* ... */`, stray `*/`)
// - rejection of multi-statement semicolons (`;`), with optional trailing `;`
// - read-only query mode rejecting INSERT, UPDATE, DELETE, DROP, ALTER,
//   TRUNCATE, GRANT, and REVOKE identifier tokens (case-insensitive)

pub struct GuardPolicy {
    max_len: i64,
    read_only: bool,
    allow_trailing_semicolon: bool,
}

pub struct GuardResult {
    ok: bool,
    length: i64,
    semicolons: i64,
    has_comment: bool,
    read_only_violation: bool,
    err: str,
}

pub fn default_policy() -> GuardPolicy
    uses []
{
    return GuardPolicy {
        max_len: 4096,
        read_only: true,
        allow_trailing_semicolon: false,
    }
}

pub fn make_policy(
    max_len: i64,
    read_only: bool,
    allow_trailing_semicolon: bool
) -> GuardPolicy
    uses []
{
    return GuardPolicy {
        max_len: max_len,
        read_only: read_only,
        allow_trailing_semicolon: allow_trailing_semicolon,
    }
}

// ── Character classification helpers ──────────────────────────────────────────

fn is_whitespace(ch: str) -> bool
    uses []
{
    return str_eq(ch, " ")
        || str_eq(ch, "\t")
        || str_eq(ch, "\n")
        || str_eq(ch, "\r")
}

fn is_ascii_digit(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("0123456789", ch)
}

fn is_ascii_alpha(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1
        && (str_contains("abcdefghijklmnopqrstuvwxyz", ch)
            || str_contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ", ch))
}

fn is_ident_start(ch: str) -> bool
    uses []
{
    return is_ascii_alpha(ch) || str_eq(ch, "_")
}

fn is_ident_continue(ch: str) -> bool
    uses []
{
    return is_ident_start(ch) || is_ascii_digit(ch)
}

fn ascii_upper_char(ch: str) -> str
    uses []
{
    let lo = "abcdefghijklmnopqrstuvwxyz"
    let hi = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    let mut k: i64 = 0
    while k < 26 {
        if str_eq(ch, str_slice(lo, k, k + 1)) {
            return str_slice(hi, k, k + 1)
        }
        k = k + 1
    }
    return ch
}

fn ascii_to_upper(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut out = ""
    let mut i: i64 = 0
    while i < n {
        out = str_concat(out, ascii_upper_char(str_slice(s, i, i + 1)))
        i = i + 1
    }
    return out
}

fn is_write_keyword(tok: str) -> bool
    uses []
{
    let n = str_len(tok)
    if n < 4 || n > 8 {
        return false
    }
    let up = ascii_to_upper(tok)
    return str_eq(up, "INSERT")
        || str_eq(up, "UPDATE")
        || str_eq(up, "DELETE")
        || str_eq(up, "DROP")
        || str_eq(up, "ALTER")
        || str_eq(up, "TRUNCATE")
        || str_eq(up, "GRANT")
        || str_eq(up, "REVOKE")
}

// ── String & comment scanning helpers ─────────────────────────────────────────

fn skip_whitespace(s: str, start: i64, n: i64) -> i64
    uses []
{
    let mut i = start
    while i < n && is_whitespace(str_slice(s, i, i + 1)) {
        i = i + 1
    }
    return i
}

// Skips an ANSI SQL single-quoted string literal `'...'` starting at the
// opening `'`. Doubled quotes (`''`) are treated as escaped literal quotes.
// Returns the index immediately after the closing `'`, or -1 if unclosed.
fn skip_single_quoted_string(s: str, start: i64, n: i64) -> i64
    uses []
{
    let mut i = start + 1
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if str_eq(ch, "'") {
            if i + 1 < n && str_eq(str_slice(s, i + 1, i + 2), "'") {
                i = i + 2
            } else {
                return i + 1
            }
        } else {
            i = i + 1
        }
    }
    return -1
}

// Skips a `-- ...` line comment through the end of the line (or EOF).
fn skip_line_comment(s: str, start: i64, n: i64) -> i64
    uses []
{
    let mut i = start + 2
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if str_eq(ch, "\n") || str_eq(ch, "\r") {
            return i + 1
        }
        i = i + 1
    }
    return i
}

// Finds the index immediately after the closing `*/` of a block comment
// starting at `/*`. Returns -1 if the block comment is unclosed.
fn skip_block_comment(s: str, start: i64, n: i64) -> i64
    uses []
{
    let mut i = start + 2
    while i + 1 < n {
        if str_eq(str_slice(s, i, i + 2), "*/") {
            return i + 2
        }
        i = i + 1
    }
    return -1
}

fn guard_err(
    length: i64,
    semicolons: i64,
    has_comment: bool,
    read_only_violation: bool,
    code: str
) -> GuardResult
    uses []
{
    return GuardResult {
        ok: false,
        length: length,
        semicolons: semicolons,
        has_comment: has_comment,
        read_only_violation: read_only_violation,
        err: code,
    }
}

// ── Primary validation entry points ───────────────────────────────────────────

pub fn validate_query(query: str, policy: GuardPolicy) -> GuardResult
    uses []
{
    let n = str_len(query)
    if policy.max_len <= 0 {
        return guard_err(n, 0, false, false, "invalid_policy")
    }
    if n == 0 {
        return guard_err(0, 0, false, false, "empty_query")
    }
    if n > policy.max_len {
        return guard_err(n, 0, false, false, "query_too_long")
    }

    let mut i: i64 = 0
    let mut semicolon_count: i64 = 0
    let mut saw_token = false
    let mut saw_write_keyword = false

    while i < n {
        let ch = str_slice(query, i, i + 1)

        if is_whitespace(ch) {
            i = i + 1
        } else if str_eq(ch, "'") {
            let next_i = skip_single_quoted_string(query, i, n)
            if next_i < 0 {
                return guard_err(n, semicolon_count, false, saw_write_keyword, "unclosed_string")
            }
            saw_token = true
            i = next_i
        } else if i + 2 <= n && str_eq(str_slice(query, i, i + 2), "--") {
            return guard_err(n, semicolon_count, true, saw_write_keyword, "comment_disallowed")
        } else if i + 2 <= n && str_eq(str_slice(query, i, i + 2), "/*") {
            let end_i = skip_block_comment(query, i, n)
            if end_i < 0 {
                return guard_err(n, semicolon_count, true, saw_write_keyword, "unclosed_comment")
            }
            return guard_err(n, semicolon_count, true, saw_write_keyword, "comment_disallowed")
        } else if i + 2 <= n && str_eq(str_slice(query, i, i + 2), "*/") {
            return guard_err(n, semicolon_count, true, saw_write_keyword, "comment_disallowed")
        } else if str_eq(ch, ";") {
            semicolon_count = semicolon_count + 1
            if !policy.allow_trailing_semicolon {
                return guard_err(n, semicolon_count, false, saw_write_keyword, "multi_statement")
            }
            let after = skip_whitespace(query, i + 1, n)
            if after < n {
                return guard_err(n, semicolon_count, false, saw_write_keyword, "multi_statement")
            }
            if !saw_token {
                return guard_err(n, semicolon_count, false, saw_write_keyword, "empty_query")
            }
            i = after
        } else if is_ident_start(ch) {
            let start = i
            i = i + 1
            while i < n && is_ident_continue(str_slice(query, i, i + 1)) {
                i = i + 1
            }
            let tok = str_slice(query, start, i)
            saw_token = true
            if is_write_keyword(tok) {
                saw_write_keyword = true
                if policy.read_only {
                    return guard_err(n, semicolon_count, false, true, "write_keyword_disallowed")
                }
            }
        } else {
            saw_token = true
            i = i + 1
        }
    }

    if !saw_token {
        return guard_err(n, semicolon_count, false, false, "empty_query")
    }

    return GuardResult {
        ok: true,
        length: n,
        semicolons: semicolon_count,
        has_comment: false,
        read_only_violation: false,
        err: "",
    }
}

pub fn validate_query_with_limits(
    query: str,
    max_len: i64,
    read_only: bool,
    allow_trailing_semicolon: bool
) -> GuardResult
    uses []
{
    return validate_query(query, make_policy(max_len, read_only, allow_trailing_semicolon))
}

pub fn is_query_safe(query: str, policy: GuardPolicy) -> bool
    uses []
{
    let res = validate_query(query, policy)
    return res.ok
}

// ── Standalone string-aware inspection helpers ────────────────────────────────

// Returns true if the query contains an unquoted `--`, `/*`, or `*/` sequence.
pub fn has_sql_comment(query: str) -> bool
    uses []
{
    let n = str_len(query)
    let mut i: i64 = 0
    while i < n {
        let ch = str_slice(query, i, i + 1)
        if str_eq(ch, "'") {
            let next_i = skip_single_quoted_string(query, i, n)
            if next_i < 0 {
                return false
            }
            i = next_i
        } else if i + 2 <= n && (str_eq(str_slice(query, i, i + 2), "--")
            || str_eq(str_slice(query, i, i + 2), "/*")
            || str_eq(str_slice(query, i, i + 2), "*/")) {
            return true
        } else {
            i = i + 1
        }
    }
    return false
}

// Returns true if the query contains an unquoted, uncommented `;`.
pub fn has_unquoted_semicolon(query: str) -> bool
    uses []
{
    let n = str_len(query)
    let mut i: i64 = 0
    while i < n {
        let ch = str_slice(query, i, i + 1)
        if str_eq(ch, "'") {
            let next_i = skip_single_quoted_string(query, i, n)
            if next_i < 0 {
                return false
            }
            i = next_i
        } else if i + 2 <= n && str_eq(str_slice(query, i, i + 2), "--") {
            i = skip_line_comment(query, i, n)
        } else if i + 2 <= n && str_eq(str_slice(query, i, i + 2), "/*") {
            let next_i = skip_block_comment(query, i, n)
            if next_i < 0 {
                return false
            }
            i = next_i
        } else if str_eq(ch, ";") {
            return true
        } else {
            i = i + 1
        }
    }
    return false
}

// Returns true if the query contains an unquoted, uncommented mutating SQL keyword.
pub fn has_mutating_keyword(query: str) -> bool
    uses []
{
    let n = str_len(query)
    let mut i: i64 = 0
    while i < n {
        let ch = str_slice(query, i, i + 1)
        if str_eq(ch, "'") {
            let next_i = skip_single_quoted_string(query, i, n)
            if next_i < 0 {
                return false
            }
            i = next_i
        } else if i + 2 <= n && str_eq(str_slice(query, i, i + 2), "--") {
            i = skip_line_comment(query, i, n)
        } else if i + 2 <= n && str_eq(str_slice(query, i, i + 2), "/*") {
            let next_i = skip_block_comment(query, i, n)
            if next_i < 0 {
                return false
            }
            i = next_i
        } else if is_ident_start(ch) {
            let start = i
            i = i + 1
            while i < n && is_ident_continue(str_slice(query, i, i + 1)) {
                i = i + 1
            }
            if is_write_keyword(str_slice(query, start, i)) {
                return true
            }
        } else {
            i = i + 1
        }
    }
    return false
}
