mod graphql_guard

// Zero-capability (`allow = []`) GraphQL query safety guard.
// Performs comment- and string-aware (quoted + block string) lexical scanning
// to enforce query length, selection-set nesting depth, alias count, field count,
// balanced brace/paren/string syntax, and optional introspection blocking.

pub struct GuardPolicy {
    max_len: i64,
    max_depth: i64,
    max_aliases: i64,
    max_fields: i64,
    allow_introspection: bool,
}

pub struct GuardResult {
    ok: bool,
    length: i64,
    depth: i64,
    aliases: i64,
    fields: i64,
    err: str,
}

pub fn default_policy() -> GuardPolicy
    uses []
{
    return GuardPolicy {
        max_len: 4096,
        max_depth: 8,
        max_aliases: 10,
        max_fields: 100,
        allow_introspection: false,
    }
}

pub fn make_policy(
    max_len: i64,
    max_depth: i64,
    max_aliases: i64,
    max_fields: i64,
    allow_introspection: bool
) -> GuardPolicy
    uses []
{
    return GuardPolicy {
        max_len: max_len,
        max_depth: max_depth,
        max_aliases: max_aliases,
        max_fields: max_fields,
        allow_introspection: allow_introspection,
    }
}

// ── Character classification helpers ──────────────────────────────────────────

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

fn is_name_start(ch: str) -> bool
    uses []
{
    return is_ascii_alpha(ch) || str_eq(ch, "_")
}

fn is_name_continue(ch: str) -> bool
    uses []
{
    return is_name_start(ch) || is_ascii_digit(ch)
}

fn is_ignored_char(ch: str) -> bool
    uses []
{
    return str_eq(ch, " ")
        || str_eq(ch, "\t")
        || str_eq(ch, "\n")
        || str_eq(ch, "\r")
        || str_eq(ch, ",")
}

fn is_introspection_token(tok: str) -> bool
    uses []
{
    return str_eq(tok, "__schema") || str_eq(tok, "__type")
}

fn is_non_field_keyword(tok: str) -> bool
    uses []
{
    return str_eq(tok, "on")
        || str_eq(tok, "true")
        || str_eq(tok, "false")
        || str_eq(tok, "null")
}

// ── String & comment skip helpers ─────────────────────────────────────────────

// Skips from `#` through the end of the line (or EOF).
fn skip_comment(s: str, start: i64, n: i64) -> i64
    uses []
{
    let mut i = start + 1
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if str_eq(ch, "\n") || str_eq(ch, "\r") {
            return i + 1
        }
        i = i + 1
    }
    return i
}

// Advances past ignored whitespace, commas, and `#...` comments.
fn skip_trivia(s: str, start: i64, n: i64) -> i64
    uses []
{
    let mut i = start
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if is_ignored_char(ch) {
            i = i + 1
        } else if str_eq(ch, "#") {
            i = skip_comment(s, i, n)
        } else {
            return i
        }
    }
    return i
}

// Skips a GraphQL single-line quoted string `"..."` starting at the opening `"`.
// Returns the index immediately after the closing `"`, or -1 if unclosed / contains raw newline.
fn skip_quoted_string(s: str, start: i64, n: i64) -> i64
    uses []
{
    let mut i = start + 1
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if str_eq(ch, "\\") {
            if i + 1 >= n {
                return -1
            }
            i = i + 2
        } else if str_eq(ch, "\"") {
            return i + 1
        } else if str_eq(ch, "\n") || str_eq(ch, "\r") {
            return -1
        } else {
            i = i + 1
        }
    }
    return -1
}

// Returns true if `s[i..i+3]` is `"""`.
fn is_triple_quote_at(s: str, i: i64, n: i64) -> bool
    uses []
{
    return i + 3 <= n && str_eq(str_slice(s, i, i + 3), "\"\"\"")
}

// Skips a GraphQL block string `"""..."""` starting at the opening `"""`.
// Handles `\"""` escapes. Returns the index immediately after closing `"""`, or -1 if unclosed.
fn skip_block_string(s: str, start: i64, n: i64) -> i64
    uses []
{
    let mut i = start + 3
    while i < n {
        if i + 4 <= n && str_eq(str_slice(s, i, i + 4), "\\\"\"\"") {
            i = i + 4
        } else if is_triple_quote_at(s, i, n) {
            return i + 3
        } else {
            i = i + 1
        }
    }
    return -1
}

fn guard_err(length: i64, depth: i64, aliases: i64, fields: i64, code: str) -> GuardResult
    uses []
{
    return GuardResult {
        ok: false,
        length: length,
        depth: depth,
        aliases: aliases,
        fields: fields,
        err: code,
    }
}

// ── Primary validation entry points ───────────────────────────────────────────

pub fn validate_query(query: str, policy: GuardPolicy) -> GuardResult
    uses []
{
    let n = str_len(query)
    if policy.max_len <= 0 || policy.max_depth < 0 || policy.max_aliases < 0 || policy.max_fields < 0 {
        return guard_err(n, 0, 0, 0, "invalid_policy")
    }
    if n == 0 {
        return guard_err(0, 0, 0, 0, "empty_query")
    }
    if n > policy.max_len {
        return guard_err(n, 0, 0, 0, "query_too_long")
    }

    let mut i: i64 = 0
    let mut sel_depth: i64 = 0
    let mut max_depth_seen: i64 = 0
    let mut input_brace_depth: i64 = 0
    let mut paren_depth: i64 = 0
    let mut alias_count: i64 = 0
    let mut field_count: i64 = 0
    let mut saw_introspection = false
    let mut prev_was_at = false
    let mut prev_was_spread = false
    let mut prev_was_on_type_cond = false

    while i < n {
        let ch = str_slice(query, i, i + 1)

        if is_ignored_char(ch) {
            i = i + 1
        } else if str_eq(ch, "#") {
            i = skip_comment(query, i, n)
        } else if is_triple_quote_at(query, i, n) {
            let next_i = skip_block_string(query, i, n)
            if next_i < 0 {
                return guard_err(n, max_depth_seen, alias_count, field_count, "unclosed_string")
            }
            i = next_i
            prev_was_at = false
            prev_was_spread = false
        } else if str_eq(ch, "\"") {
            let next_i = skip_quoted_string(query, i, n)
            if next_i < 0 {
                return guard_err(n, max_depth_seen, alias_count, field_count, "unclosed_string")
            }
            i = next_i
            prev_was_at = false
            prev_was_spread = false
        } else if str_eq(ch, "(") {
            paren_depth = paren_depth + 1
            prev_was_at = false
            prev_was_spread = false
            i = i + 1
        } else if str_eq(ch, ")") {
            paren_depth = paren_depth - 1
            if paren_depth < 0 {
                return guard_err(n, max_depth_seen, alias_count, field_count, "unmatched_paren")
            }
            prev_was_at = false
            prev_was_spread = false
            i = i + 1
        } else if str_eq(ch, "{") {
            if paren_depth > 0 {
                input_brace_depth = input_brace_depth + 1
            } else {
                sel_depth = sel_depth + 1
                if sel_depth > max_depth_seen {
                    max_depth_seen = sel_depth
                }
            }
            prev_was_at = false
            prev_was_spread = false
            i = i + 1
        } else if str_eq(ch, "}") {
            if paren_depth > 0 {
                if input_brace_depth == 0 {
                    return guard_err(n, max_depth_seen, alias_count, field_count, "unclosed_paren")
                }
                input_brace_depth = input_brace_depth - 1
            } else {
                sel_depth = sel_depth - 1
                if sel_depth < 0 {
                    return guard_err(n, max_depth_seen, alias_count, field_count, "unmatched_brace")
                }
            }
            prev_was_at = false
            prev_was_spread = false
            prev_was_on_type_cond = false
            i = i + 1
        } else if str_eq(ch, "@") {
            prev_was_at = true
            prev_was_spread = false
            prev_was_on_type_cond = false
            i = i + 1
        } else if i + 3 <= n && str_eq(str_slice(query, i, i + 3), "...") {
            prev_was_spread = true
            prev_was_at = false
            prev_was_on_type_cond = false
            i = i + 3
        } else if is_name_start(ch) {
            let start = i
            i = i + 1
            while i < n && is_name_continue(str_slice(query, i, i + 1)) {
                i = i + 1
            }
            let tok = str_slice(query, start, i)

            if is_introspection_token(tok) {
                saw_introspection = true
            }

            let is_on_keyword = prev_was_spread && str_eq(tok, "on")
            if paren_depth == 0 && sel_depth > 0 && !prev_was_at && !prev_was_spread && !prev_was_on_type_cond {
                let look = skip_trivia(query, i, n)
                if look < n && str_eq(str_slice(query, look, look + 1), ":") {
                    alias_count = alias_count + 1
                } else if !is_non_field_keyword(tok) {
                    field_count = field_count + 1
                }
            }

            prev_was_at = false
            prev_was_spread = false
            prev_was_on_type_cond = is_on_keyword
        } else {
            prev_was_at = false
            prev_was_spread = false
            prev_was_on_type_cond = false
            i = i + 1
        }
    }

    if sel_depth != 0 || input_brace_depth != 0 {
        return guard_err(n, max_depth_seen, alias_count, field_count, "unclosed_brace")
    }
    if paren_depth != 0 {
        return guard_err(n, max_depth_seen, alias_count, field_count, "unclosed_paren")
    }
    if saw_introspection && !policy.allow_introspection {
        return guard_err(n, max_depth_seen, alias_count, field_count, "introspection_disallowed")
    }
    if max_depth_seen > policy.max_depth {
        return guard_err(n, max_depth_seen, alias_count, field_count, "depth_exceeded")
    }
    if alias_count > policy.max_aliases {
        return guard_err(n, max_depth_seen, alias_count, field_count, "alias_limit_exceeded")
    }
    if field_count > policy.max_fields {
        return guard_err(n, max_depth_seen, alias_count, field_count, "field_limit_exceeded")
    }

    return GuardResult {
        ok: true,
        length: n,
        depth: max_depth_seen,
        aliases: alias_count,
        fields: field_count,
        err: "",
    }
}

pub fn validate_query_with_limits(
    query: str,
    max_len: i64,
    max_depth: i64,
    max_aliases: i64,
    max_fields: i64,
    allow_introspection: bool
) -> GuardResult
    uses []
{
    return validate_query(query, make_policy(max_len, max_depth, max_aliases, max_fields, allow_introspection))
}

pub fn is_query_safe(query: str, policy: GuardPolicy) -> bool
    uses []
{
    let res = validate_query(query, policy)
    return res.ok
}

// Returns true if the query contains an unquoted, uncommented `__schema` or `__type` token.
pub fn has_introspection(query: str) -> bool
    uses []
{
    let n = str_len(query)
    let mut i: i64 = 0
    while i < n {
        let ch = str_slice(query, i, i + 1)
        if is_ignored_char(ch) {
            i = i + 1
        } else if str_eq(ch, "#") {
            i = skip_comment(query, i, n)
        } else if is_triple_quote_at(query, i, n) {
            let next_i = skip_block_string(query, i, n)
            if next_i < 0 {
                return false
            }
            i = next_i
        } else if str_eq(ch, "\"") {
            let next_i = skip_quoted_string(query, i, n)
            if next_i < 0 {
                return false
            }
            i = next_i
        } else if is_name_start(ch) {
            let start = i
            i = i + 1
            while i < n && is_name_continue(str_slice(query, i, i + 1)) {
                i = i + 1
            }
            if is_introspection_token(str_slice(query, start, i)) {
                return true
            }
        } else {
            i = i + 1
        }
    }
    return false
}
