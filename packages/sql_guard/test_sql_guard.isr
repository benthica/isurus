mod test_sql_guard

import lib

pub fn test_valid_select_query_and_default_policy() -> bool
    uses []
{
    let q = "SELECT id, name, updated_at, is_deleted FROM users WHERE id = $1 AND status = 'active'"
    let res = validate_query(q, default_policy())
    return res.ok
        && res.length == str_len(q)
        && res.semicolons == 0
        && !res.has_comment
        && !res.read_only_violation
        && str_eq(res.err, "")
        && is_query_safe(q, default_policy())
}

pub fn test_empty_query_whitespace_and_invalid_policy() -> bool
    uses []
{
    let r_empty = validate_query("", default_policy())
    let r_ws = validate_query("   \t\n\r  ", default_policy())
    let r_bad_len = validate_query("SELECT 1", make_policy(0, true, false))
    let r_neg_len = validate_query("SELECT 1", make_policy(-5, true, false))
    return !r_empty.ok && str_eq(r_empty.err, "empty_query")
        && !r_ws.ok && str_eq(r_ws.err, "empty_query")
        && !r_bad_len.ok && str_eq(r_bad_len.err, "invalid_policy")
        && !r_neg_len.ok && str_eq(r_neg_len.err, "invalid_policy")
}

pub fn test_max_length_cap() -> bool
    uses []
{
    let q = "SELECT id, email FROM users WHERE id = $1"
    let r_exact = validate_query(q, make_policy(str_len(q), true, false))
    let r_over = validate_query(q, make_policy(str_len(q) - 1, true, false))
    return r_exact.ok
        && !r_over.ok
        && str_eq(r_over.err, "query_too_long")
        && r_over.length == str_len(q)
}

pub fn test_single_quoted_strings_ignore_syntax_and_keywords() -> bool
    uses []
{
    let q = "SELECT id FROM logs WHERE msg = 'a; b -- c /* d */ DROP TABLE users; ''escaped'''"
    let res = validate_query(q, default_policy())
    return res.ok
        && res.semicolons == 0
        && !res.has_comment
        && !res.read_only_violation
        && !has_sql_comment(q)
        && !has_unquoted_semicolon(q)
        && !has_mutating_keyword(q)
}

pub fn test_doubled_quote_escape_stays_inside_literal() -> bool
    uses []
{
    let q_ok = "SELECT * FROM items WHERE name = 'O''Brien; -- safe /* ok */'"
    let q_break = "SELECT * FROM items WHERE name = 'O''Brien'; DROP TABLE items"
    let r_ok = validate_query(q_ok, default_policy())
    let r_break = validate_query(q_break, default_policy())
    return r_ok.ok
        && !r_break.ok
        && str_eq(r_break.err, "multi_statement")
        && has_unquoted_semicolon(q_break)
        && has_mutating_keyword(q_break)
}

pub fn test_multi_statement_and_trailing_semicolon() -> bool
    uses []
{
    let q_multi = "SELECT id FROM users; SELECT id FROM admins"
    let q_trailing = "SELECT id FROM users;   \n"
    let q_double_semi = "SELECT id FROM users;;"
    let q_only_semi = "  ;  "

    let r_multi = validate_query(q_multi, default_policy())
    let r_multi_allow_trail = validate_query_with_limits(q_multi, 256, true, true)
    let r_trail_strict = validate_query(q_trailing, default_policy())
    let r_trail_allowed = validate_query_with_limits(q_trailing, 256, true, true)
    let r_double = validate_query_with_limits(q_double_semi, 256, true, true)
    let r_only_semi = validate_query_with_limits(q_only_semi, 256, true, true)

    return !r_multi.ok && str_eq(r_multi.err, "multi_statement")
        && !r_multi_allow_trail.ok && str_eq(r_multi_allow_trail.err, "multi_statement")
        && !r_trail_strict.ok && str_eq(r_trail_strict.err, "multi_statement")
        && r_trail_allowed.ok && r_trail_allowed.semicolons == 1
        && !r_double.ok && str_eq(r_double.err, "multi_statement")
        && !r_only_semi.ok && str_eq(r_only_semi.err, "empty_query")
}

pub fn test_sql_comments_rejected() -> bool
    uses []
{
    let q_line = "SELECT id FROM users WHERE id = 1 -- bypass"
    let q_block = "SELECT /* hidden */ id FROM users"
    let q_stray_close = "SELECT id FROM users */"

    let r_line = validate_query(q_line, default_policy())
    let r_block = validate_query(q_block, default_policy())
    let r_stray = validate_query(q_stray_close, default_policy())

    return !r_line.ok && str_eq(r_line.err, "comment_disallowed") && r_line.has_comment
        && !r_block.ok && str_eq(r_block.err, "comment_disallowed") && r_block.has_comment
        && !r_stray.ok && str_eq(r_stray.err, "comment_disallowed") && r_stray.has_comment
        && has_sql_comment(q_line)
        && has_sql_comment(q_block)
        && has_sql_comment(q_stray_close)
}

pub fn test_unclosed_string_and_comment_rejected() -> bool
    uses []
{
    let q_str = "SELECT * FROM users WHERE name = 'alice"
    let q_str_esc = "SELECT * FROM users WHERE name = 'alice''"
    let q_comment = "SELECT * FROM users /* unclosed comment"

    let r_str = validate_query(q_str, default_policy())
    let r_str_esc = validate_query(q_str_esc, default_policy())
    let r_comment = validate_query(q_comment, default_policy())

    return !r_str.ok && str_eq(r_str.err, "unclosed_string")
        && !r_str_esc.ok && str_eq(r_str_esc.err, "unclosed_string")
        && !r_comment.ok && str_eq(r_comment.err, "unclosed_comment") && r_comment.has_comment
}

pub fn test_read_only_rejects_all_mutating_keywords() -> bool
    uses []
{
    let r_insert = validate_query("INSERT INTO users (name) VALUES ($1)", default_policy())
    let r_update = validate_query("update users set name = $1 where id = $2", default_policy())
    let r_delete = validate_query("Delete FROM users WHERE id = $1", default_policy())
    let r_drop = validate_query("DROP TABLE users", default_policy())
    let r_alter = validate_query("ALTER TABLE users ADD COLUMN role text", default_policy())
    let r_truncate = validate_query("TRUNCATE TABLE sessions", default_policy())
    let r_grant = validate_query("GRANT ALL ON users TO app", default_policy())
    let r_revoke = validate_query("REVOKE SELECT ON users FROM app", default_policy())
    let r_cte = validate_query("WITH d AS (DELETE FROM users RETURNING id) SELECT * FROM d", default_policy())

    return !r_insert.ok && str_eq(r_insert.err, "write_keyword_disallowed") && r_insert.read_only_violation
        && !r_update.ok && str_eq(r_update.err, "write_keyword_disallowed") && r_update.read_only_violation
        && !r_delete.ok && str_eq(r_delete.err, "write_keyword_disallowed") && r_delete.read_only_violation
        && !r_drop.ok && str_eq(r_drop.err, "write_keyword_disallowed") && r_drop.read_only_violation
        && !r_alter.ok && str_eq(r_alter.err, "write_keyword_disallowed") && r_alter.read_only_violation
        && !r_truncate.ok && str_eq(r_truncate.err, "write_keyword_disallowed") && r_truncate.read_only_violation
        && !r_grant.ok && str_eq(r_grant.err, "write_keyword_disallowed") && r_grant.read_only_violation
        && !r_revoke.ok && str_eq(r_revoke.err, "write_keyword_disallowed") && r_revoke.read_only_violation
        && !r_cte.ok && str_eq(r_cte.err, "write_keyword_disallowed") && r_cte.read_only_violation
}

pub fn test_read_write_mode_allows_mutating_keywords_still_blocks_injection() -> bool
    uses []
{
    let rw_policy = make_policy(1024, false, false)
    let r_ok = validate_query("UPDATE users SET name = $1 WHERE id = $2", rw_policy)
    let r_semi = validate_query("UPDATE users SET name = $1; DROP TABLE users", rw_policy)
    let r_comment = validate_query("DELETE FROM users WHERE id = $1 -- all", rw_policy)
    return r_ok.ok && !r_ok.read_only_violation
        && !r_semi.ok && str_eq(r_semi.err, "multi_statement")
        && !r_comment.ok && str_eq(r_comment.err, "comment_disallowed")
}

pub fn test_standalone_helpers_ignore_strings_and_comments() -> bool
    uses []
{
    let q_commented_kw = "SELECT id FROM users /* DROP TABLE users; */ -- DELETE FROM users;"
    return has_sql_comment(q_commented_kw)
        && !has_unquoted_semicolon(q_commented_kw)
        && !has_mutating_keyword(q_commented_kw)
}
