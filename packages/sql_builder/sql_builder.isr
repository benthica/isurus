mod sql_builder

// Zero-capability (uses []) safe parameterized SQL builder for PostgreSQL ($1..$N)
// and SQLite (?) dialects.
//
// Security invariants:
// - Identifiers (tables and columns) must strictly match [a-zA-Z_][a-zA-Z0-9_]*
//   with length 1..=63.
// - Raw SQL metacharacters / injection tokens (semicolons, line/block comments,
//   quotes, backticks, backslashes) are explicitly rejected before allowlist scanning.
// - All dynamic values are emitted strictly as dialect-appropriate placeholders
//   ($1..$N for PostgreSQL, ? for SQLite); no raw value interpolation is provided.
// - LIMIT and OFFSET are strictly bounded (0 <= limit <= 10000, 0 <= offset <= 1000000).
// - UPDATE and DELETE require a non-empty WHERE column list to prevent accidental
//   full-table mutations.

pub struct SqlQuery {
    ok: bool,
    sql: str,
    param_count: i64,
    err: str,
}

pub fn dialect_postgres() -> i64 {
    return 1
}

pub fn dialect_sqlite() -> i64 {
    return 2
}

pub fn max_ident_len() -> i64 {
    return 63
}

pub fn max_limit() -> i64 {
    return 10000
}

pub fn max_offset() -> i64 {
    return 1000000
}

fn sql_ok(sql: str, param_count: i64) -> SqlQuery {
    return SqlQuery {
        ok: true,
        sql: sql,
        param_count: param_count,
        err: "",
    }
}

fn sql_err(msg: str) -> SqlQuery {
    return SqlQuery {
        ok: false,
        sql: "",
        param_count: 0,
        err: msg,
    }
}

fn is_valid_dialect(dialect: i64) -> bool {
    return dialect == 1 || dialect == 2
}

fn placeholder(dialect: i64, idx: i64) -> str {
    if dialect == 1 {
        return str_concat("$", i64_to_str(idx))
    }
    return "?"
}

// Explicit defense rejecting common SQL injection tokens in identifiers.
pub fn has_injection_token(s: str) -> bool {
    return str_contains(s, ";")
        || str_contains(s, "--")
        || str_contains(s, "/*")
        || str_contains(s, "*/")
        || str_contains(s, "'")
        || str_contains(s, "\"")
        || str_contains(s, "`")
        || str_contains(s, "\\")
}

fn is_ascii_alpha(ch: str) -> bool {
    return str_contains("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", ch)
}

fn is_ascii_digit(ch: str) -> bool {
    return str_contains("0123456789", ch)
}

fn is_ident_start(ch: str) -> bool {
    return is_ascii_alpha(ch) || str_eq(ch, "_")
}

fn is_ident_char(ch: str) -> bool {
    return is_ident_start(ch) || is_ascii_digit(ch)
}

// Validates a SQL identifier against the strict pattern [a-zA-Z_][a-zA-Z0-9_]*
// (length 1..=63) with explicit injection-token rejection.
pub fn is_safe_ident(ident: str) -> bool {
    let n = str_len(ident)
    if n <= 0 || n > 63 {
        return false
    }
    if has_injection_token(ident) {
        return false
    }
    let first = str_slice(ident, 0, 1)
    if !is_ident_start(first) {
        return false
    }
    let mut i = 1
    while i < n {
        let ch = str_slice(ident, i, i + 1)
        if !is_ident_char(ch) {
            return false
        }
        i = i + 1
    }
    return true
}

fn validate_ident_list(idents: vec[str]) -> bool {
    let mut i = 0
    while i < idents.len() {
        if !is_safe_ident(idents[i]) {
            return false
        }
        i = i + 1
    }
    return true
}

// Validates LIMIT and OFFSET bounds: 0 <= limit <= 10000 and 0 <= offset <= 1000000.
pub fn validate_limit_offset(limit: i64, offset: i64) -> bool {
    return limit >= 0 && limit <= 10000 && offset >= 0 && offset <= 1000000
}

fn join_cols(cols: vec[str]) -> str {
    let mut out = ""
    let mut i = 0
    while i < cols.len() {
        if i > 0 {
            out = str_concat(out, ", ")
        }
        out = str_concat(out, cols[i])
        i = i + 1
    }
    return out
}

fn build_where_clause(dialect: i64, where_cols: vec[str], start_idx: i64) -> str {
    let mut out = ""
    let mut i = 0
    while i < where_cols.len() {
        if i > 0 {
            out = str_concat(out, " AND ")
        }
        out = str_concat(out, where_cols[i])
        out = str_concat(out, " = ")
        out = str_concat(out, placeholder(dialect, start_idx + i))
        i = i + 1
    }
    return out
}

// Builds a parameterized SELECT query without LIMIT/OFFSET.
pub fn build_select_no_limit(dialect: i64, table: str, cols: vec[str], where_cols: vec[str]) -> SqlQuery {
    if !is_valid_dialect(dialect) {
        return sql_err("invalid dialect")
    }
    if !is_safe_ident(table) {
        return sql_err("unsafe table identifier")
    }
    if cols.len() == 0 {
        return sql_err("select requires at least one column")
    }
    if !validate_ident_list(cols) {
        return sql_err("unsafe column identifier")
    }
    if !validate_ident_list(where_cols) {
        return sql_err("unsafe where identifier")
    }
    let mut sql = str_concat("SELECT ", join_cols(cols))
    sql = str_concat(sql, " FROM ")
    sql = str_concat(sql, table)
    if where_cols.len() > 0 {
        sql = str_concat(sql, " WHERE ")
        sql = str_concat(sql, build_where_clause(dialect, where_cols, 1))
    }
    return sql_ok(sql, where_cols.len())
}

// Builds a parameterized SELECT query with strictly bounded LIMIT and OFFSET.
pub fn build_select(dialect: i64, table: str, cols: vec[str], where_cols: vec[str], limit: i64, offset: i64) -> SqlQuery {
    if !validate_limit_offset(limit, offset) {
        return sql_err("limit or offset out of bounds")
    }
    let base = build_select_no_limit(dialect, table, cols, where_cols)
    if !base.ok {
        return base
    }
    let mut sql = str_concat(base.sql, " LIMIT ")
    sql = str_concat(sql, i64_to_str(limit))
    sql = str_concat(sql, " OFFSET ")
    sql = str_concat(sql, i64_to_str(offset))
    return sql_ok(sql, base.param_count)
}

// Builds a parameterized INSERT query.
pub fn build_insert(dialect: i64, table: str, cols: vec[str]) -> SqlQuery {
    if !is_valid_dialect(dialect) {
        return sql_err("invalid dialect")
    }
    if !is_safe_ident(table) {
        return sql_err("unsafe table identifier")
    }
    if cols.len() == 0 {
        return sql_err("insert requires at least one column")
    }
    if !validate_ident_list(cols) {
        return sql_err("unsafe column identifier")
    }
    let mut vals = ""
    let mut i = 0
    while i < cols.len() {
        if i > 0 {
            vals = str_concat(vals, ", ")
        }
        vals = str_concat(vals, placeholder(dialect, i + 1))
        i = i + 1
    }
    let mut sql = str_concat("INSERT INTO ", table)
    sql = str_concat(sql, " (")
    sql = str_concat(sql, join_cols(cols))
    sql = str_concat(sql, ") VALUES (")
    sql = str_concat(sql, vals)
    sql = str_concat(sql, ")")
    return sql_ok(sql, cols.len())
}

// Builds a parameterized UPDATE query. Requires non-empty set_cols and where_cols.
pub fn build_update(dialect: i64, table: str, set_cols: vec[str], where_cols: vec[str]) -> SqlQuery {
    if !is_valid_dialect(dialect) {
        return sql_err("invalid dialect")
    }
    if !is_safe_ident(table) {
        return sql_err("unsafe table identifier")
    }
    if set_cols.len() == 0 {
        return sql_err("update requires at least one set column")
    }
    if where_cols.len() == 0 {
        return sql_err("update requires non-empty where clause")
    }
    if !validate_ident_list(set_cols) {
        return sql_err("unsafe set identifier")
    }
    if !validate_ident_list(where_cols) {
        return sql_err("unsafe where identifier")
    }
    let mut sets = ""
    let mut i = 0
    while i < set_cols.len() {
        if i > 0 {
            sets = str_concat(sets, ", ")
        }
        sets = str_concat(sets, set_cols[i])
        sets = str_concat(sets, " = ")
        sets = str_concat(sets, placeholder(dialect, i + 1))
        i = i + 1
    }
    let mut sql = str_concat("UPDATE ", table)
    sql = str_concat(sql, " SET ")
    sql = str_concat(sql, sets)
    sql = str_concat(sql, " WHERE ")
    sql = str_concat(sql, build_where_clause(dialect, where_cols, set_cols.len() + 1))
    return sql_ok(sql, set_cols.len() + where_cols.len())
}

// Builds a parameterized DELETE query. Requires non-empty where_cols.
pub fn build_delete(dialect: i64, table: str, where_cols: vec[str]) -> SqlQuery {
    if !is_valid_dialect(dialect) {
        return sql_err("invalid dialect")
    }
    if !is_safe_ident(table) {
        return sql_err("unsafe table identifier")
    }
    if where_cols.len() == 0 {
        return sql_err("delete requires non-empty where clause")
    }
    if !validate_ident_list(where_cols) {
        return sql_err("unsafe where identifier")
    }
    let mut sql = str_concat("DELETE FROM ", table)
    sql = str_concat(sql, " WHERE ")
    sql = str_concat(sql, build_where_clause(dialect, where_cols, 1))
    return sql_ok(sql, where_cols.len())
}

// Dialect convenience wrappers.

pub fn pg_select(table: str, cols: vec[str], where_cols: vec[str], limit: i64, offset: i64) -> SqlQuery {
    return build_select(1, table, cols, where_cols, limit, offset)
}

pub fn sqlite_select(table: str, cols: vec[str], where_cols: vec[str], limit: i64, offset: i64) -> SqlQuery {
    return build_select(2, table, cols, where_cols, limit, offset)
}

pub fn pg_insert(table: str, cols: vec[str]) -> SqlQuery {
    return build_insert(1, table, cols)
}

pub fn sqlite_insert(table: str, cols: vec[str]) -> SqlQuery {
    return build_insert(2, table, cols)
}

pub fn pg_update(table: str, set_cols: vec[str], where_cols: vec[str]) -> SqlQuery {
    return build_update(1, table, set_cols, where_cols)
}

pub fn sqlite_update(table: str, set_cols: vec[str], where_cols: vec[str]) -> SqlQuery {
    return build_update(2, table, set_cols, where_cols)
}

pub fn pg_delete(table: str, where_cols: vec[str]) -> SqlQuery {
    return build_delete(1, table, where_cols)
}

pub fn sqlite_delete(table: str, where_cols: vec[str]) -> SqlQuery {
    return build_delete(2, table, where_cols)
}
