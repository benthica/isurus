mod test_sql_builder

import sql_builder

pub fn test_safe_ident_valid() -> bool {
    return is_safe_ident("users")
        && is_safe_ident("_internal")
        && is_safe_ident("User_Profile_2")
        && is_safe_ident("a")
        && is_safe_ident("A0")
}

pub fn test_safe_ident_rejects_injection() -> bool {
    return !is_safe_ident("")
        && !is_safe_ident("1users")
        && !is_safe_ident("users; DROP TABLE users;--")
        && !is_safe_ident("users--")
        && !is_safe_ident("users/*comment*/")
        && !is_safe_ident("users' OR '1'='1")
        && !is_safe_ident("users\"name")
        && !is_safe_ident("users`name")
        && !is_safe_ident("users\\name")
        && !is_safe_ident("users name")
        && !is_safe_ident("public.users")
        && !is_safe_ident("user-id")
        && has_injection_token("a;b")
        && has_injection_token("a--b")
        && has_injection_token("a/*b*/")
        && has_injection_token("a'b")
        && has_injection_token("a\"b")
        && !has_injection_token("safe_col_1")
}

pub fn test_safe_ident_max_len() -> bool {
    let ok63 = "a12345678901234567890123456789012345678901234567890123456789012"
    let bad64 = str_concat(ok63, "3")
    return str_len(ok63) == 63
        && str_len(bad64) == 64
        && is_safe_ident(ok63)
        && !is_safe_ident(bad64)
}

pub fn test_pg_select() -> bool {
    let q = pg_select("users", ["id", "email"], ["active", "role"], 50, 10)
    return q.ok
        && q.param_count == 2
        && str_eq(q.sql, "SELECT id, email FROM users WHERE active = $1 AND role = $2 LIMIT 50 OFFSET 10")
}

pub fn test_sqlite_select() -> bool {
    let q = sqlite_select("users", ["id", "email"], ["active", "role"], 25, 0)
    return q.ok
        && q.param_count == 2
        && str_eq(q.sql, "SELECT id, email FROM users WHERE active = ? AND role = ? LIMIT 25 OFFSET 0")
}

pub fn test_select_no_where_and_no_limit() -> bool {
    let empty_w: vec[str] = []
    let q1 = build_select(dialect_postgres(), "items", ["id"], empty_w, 10, 0)
    let q2 = build_select_no_limit(dialect_sqlite(), "items", ["id", "name"], empty_w)
    return q1.ok
        && q1.param_count == 0
        && str_eq(q1.sql, "SELECT id FROM items LIMIT 10 OFFSET 0")
        && q2.ok
        && q2.param_count == 0
        && str_eq(q2.sql, "SELECT id, name FROM items")
}

pub fn test_limit_offset_bounds() -> bool {
    let empty_w: vec[str] = []
    let neg_limit = pg_select("items", ["id"], empty_w, -1, 0)
    let neg_offset = pg_select("items", ["id"], empty_w, 10, -5)
    let huge_limit = pg_select("items", ["id"], empty_w, 10001, 0)
    let huge_offset = pg_select("items", ["id"], empty_w, 10, 1000001)
    let edge_ok = pg_select("items", ["id"], empty_w, 10000, 1000000)
    return validate_limit_offset(0, 0)
        && validate_limit_offset(10000, 1000000)
        && !validate_limit_offset(-1, 0)
        && !validate_limit_offset(0, -1)
        && !validate_limit_offset(10001, 0)
        && !validate_limit_offset(0, 1000001)
        && !neg_limit.ok
        && !neg_offset.ok
        && !huge_limit.ok
        && !huge_offset.ok
        && edge_ok.ok
}

pub fn test_pg_and_sqlite_insert() -> bool {
    let q_pg = pg_insert("users", ["name", "email", "role"])
    let q_sq = sqlite_insert("users", ["name", "email", "role"])
    return q_pg.ok
        && q_pg.param_count == 3
        && str_eq(q_pg.sql, "INSERT INTO users (name, email, role) VALUES ($1, $2, $3)")
        && q_sq.ok
        && q_sq.param_count == 3
        && str_eq(q_sq.sql, "INSERT INTO users (name, email, role) VALUES (?, ?, ?)")
}

pub fn test_pg_and_sqlite_update() -> bool {
    let q_pg = pg_update("users", ["email", "updated_at"], ["id", "tenant_id"])
    let q_sq = sqlite_update("users", ["email", "updated_at"], ["id", "tenant_id"])
    let empty_w: vec[str] = []
    let no_where = pg_update("users", ["email"], empty_w)
    return q_pg.ok
        && q_pg.param_count == 4
        && str_eq(q_pg.sql, "UPDATE users SET email = $1, updated_at = $2 WHERE id = $3 AND tenant_id = $4")
        && q_sq.ok
        && q_sq.param_count == 4
        && str_eq(q_sq.sql, "UPDATE users SET email = ?, updated_at = ? WHERE id = ? AND tenant_id = ?")
        && !no_where.ok
}

pub fn test_pg_and_sqlite_delete() -> bool {
    let q_pg = pg_delete("sessions", ["user_id", "token_hash"])
    let q_sq = sqlite_delete("sessions", ["user_id", "token_hash"])
    let empty_w: vec[str] = []
    let no_where = sqlite_delete("sessions", empty_w)
    return q_pg.ok
        && q_pg.param_count == 2
        && str_eq(q_pg.sql, "DELETE FROM sessions WHERE user_id = $1 AND token_hash = $2")
        && q_sq.ok
        && q_sq.param_count == 2
        && str_eq(q_sq.sql, "DELETE FROM sessions WHERE user_id = ? AND token_hash = ?")
        && !no_where.ok
}

pub fn test_builders_reject_unsafe_inputs() -> bool {
    let bad_table = pg_insert("users; DROP TABLE users;--", ["name"])
    let bad_col = sqlite_select("users", ["id", "name'"], ["id"], 10, 0)
    let bad_where = pg_delete("users", ["id OR 1=1--"])
    let bad_dialect = build_insert(99, "users", ["name"])
    let empty_cols: vec[str] = []
    let no_cols = pg_select("users", empty_cols, empty_cols, 10, 0)
    return !bad_table.ok
        && !bad_col.ok
        && !bad_where.ok
        && !bad_dialect.ok
        && !no_cols.ok
}
