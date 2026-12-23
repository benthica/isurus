mod ffi_sqlite

// Curated SQLite 3 FFI wrapper gated by FFI("sqlite3").
// Hardening:
//   - Compile with SQLITE_OMIT_LOAD_EXTENSION=1 and SQLITE_DQS=0.
//   - Handles are linear structs so connections and statements must be closed.
//   - Queries use prepared statements and explicit parameter binding.

pub linear struct SqliteConn {
    handle: i64,
}

pub linear struct SqliteStmt {
    handle: i64,
}

extern fn isurus_sqlite3_open(path: str) -> i64 uses [FFI("sqlite3")]
extern fn isurus_sqlite3_close(conn: i64) -> i64 uses [FFI("sqlite3")]
extern fn isurus_sqlite3_prepare(conn: i64, sql: str) -> i64 uses [FFI("sqlite3")]
extern fn isurus_sqlite3_finalize(stmt: i64) -> i64 uses [FFI("sqlite3")]
extern fn isurus_sqlite3_bind_int64(stmt: i64, index: i64, value: i64) -> i64 uses [FFI("sqlite3")]
extern fn isurus_sqlite3_bind_text(stmt: i64, index: i64, value: str) -> i64 uses [FFI("sqlite3")]
extern fn isurus_sqlite3_step(stmt: i64) -> i64 uses [FFI("sqlite3")]
extern fn isurus_sqlite3_changes(conn: i64) -> i64 uses [FFI("sqlite3")]
extern fn isurus_sqlite3_last_insert_rowid(conn: i64) -> i64 uses [FFI("sqlite3")]
extern fn isurus_sqlite3_errcode(conn: i64) -> i64 uses [FFI("sqlite3")]
extern fn isurus_sqlite3_version_number() -> i64 uses [FFI("sqlite3")]

pub fn sqlite_open(path: str) -> SqliteConn
    uses [FFI("sqlite3"), FS.Read, FS.Write]
{
    let h: i64 = isurus_sqlite3_open(path)
    return SqliteConn { handle: h }
}

pub fn sqlite_is_open(conn: SqliteConn) -> bool {
    return conn.handle != 0
}

// Non-consuming predicate for raw connection handles (avoids consuming linear SqliteConn).
pub fn sqlite_is_open_handle(h: i64) -> bool {
    return h != 0
}

pub fn sqlite_close(conn: SqliteConn) -> i64
    uses [FFI("sqlite3")]
{
    return isurus_sqlite3_close(conn.handle)
}

pub fn sqlite_prepare(conn: i64, sql: str) -> SqliteStmt
    uses [FFI("sqlite3")]
    pre conn != 0
{
    let s: i64 = isurus_sqlite3_prepare(conn, sql)
    return SqliteStmt { handle: s }
}

pub fn sqlite_bind_int(stmt: i64, index: i64, value: i64) -> i64
    uses [FFI("sqlite3")]
    pre stmt != 0
    pre index >= 1
{
    return isurus_sqlite3_bind_int64(stmt, index, value)
}

pub fn sqlite_bind_text(stmt: i64, index: i64, value: str) -> i64
    uses [FFI("sqlite3")]
    pre stmt != 0
    pre index >= 1
{
    return isurus_sqlite3_bind_text(stmt, index, value)
}

pub fn sqlite_step(stmt: i64) -> i64
    uses [FFI("sqlite3")]
    pre stmt != 0
{
    return isurus_sqlite3_step(stmt)
}

pub fn sqlite_finalize(stmt: SqliteStmt) -> i64
    uses [FFI("sqlite3")]
{
    return isurus_sqlite3_finalize(stmt.handle)
}

pub fn sqlite_changes(conn: i64) -> i64
    uses [FFI("sqlite3")]
    pre conn != 0
{
    return isurus_sqlite3_changes(conn)
}

pub fn sqlite_last_insert_rowid(conn: i64) -> i64
    uses [FFI("sqlite3")]
    pre conn != 0
{
    return isurus_sqlite3_last_insert_rowid(conn)
}

pub fn sqlite_errcode(conn: i64) -> i64
    uses [FFI("sqlite3")]
{
    return isurus_sqlite3_errcode(conn)
}

pub fn sqlite_version_number() -> i64
    uses [FFI("sqlite3")]
{
    return isurus_sqlite3_version_number()
}
