mod audit_sqlite
import ffi_sqlite

// Production SQLite 3 audit log persistence adapter using scoped FFI("sqlite3").
// Uses linear handles (SqliteConn / SqliteStmt) so connections and statements
// cannot be leaked or double-closed, and parameterized SQL templates with `?`
// bindings (never string interpolation).
pub struct AuditRecord {
    ts_ms: i64,
    request_id: str,
    method: str,
    path: str,
    status_code: i64,
    subject: str,
    decision: str,
    latency_ms: i64,
}

pub fn init_audit_schema(db_path: str) -> i64
    uses [FFI("sqlite3"), FS.Read, FS.Write]
{
    let conn: SqliteConn = sqlite_open(db_path)
    let ch: i64 = conn.handle
    if !sqlite_is_open_handle(ch) {
        let _close_rc: i64 = sqlite_close(SqliteConn { handle: ch })
        return 1
    }
    let wal_stmt: SqliteStmt = sqlite_prepare(ch, "PRAGMA journal_mode=WAL;")
    let wsh: i64 = wal_stmt.handle
    if wsh != 0 {
        let _wal_rc: i64 = sqlite_step(wsh)
        let _wal_fin: i64 = sqlite_finalize(SqliteStmt { handle: wsh })
    } else {
        let _wal_fin: i64 = sqlite_finalize(SqliteStmt { handle: wsh })
    }
    let ddl_stmt: SqliteStmt = sqlite_prepare(ch, "CREATE TABLE IF NOT EXISTS gateway_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL, request_id TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, status_code INTEGER NOT NULL, subject TEXT NOT NULL, decision TEXT NOT NULL, latency_ms INTEGER NOT NULL);")
    let dsh: i64 = ddl_stmt.handle
    if dsh == 0 {
        let err: i64 = sqlite_errcode(ch)
        let _fin: i64 = sqlite_finalize(SqliteStmt { handle: dsh })
        let _close_rc: i64 = sqlite_close(SqliteConn { handle: ch })
        return err
    }
    let step_rc: i64 = sqlite_step(dsh)
    let _fin: i64 = sqlite_finalize(SqliteStmt { handle: dsh })
    let err: i64 = sqlite_errcode(ch)
    let _close_rc: i64 = sqlite_close(SqliteConn { handle: ch })
    if step_rc != 101 && err != 0 {
        return err
    }
    return 0
}

pub fn persist_audit_record(db_path: str, rec: AuditRecord) -> i64
    uses [FFI("sqlite3"), FS.Read, FS.Write]
{
    let conn: SqliteConn = sqlite_open(db_path)
    let ch: i64 = conn.handle
    if !sqlite_is_open_handle(ch) {
        let _close_rc: i64 = sqlite_close(SqliteConn { handle: ch })
        return 1
    }
    let stmt: SqliteStmt = sqlite_prepare(ch, "INSERT INTO gateway_audit (ts_ms, request_id, method, path, status_code, subject, decision, latency_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?);")
    let sh: i64 = stmt.handle
    if sh == 0 {
        let err: i64 = sqlite_errcode(ch)
        let _fin: i64 = sqlite_finalize(SqliteStmt { handle: sh })
        let _close_rc: i64 = sqlite_close(SqliteConn { handle: ch })
        return err
    }
    let _b1: i64 = sqlite_bind_int(sh, 1, rec.ts_ms)
    let _b2: i64 = sqlite_bind_text(sh, 2, rec.request_id)
    let _b3: i64 = sqlite_bind_text(sh, 3, rec.method)
    let _b4: i64 = sqlite_bind_text(sh, 4, rec.path)
    let _b5: i64 = sqlite_bind_int(sh, 5, rec.status_code)
    let _b6: i64 = sqlite_bind_text(sh, 6, rec.subject)
    let _b7: i64 = sqlite_bind_text(sh, 7, rec.decision)
    let _b8: i64 = sqlite_bind_int(sh, 8, rec.latency_ms)
    let step_rc: i64 = sqlite_step(sh)
    let _fin: i64 = sqlite_finalize(SqliteStmt { handle: sh })
    let err: i64 = sqlite_errcode(ch)
    let _close_rc: i64 = sqlite_close(SqliteConn { handle: ch })
    if step_rc != 101 {
        return err
    }
    return 0
}

pub fn checkpoint_wal(db_path: str) -> i64
    uses [FFI("sqlite3"), FS.Read, FS.Write]
{
    let conn: SqliteConn = sqlite_open(db_path)
    let ch: i64 = conn.handle
    if !sqlite_is_open_handle(ch) {
        let _close_rc: i64 = sqlite_close(SqliteConn { handle: ch })
        return 1
    }
    let stmt: SqliteStmt = sqlite_prepare(ch, "PRAGMA wal_checkpoint(TRUNCATE);")
    let sh: i64 = stmt.handle
    if sh != 0 {
        let _step_rc: i64 = sqlite_step(sh)
    }
    let _fin: i64 = sqlite_finalize(SqliteStmt { handle: sh })
    let err: i64 = sqlite_errcode(ch)
    let _close_rc: i64 = sqlite_close(SqliteConn { handle: ch })
    return err
}

pub fn main() -> i64
    uses [IO, FFI("sqlite3"), FS.Read, FS.Write]
{
    let db_path: str = "./data/audit.db"
    let rc_init: i64 = init_audit_schema(db_path)
    if rc_init != 0 {
        print("audit_sqlite: init failed")
        return rc_init
    }
    let rec: AuditRecord = AuditRecord { ts_ms: 1735200000000, request_id: "req-boot-1", method: "POST", path: "/api/v1/mcp/invoke", status_code: 200, subject: "system", decision: "allow", latency_ms: 2 }
    let rc_ins: i64 = persist_audit_record(db_path, rec)
    if rc_ins != 0 {
        print("audit_sqlite: insert failed")
        return rc_ins
    }
    let _rc_cp: i64 = checkpoint_wal(db_path)
    print("audit_sqlite: ok")
    return 0
}
