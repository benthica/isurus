mod pg_adapter
import db

// Scoped FFI("pq") PostgreSQL adapter using linear handles and parameterized queries.
// Link with deploy/isurus_pq_shim.c and `-lpq` when deploying against live PostgreSQL.

pub linear struct PgConn {
    handle: i64,
}

pub linear struct PgResult {
    handle: i64,
}

extern fn isurus_pq_connectdb(conninfo: str) -> i64 uses [FFI("pq")]
extern fn isurus_pq_finish(conn: i64) -> i64 uses [FFI("pq")]
extern fn isurus_pq_status(conn: i64) -> i64 uses [FFI("pq")]
extern fn isurus_pq_exec_params_1_text(conn: i64, sql: str, p1: str) -> i64 uses [FFI("pq")]
extern fn isurus_pq_ntuples(res: i64) -> i64 uses [FFI("pq")]
extern fn isurus_pq_getvalue(res: i64, row: i64, col: i64) -> str uses [FFI("pq")]
extern fn isurus_pq_clear(res: i64) -> i64 uses [FFI("pq")]

pub fn pg_open(conninfo: secret[str]) -> PgConn
    uses [FFI("pq")]
{
    let h: i64 = isurus_pq_connectdb(declassify(conninfo))
    return PgConn { handle: h }
}

pub fn pg_close(conn: PgConn) -> i64
    uses [FFI("pq")]
{
    return isurus_pq_finish(conn.handle)
}

// Fail-closed parameterized query: rejects unsafe SQL before crossing FFI("pq").
pub fn pg_query_one_text(conn_handle: i64, sql: str, param1: str) -> res[str, str]
    uses [FFI("pq")]
{
    if conn_handle == 0 || isurus_pq_status(conn_handle) != 0 {
        return Err("postgres_not_connected")
    }
    if !sql_is_safe_parameterized(sql) {
        return Err("rejected_unsafe_sql_query")
    }
    let res_h: i64 = isurus_pq_exec_params_1_text(conn_handle, sql, param1)
    if res_h == 0 {
        return Err("postgres_exec_failed")
    }
    let rows: i64 = isurus_pq_ntuples(res_h)
    let out: str = if rows > 0 { isurus_pq_getvalue(res_h, 0, 0) } else { "" }
    let _c: i64 = isurus_pq_clear(res_h)
    return Ok(out)
}
