mod ffi_postgres

// Curated PostgreSQL libpq FFI wrapper gated by FFI("pq").
// Hardening:
//   - Scoped strictly to FFI("pq").
//   - Handles are linear structs so connections and results must be released.
//   - Queries use PQexecParams-style parameterized bindings ($1, $2, ...);
//     never construct SQL queries via raw string interpolation.

pub linear struct PgConn {
    handle: i64,
}

pub linear struct PgResult {
    handle: i64,
}

extern fn isurus_pq_connectdb(conninfo: str) -> i64 uses [FFI("pq")]
extern fn isurus_pq_finish(conn: i64) -> i64 uses [FFI("pq")]
extern fn isurus_pq_status(conn: i64) -> i64 uses [FFI("pq")]
extern fn isurus_pq_error_message(conn: i64) -> str uses [FFI("pq")]
extern fn isurus_pq_exec_params_0(conn: i64, sql: str) -> i64 uses [FFI("pq")]
extern fn isurus_pq_exec_params_1_text(conn: i64, sql: str, p1: str) -> i64 uses [FFI("pq")]
extern fn isurus_pq_exec_params_2_text(conn: i64, sql: str, p1: str, p2: str) -> i64 uses [FFI("pq")]
extern fn isurus_pq_exec_params_1_int64(conn: i64, sql: str, p1: i64) -> i64 uses [FFI("pq")]
extern fn isurus_pq_result_status(res: i64) -> i64 uses [FFI("pq")]
extern fn isurus_pq_result_error_message(res: i64) -> str uses [FFI("pq")]
extern fn isurus_pq_ntuples(res: i64) -> i64 uses [FFI("pq")]
extern fn isurus_pq_nfields(res: i64) -> i64 uses [FFI("pq")]
extern fn isurus_pq_getvalue(res: i64, row: i64, col: i64) -> str uses [FFI("pq")]
extern fn isurus_pq_clear(res: i64) -> i64 uses [FFI("pq")]
extern fn isurus_pq_lib_version() -> i64 uses [FFI("pq")]

pub fn pg_connect(conninfo: str) -> PgConn
    uses [FFI("pq")]
{
    let h: i64 = isurus_pq_connectdb(conninfo)
    return PgConn { handle: h }
}

pub fn pg_is_connected(conn: PgConn) -> bool {
    return conn.handle != 0
}

// Non-consuming predicate for raw connection handles (avoids consuming linear PgConn).
pub fn pg_is_connected_handle(h: i64) -> bool {
    return h != 0
}

pub fn pg_status(conn: i64) -> i64
    uses [FFI("pq")]
{
    return isurus_pq_status(conn)
}

pub fn pg_error_message(conn: i64) -> str
    uses [FFI("pq")]
{
    return isurus_pq_error_message(conn)
}

pub fn pg_finish(conn: PgConn) -> i64
    uses [FFI("pq")]
{
    return isurus_pq_finish(conn.handle)
}

pub fn pg_exec_params_0(conn: i64, sql: str) -> PgResult
    uses [FFI("pq")]
    pre conn != 0
{
    let r: i64 = isurus_pq_exec_params_0(conn, sql)
    return PgResult { handle: r }
}

pub fn pg_exec_params_1_text(conn: i64, sql: str, p1: str) -> PgResult
    uses [FFI("pq")]
    pre conn != 0
{
    let r: i64 = isurus_pq_exec_params_1_text(conn, sql, p1)
    return PgResult { handle: r }
}

pub fn pg_exec_params_2_text(conn: i64, sql: str, p1: str, p2: str) -> PgResult
    uses [FFI("pq")]
    pre conn != 0
{
    let r: i64 = isurus_pq_exec_params_2_text(conn, sql, p1, p2)
    return PgResult { handle: r }
}

pub fn pg_exec_params_1_int(conn: i64, sql: str, p1: i64) -> PgResult
    uses [FFI("pq")]
    pre conn != 0
{
    let r: i64 = isurus_pq_exec_params_1_int64(conn, sql, p1)
    return PgResult { handle: r }
}

pub fn pg_result_status(res: i64) -> i64
    uses [FFI("pq")]
    pre res != 0
{
    return isurus_pq_result_status(res)
}

pub fn pg_result_error_message(res: i64) -> str
    uses [FFI("pq")]
    pre res != 0
{
    return isurus_pq_result_error_message(res)
}

pub fn pg_ntuples(res: i64) -> i64
    uses [FFI("pq")]
    pre res != 0
{
    return isurus_pq_ntuples(res)
}

pub fn pg_nfields(res: i64) -> i64
    uses [FFI("pq")]
    pre res != 0
{
    return isurus_pq_nfields(res)
}

pub fn pg_getvalue(res: i64, row: i64, col: i64) -> str
    uses [FFI("pq")]
    pre res != 0
    pre row >= 0
    pre col >= 0
{
    return isurus_pq_getvalue(res, row, col)
}

pub fn pg_clear(res: PgResult) -> i64
    uses [FFI("pq")]
{
    return isurus_pq_clear(res.handle)
}

pub fn pg_lib_version() -> i64
    uses [FFI("pq")]
{
    return isurus_pq_lib_version()
}
