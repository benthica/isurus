mod test_postgres_e2e

import lib

// Live E2E test exercising the real ffi_postgres bindings against PostgreSQL.
// Requires libpq-dev headers and the native isurus_pq_* C shim at link time (CI-only).
//
// Connection URL is read from DATABASE_URL; if unset, defaults to the
// db-integration service container defined in .github/workflows/ci.yml
// (postgres:16-alpine on 127.0.0.1:5432, db=isurus_ci, user=isurus).
// sslmode=disable matches the unencrypted CI service container while
// ffi_postgres keeps ISURUS_PG_SSLMODE_VERIFY_DEFAULT=1 for production defaults.
//
// Linear handle note: in Isurus v3.2.0, reading `.handle` on a linear struct
// consumes that binding (E219_USE_AFTER_MOVE if reused). We extract each handle
// once into an `i64` for the raw-handle query calls and reconstruct
// `PgConn { handle: ... }` / `PgResult { handle: ... }` when calling
// `pg_finish` / `pg_clear`.

fn get_database_url() -> str
    uses [Env]
{
    match env_get("DATABASE_URL") {
        Some(url) => return url,
        None => return "postgresql://isurus:isurus_ci_password@127.0.0.1:5432/isurus_ci?sslmode=disable",
    }
    return "postgresql://isurus:isurus_ci_password@127.0.0.1:5432/isurus_ci?sslmode=disable"
}

fn check_command_ok(res_h: i64, label: str) -> i64
    uses [IO, FFI("pq")]
    pre res_h != 0
{
    let st: i64 = pg_result_status(res_h)
    // PGRES_COMMAND_OK = 1
    if st != 1 {
        let msg: str = pg_result_error_message(res_h)
        print(str_concat("FAIL ", str_concat(label, str_concat(": ", msg))))
        return 1
    }
    return 0
}

fn run_postgres_e2e() -> i64
    uses [IO, Env, FFI("pq")]
{
    let conninfo: str = get_database_url()
    let libver: i64 = pg_lib_version()
    if libver <= 0 {
        print("FAIL pg_lib_version returned non-positive version")
        return 1
    }

    let conn: PgConn = pg_connect(conninfo)
    let conn_h: i64 = conn.handle
    if conn_h == 0 {
        let _fin_null: i64 = pg_finish(PgConn { handle: conn_h })
        print("FAIL pg_connect returned null handle")
        return 1
    }

    let conn_st: i64 = pg_status(conn_h)
    // CONNECTION_OK = 0
    if conn_st != 0 {
        let err: str = pg_error_message(conn_h)
        let _fin_err: i64 = pg_finish(PgConn { handle: conn_h })
        print(str_concat("FAIL pg_status != CONNECTION_OK: ", err))
        return 1
    }

    // 1. Create a session-scoped temporary table (no raw string interpolation).
    let res_create: PgResult = pg_exec_params_0(
        conn_h,
        "CREATE TEMP TABLE isurus_e2e_items (id SERIAL PRIMARY KEY, slug TEXT NOT NULL UNIQUE, label TEXT NOT NULL)",
    )
    let create_h: i64 = res_create.handle
    if create_h == 0 {
        let _clr0: i64 = pg_clear(PgResult { handle: create_h })
        let _fin0: i64 = pg_finish(PgConn { handle: conn_h })
        print("FAIL CREATE TEMP TABLE returned null PgResult")
        return 1
    }
    let mut rc: i64 = check_command_ok(create_h, "CREATE TEMP TABLE")
    let _clr_create: i64 = pg_clear(PgResult { handle: create_h })
    if rc != 0 {
        let _fin1: i64 = pg_finish(PgConn { handle: conn_h })
        return rc
    }

    // 2. Parameterized INSERT using pg_exec_params_2_text ($1, $2).
    let res_ins: PgResult = pg_exec_params_2_text(
        conn_h,
        "INSERT INTO isurus_e2e_items (slug, label) VALUES ($1, $2)",
        "alpha-1",
        "isurus_pg_ok",
    )
    let ins_h: i64 = res_ins.handle
    if ins_h == 0 {
        let _clr_ins0: i64 = pg_clear(PgResult { handle: ins_h })
        let _fin2: i64 = pg_finish(PgConn { handle: conn_h })
        print("FAIL INSERT returned null PgResult")
        return 1
    }
    rc = check_command_ok(ins_h, "INSERT")
    let _clr_ins: i64 = pg_clear(PgResult { handle: ins_h })
    if rc != 0 {
        let _fin3: i64 = pg_finish(PgConn { handle: conn_h })
        return rc
    }

    // 3. Parameterized SELECT using pg_exec_params_1_text ($1) and verify result.
    let res_sel: PgResult = pg_exec_params_1_text(
        conn_h,
        "SELECT slug, label FROM isurus_e2e_items WHERE slug = $1",
        "alpha-1",
    )
    let sel_h: i64 = res_sel.handle
    if sel_h == 0 {
        let _clr_sel0: i64 = pg_clear(PgResult { handle: sel_h })
        let _fin4: i64 = pg_finish(PgConn { handle: conn_h })
        print("FAIL SELECT returned null PgResult")
        return 1
    }

    let sel_st: i64 = pg_result_status(sel_h)
    // PGRES_TUPLES_OK = 2
    if sel_st != 2 {
        let sel_err: str = pg_result_error_message(sel_h)
        let _clr_sel_err: i64 = pg_clear(PgResult { handle: sel_h })
        let _fin5: i64 = pg_finish(PgConn { handle: conn_h })
        print(str_concat("FAIL SELECT status != PGRES_TUPLES_OK: ", sel_err))
        return 1
    }

    let rows: i64 = pg_ntuples(sel_h)
    let cols: i64 = pg_nfields(sel_h)
    let mut got_slug: str = ""
    let mut got_label: str = ""
    if rows == 1 && cols == 2 {
        got_slug = pg_getvalue(sel_h, 0, 0)
        got_label = pg_getvalue(sel_h, 0, 1)
    }
    let _clr_sel: i64 = pg_clear(PgResult { handle: sel_h })

    if rows != 1 || cols != 2 {
        let _fin6: i64 = pg_finish(PgConn { handle: conn_h })
        print("FAIL SELECT returned unexpected row/col count")
        return 1
    }
    if !str_eq(got_slug, "alpha-1") || !str_eq(got_label, "isurus_pg_ok") {
        let _fin7: i64 = pg_finish(PgConn { handle: conn_h })
        print(str_concat("FAIL SELECT value mismatch: ", got_label))
        return 1
    }

    // 4. Clean up temporary table via pg_exec_params_0.
    let res_drop: PgResult = pg_exec_params_0(
        conn_h,
        "DROP TABLE isurus_e2e_items",
    )
    let drop_h: i64 = res_drop.handle
    if drop_h == 0 {
        let _clr_drop0: i64 = pg_clear(PgResult { handle: drop_h })
        let _fin8: i64 = pg_finish(PgConn { handle: conn_h })
        print("FAIL DROP TABLE returned null PgResult")
        return 1
    }
    rc = check_command_ok(drop_h, "DROP TABLE")
    let _clr_drop: i64 = pg_clear(PgResult { handle: drop_h })

    // 5. Close connection cleanly (consumes linear PgConn).
    let _fin_ok: i64 = pg_finish(PgConn { handle: conn_h })

    if rc != 0 {
        return rc
    }
    print("OK: test_postgres_e2e passed")
    return 0
}

pub fn main()
    uses [IO, Env, FFI("pq")]
{
    let rc: i64 = run_postgres_e2e()
    assert(rc == 0)
}
