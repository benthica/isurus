# `ffi_postgres` — Curated PostgreSQL `libpq` FFI Wrapper

Capability-gated Isurus wrapper for PostgreSQL `libpq` using strict `FFI("pq")`.

## Prerequisites

- **Runtime**: PostgreSQL client shared library (`libpq.so.5`, e.g., Debian/Ubuntu package `libpq5`).
- **Build / linking**: PostgreSQL development headers and unversioned linker symlink (`/usr/include/postgresql/libpq-fe.h`, `libpq.so`, e.g., `libpq-dev`), plus a C toolchain (`cc`/`gcc`) and a native shim exporting the `isurus_pq_*` symbols declared in `lib.isr`.
- Note: This package contains only the Isurus FFI declarations (`lib.isr`) and manifest (`isurus.toml`); no `.c`/`.h` shim files are bundled here.

## Capabilities & Policy

- **Primary**: `FFI("pq")` (all 15 `extern fn isurus_pq_*` bindings and public wrappers are strictly scoped to `"pq"`).
- **Network capability note**: `Net.Connect` is not a built-in capability in this version of Isurus (`E206_UNKNOWN_CAPABILITY`), so `pg_connect` is gated strictly by `FFI("pq")`.
- **Pure**: `pg_is_connected` requires no capabilities.

```toml
[policy]
allow = ["FFI(\"pq\")"]
allow_ffi = ["pq"]
```

## Usage Example

```isr
mod example
use ffi_postgres

fn fetch_user_email(conninfo: str, username: str) -> str
    uses [FFI("pq")]
{
    let conn: PgConn = pg_connect(conninfo)
    let status: i64 = pg_status(conn.handle)
    if status != 0 {
        let err: str = pg_error_message(conn.handle)
        let _rc: i64 = pg_finish(conn)
        return err
    }
    let res: PgResult = pg_exec_params_1_text(
        conn.handle,
        "SELECT email FROM users WHERE username = $1",
        username,
    )
    let rows: i64 = pg_ntuples(res.handle)
    let mut out: str = ""
    if rows > 0 {
        out = pg_getvalue(res.handle, 0, 0)
    }
    let _clr: i64 = pg_clear(res)
    let _fin: i64 = pg_finish(conn)
    return out
}
```

## Safety & Parameterized Query Notes

- **No raw SQL string interpolation**: Always pass constant SQL templates with `$1`, `$2`, ... placeholders to `pg_exec_params_*` (`PQexecParams`-style bindings). This keeps SQL syntax strictly separated from parameter data and prevents SQL injection. No raw unparameterized `PQexec` wrapper is exposed.
- **Hardening defines** (in `isurus.toml`): `ISURUS_PG_SSLMODE_VERIFY_DEFAULT=1` signals the native shim to default to TLS certificate verification (`sslmode=verify-full`) when not overridden.
- **Linear handles**: `PgConn` and `PgResult` are `linear struct` types and must be explicitly consumed via `pg_finish` and `pg_clear`. Note that `pg_is_connected(conn: PgConn)` takes `PgConn` by value.
- **Preconditions & error helpers**: `pg_exec_params_*` require `pre conn != 0`; `pg_result_status`, `pg_result_error_message`, `pg_ntuples`, `pg_nfields`, and `pg_getvalue` require `pre res != 0` (and `pre row >= 0`, `pre col >= 0` for `pg_getvalue`). `pg_status` and `pg_error_message` omit `pre conn != 0` so callers can inspect `CONNECTION_BAD` and diagnostic text even after a failed connection attempt. Always check `ConnStatusType` (`CONNECTION_OK = 0`) and `ExecStatusType` (`PGRES_COMMAND_OK = 1`, `PGRES_TUPLES_OK = 2`).

## Verification

```sh
./verify.sh /path/to/isurus
```

Runs `isurus check`, `isurus audit`, and `isurus audit --ai` against `isurus.toml`, verifies `ffi_scopes: [pq]` and manifest policy/hardening settings, and checks whether `/usr/include/postgresql/libpq-fe.h` and `libpq.so` are available for runtime C linking.
