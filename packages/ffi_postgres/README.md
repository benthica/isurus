# `ffi_postgres` — Curated PostgreSQL `libpq` FFI Wrapper

Capability-gated Isurus wrapper for PostgreSQL `libpq` using strict `FFI("pq")`.

## Prerequisites

- **Runtime**: PostgreSQL client shared library (`libpq.so.5`, e.g., Debian/Ubuntu package `libpq5`).
- **Build / linking**: PostgreSQL development headers and unversioned linker symlink (`/usr/include/postgresql/libpq-fe.h`, `libpq.so`, e.g., `libpq-dev`), plus a C toolchain (`cc`/`gcc`) and a native shim exporting the `isurus_pq_*` symbols declared in `lib.isr`.
- Note: This package contains only the Isurus FFI declarations (`lib.isr`) and manifest (`isurus.toml`); bundled `isurus_pq_shim.c` bridges Isurus types to `libpq`.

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
    // Extract the raw i64 handle once; reading conn.handle moves the linear struct.
    let ch: i64 = conn.handle
    let status: i64 = pg_status(ch)
    if status != 0 {
        let err: str = pg_error_message(ch)
        let _rc: i64 = pg_finish(PgConn { handle: ch })
        return err
    }
    let res: PgResult = pg_exec_params_1_text(
        ch,
        "SELECT email FROM users WHERE username = $1",
        username,
    )
    let rh: i64 = res.handle
    let rows: i64 = pg_ntuples(rh)
    let mut out: str = ""
    if rows > 0 {
        out = pg_getvalue(rh, 0, 0)
    }
    let _clr: i64 = pg_clear(PgResult { handle: rh })
    let _fin: i64 = pg_finish(PgConn { handle: ch })
    return out
}
```

## Safety & Parameterized Query Notes

- **No raw SQL string interpolation**: Always pass constant SQL templates with `$1`, `$2`, ... placeholders to `pg_exec_params_*` (`PQexecParams`-style bindings). This keeps SQL syntax strictly separated from parameter data and prevents SQL injection. No raw unparameterized `PQexec` wrapper is exposed.
- **Hardening defines** (in `isurus.toml`): `ISURUS_PG_SSLMODE_VERIFY_DEFAULT=1` signals the native shim to default to TLS certificate verification (`sslmode=verify-full`) when not overridden.
- **Linear handles (`E219_USE_AFTER_MOVE`)**: `PgConn` and `PgResult` are `linear struct` types. In the current Isurus checker, any field access (including `conn.handle` or `res.handle`) consumes the linear binding, so reusing `conn` or `res` afterward fails with `E219_USE_AFTER_MOVE`. Extract the raw `i64` handle once (`let ch: i64 = conn.handle`), pass `ch` to intermediate helpers, and explicitly re-wrap it when calling `pg_clear(PgResult { handle: rh })` / `pg_finish(PgConn { handle: ch })`. Avoid calling `pg_is_connected(conn)` before finishing, since it also consumes `conn` by value (check `ch != 0` instead).
- **Preconditions & error helpers**: `pg_exec_params_*` require `pre conn != 0`; `pg_result_status`, `pg_result_error_message`, `pg_ntuples`, `pg_nfields`, and `pg_getvalue` require `pre res != 0` (and `pre row >= 0`, `pre col >= 0` for `pg_getvalue`). `pg_status` and `pg_error_message` omit `pre conn != 0` so callers can inspect `CONNECTION_BAD` and diagnostic text even after a failed connection attempt. Always check `ConnStatusType` (`CONNECTION_OK = 0`) and `ExecStatusType` (`PGRES_COMMAND_OK = 1`, `PGRES_TUPLES_OK = 2`).

## Verification

```sh
./verify.sh /path/to/isurus
```

Runs `isurus check`, `isurus audit`, and `isurus audit --ai` against `isurus.toml`, verifies `ffi_scopes: [pq]` and manifest policy/hardening settings, and checks whether `/usr/include/postgresql/libpq-fe.h` and `libpq.so` are available for runtime C linking.

## API

- Connection lifecycle (`PgConn` linear handle), `pg_is_connected`, `pg_is_connected_handle`, `pg_status`, `pg_error_message`
- Parameterized queries and transaction helpers via bundled `isurus_pq_shim.c` and system `libpq`
