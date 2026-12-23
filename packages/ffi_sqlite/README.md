# `ffi_sqlite` — Curated SQLite 3 FFI Wrapper

Capability-gated Isurus wrapper for SQLite 3 using scoped `FFI("sqlite3")`.

## Prerequisites

- **Runtime**: SQLite 3 shared library (`libsqlite3.so.0`, e.g., Debian/Ubuntu package `libsqlite3-0`).
- **Build / linking**: SQLite 3 development headers and unversioned linker symlink (`sqlite3.h`, `libsqlite3.so`, e.g., `libsqlite3-dev`), plus a C toolchain (`cc`/`gcc`) and a native shim exporting the `isurus_sqlite3_*` symbols declared in `lib.isr`.
- Note: This package contains only the Isurus FFI declarations (`lib.isr`) and manifest (`isurus.toml`); no `.c`/`.h` shim files are bundled here.

## Capabilities & Policy

- **Primary**: `FFI("sqlite3")` (all 11 `extern fn isurus_sqlite3_*` bindings and public wrappers are scoped to `"sqlite3"`).
- **Secondary**: `FS.Read`, `FS.Write` (`sqlite_open` only, for database file access).
- **Pure**: `sqlite_is_open` requires no capabilities.

```toml
[policy]
allow = ["FFI(\"sqlite3\")", "FS.Read", "FS.Write"]
allow_ffi = ["sqlite3"]
```

## Usage Example

```isr
mod example
use ffi_sqlite

fn insert_user(db_path: str, id: i64, name: str) -> i64
    uses [FFI("sqlite3"), FS.Read, FS.Write]
{
    let conn: SqliteConn = sqlite_open(db_path)
    // Check handle validity before calling sqlite_prepare (pre conn != 0)
    let stmt: SqliteStmt = sqlite_prepare(conn.handle, "INSERT INTO users (id, name) VALUES (?, ?)")
    let _r1: i64 = sqlite_bind_int(stmt.handle, 1, id)
    let _r2: i64 = sqlite_bind_text(stmt.handle, 2, name)
    let step_rc: i64 = sqlite_step(stmt.handle)
    let _fin_rc: i64 = sqlite_finalize(stmt)
    let err: i64 = sqlite_errcode(conn.handle)
    let _close_rc: i64 = sqlite_close(conn)
    if step_rc != 101 { return err }
    return 0
}
```

## Safety & Error-Handling Notes

- **No raw SQL string interpolation**: Always pass constant SQL templates with `?` placeholders to `sqlite_prepare`, then bind user input with `sqlite_bind_int` / `sqlite_bind_text` (1-based index; enforced by `pre index >= 1`).
- **Hardening defines** (in `isurus.toml`): `SQLITE_OMIT_LOAD_EXTENSION=1` disables runtime native extension loading; `SQLITE_DQS=0` disables double-quoted string literals.
- **Linear handles**: `SqliteConn` and `SqliteStmt` are `linear struct` types and must be explicitly consumed via `sqlite_close` and `sqlite_finalize`. Note that `sqlite_is_open(conn: SqliteConn)` currently takes `SqliteConn` by value.
- **Preconditions & error codes**: `sqlite_prepare`, `sqlite_changes`, and `sqlite_last_insert_rowid` require `pre conn != 0`; `sqlite_bind_int`, `sqlite_bind_text`, and `sqlite_step` require `pre stmt != 0`; `sqlite_errcode(conn)` omits `pre conn != 0` so callers can inspect status codes even when a handle is zero. Always check returned SQLite status codes (e.g., `SQLITE_OK = 0`, `SQLITE_ROW = 100`, `SQLITE_DONE = 101`).

## Verification

```sh
./verify.sh /path/to/isurus
```

Runs `isurus check`, `isurus audit`, and `isurus audit --ai` against `isurus.toml`, verifies `ffi_scopes: [sqlite3]` and manifest hardening defines, and checks whether `sqlite3.h` / `libsqlite3.so` are available for runtime C linking.
