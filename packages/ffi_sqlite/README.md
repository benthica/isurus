# `ffi_sqlite` — Curated SQLite 3 FFI Wrapper

Capability-gated Isurus wrapper for SQLite 3 using scoped `FFI("sqlite3")`.

## Capabilities

- Primary: `FFI("sqlite3")` (matches the canonical scope in `docs/superpowers/specs/2026-12-23-ffi-registry-wrappers-and-tiny-cc-design.md`)
- Secondary: `FS.Read`, `FS.Write` (database file access in `sqlite_open`)

## Hardening Rules

- Native defines: `SQLITE_OMIT_LOAD_EXTENSION=1`, `SQLITE_DQS=0`
- Linear handles: `SqliteConn` and `SqliteStmt` are `linear struct` types that must be closed/finalized.
- Parameterized queries: explicit `sqlite_prepare` + `sqlite_bind_int` / `sqlite_bind_text` + `sqlite_step` + `sqlite_finalize`.

## Policy Example

```toml
[policy]
allow = ["FFI(\"sqlite3\")", "FS.Read", "FS.Write"]
allow_ffi = ["sqlite3"]
```
