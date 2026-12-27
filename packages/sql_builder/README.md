# sql_builder

Zero-capability (`allow = []`, `uses []`) pure parameterized SQL builder for Isurus backends using `ffi_postgres` (`$1..$N`) or `ffi_sqlite` (`?`).

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in this package are **pure** (`uses []`) and require zero capabilities.

## Security Properties

- Strict identifier allowlist: `[a-zA-Z_][a-zA-Z0-9_]*` (length `1..=63`).
- Explicit injection-token rejection in identifiers (`;`, `--`, `/*`, `*/`, `'`, `"`, `` ` ``, `\`).
- Strict `LIMIT`/`OFFSET` bounds checks (`0 <= limit <= 10000`, `0 <= offset <= 1000000`).
- `UPDATE` and `DELETE` reject empty `WHERE` clauses.
- No raw value interpolation; all values bind as `$1..$N` (Postgres) or `?` (SQLite).

## API

- `struct SqlQuery { ok: bool, sql: str, param_count: i64, err: str }`
- `dialect_postgres() -> i64` (`1`), `dialect_sqlite() -> i64` (`2`)
- `max_ident_len() -> i64` (`63`), `max_limit() -> i64` (`10000`), `max_offset() -> i64` (`1000000`)
- `has_injection_token(s: str) -> bool`
- `is_safe_ident(ident: str) -> bool`
- `validate_limit_offset(limit: i64, offset: i64) -> bool`
- `build_select(dialect: i64, table: str, cols: vec[str], where_cols: vec[str], limit: i64, offset: i64) -> SqlQuery`
- `build_select_no_limit(dialect: i64, table: str, cols: vec[str], where_cols: vec[str]) -> SqlQuery`
- `build_insert(dialect: i64, table: str, cols: vec[str]) -> SqlQuery`
- `build_update(dialect: i64, table: str, set_cols: vec[str], where_cols: vec[str]) -> SqlQuery`
- `build_delete(dialect: i64, table: str, where_cols: vec[str]) -> SqlQuery`
- Convenience wrappers: `pg_select`, `sqlite_select`, `pg_insert`, `sqlite_insert`, `pg_update`, `sqlite_update`, `pg_delete`, `sqlite_delete`

## Verification

```sh
isurus check
isurus audit
isurus test test_sql_builder.isr
```
