# `isurus_orm`

Zero-capability (`allow = []`) pure Isurus (`.isr`) type-safe SQL query builder and schema migration ledger.

## Features

- **Strict Identifier Allowlist (`is_safe_identifier`, `has_sql_injection_token`)**
  - Enforces `[a-zA-Z_][a-zA-Z0-9_]*` with length `1..=63`.
  - Explicitly rejects SQL injection metacharacters and whitespace (`;`, `--`, `/*`, `*/`, `'`, `"`, `` ` ``, `\`, space, `\t`, `\r`, `\n`).
- **Parameterized PostgreSQL Query Builders (`$1, $2, ...`)**
  - `SelectQuery` → `build_select_query` (columns, `WHERE`, `ORDER BY`, bounded `LIMIT`/`OFFSET`)
  - `InsertQuery` → `build_insert_query` (strict column/value arity check)
  - `UpdateQuery` → `build_update_query` (requires non-empty `SET` and `WHERE` clauses)
  - `DeleteQuery` → `build_delete_query` (requires non-empty `WHERE` clause)
  - Emits `QueryPlan { sql, params, param_count }` with `#[derive(Json)]`.
- **Pagination Bounds Contracts**
  - `is_valid_limit`, `is_valid_offset`, `clamp_limit`, `clamp_offset`, `page_end_row`, and `validate_pagination` with formal `pre`/`post` bounds contracts (`1 <= limit <= 1000`, `0 <= offset <= 1000000`).
- **Schema Migration Version Ledger**
  - `MigrationStep` (`#[derive(Json)]`), `is_valid_migration_step`, `validate_migration_ledger` (enforces strictly monotonic positive versions), and `pending_migrations_count`.
- **Built-in Unit Tests**
  - `test_identifier_allowlist_blocks_sqli`
  - `test_select_query_with_pagination`
  - `test_select_rejects_sqli_and_bad_page`
  - `test_insert_query_builder`
  - `test_update_and_delete_require_where`
  - `test_migration_ledger_monotonic_validation`
  - `test_query_plan_json_roundtrip`

## Usage

```bash
isurus check packages/isurus_orm/src/lib.isr
isurus test packages/isurus_orm/src/lib.isr
```

## API

See package source (`lib.isr` / `src/lib.isr`) for exported functions and types.

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
