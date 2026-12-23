# db_migrate

Zero-capability (`allow = []`) pure migration planner and verifier for Isurus backends using `ffi_sqlite` or `ffi_postgres`.

## API

- `struct Migration { version: i64, name: str, checksum: str }`
- `migration_new(version: i64, name: str, checksum: str) -> Migration`
- `checksum_matches(expected: str, actual: str) -> bool`
  (constant-time comparison via `ct_eq`; rejects empty `expected`).
- `has_version_gap_or_dup(versions: vec[i64]) -> bool`
  (returns `false` for empty input; `true` if any version is `<= 0`, duplicated, or non-contiguous between `min` and `max`).
- `pending_migrations(all: vec[Migration], applied_versions: vec[i64]) -> vec[Migration]`
  (returns unapplied migrations preserving input order).

## Verification

```sh
isurus check
isurus audit
isurus test
```
