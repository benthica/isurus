# db_tx

Zero-capability (`allow = []`) pure transaction state machine, invalid-transition guard helpers, and SQL statement builders for Isurus database backends.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in this package are **pure** (`uses []`) and require zero capabilities.

## States

`TxStatus`:
- `Idle` (`0`)
- `Active` (`1`)
- `Committed` (`2`)
- `RolledBack` (`3`)
- `Aborted` (`4`)

`TxState` stores `status: i64` (tag via `tx_status_to_i64`), `savepoints: vec[str]`, `depth: i64`, and `last_error: str`.

## API

- State helpers: `tx_new`, `tx_status`, `tx_status_to_i64`, `tx_status_from_i64`, `tx_status_name`, `tx_is_idle`, `tx_is_active`, `tx_is_committed`, `tx_is_rolled_back`, `tx_is_aborted`, `tx_is_terminal`, `tx_depth`, `tx_has_savepoint`, `is_valid_savepoint_name`
- Transitions (return `TxResult { tx, ok, sql, err }`):
  - `begin(tx)` (`Idle -> Active`, emits `BEGIN`)
  - `commit(tx)` (`Active -> Committed`, emits `COMMIT`; blocks `double_commit`, `commit_after_rollback`, `not_active`, `tx_aborted`)
  - `rollback(tx)` (`Active | Aborted -> RolledBack`, emits `ROLLBACK`; blocks `double_rollback`, `rollback_after_commit`, `not_active`)
  - `abort(tx, reason)` (`Active -> Aborted`)
  - `savepoint(tx, name)` (`Active` only; validates identifier, rejects duplicates, emits `SAVEPOINT <name>`)
  - `release_savepoint(tx, name)` (`Active` only; drops `name` and nested savepoints, emits `RELEASE SAVEPOINT <name>`)
  - `rollback_to_savepoint(tx, name)` (`Active` only; drops strictly nested savepoints while keeping `name`, emits `ROLLBACK TO SAVEPOINT <name>`)
  - `reset(tx)` (`Committed | RolledBack -> Idle`)
- SQL builders: `sql_begin`, `sql_commit`, `sql_rollback`, `sql_savepoint`, `sql_release_savepoint`, `sql_rollback_to_savepoint` (savepoint builders return `""` for invalid identifiers).

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test test_db_tx.isr
```
