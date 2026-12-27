# idempotency_store

Zero-capability (`allow = []`) pure API idempotency key state machine, replay/conflict guard, and TTL expiry/eviction helpers for Isurus.

## States

`IdemState`:
- `Empty` (`0`)
- `InFlight` (`1`)
- `Completed` (`2`)

`BeginAction`:
- `Execute` (`0`) — new or expired key claimed as `InFlight`
- `Replay` (`1`) — unexpired `Completed` key with matching `request_hash`
- `Conflict` (`2`) — unexpired key with mismatched `request_hash`
- `InFlight` (`3`) — unexpired `InFlight` key with matching `request_hash`
- `Invalid` (`4`) — invalid key/hash/TTL/clock, clock regression, or capacity reached

Unknown state tags fail closed to `IdemState.InFlight` and unknown action tags fail closed to `BeginAction.Invalid`.

## Key & Hash Validation

`is_valid_key(key)` and `is_valid_request_hash(req_hash)` delegate to `is_valid_token(value, 1, 128)`, allowing only safe ASCII characters `[A-Za-z0-9-_.:~]`. Empty strings, over-length values (>128), whitespace, CR/LF, quotes, and non-ASCII bytes are rejected.

## API

- Store & state helpers: `store_new`, `store_len`, `store_has_key`, `store_get_state`, `entry_empty`, `entry_state`, `begin_result_action`, `idem_state_to_i64`, `idem_state_from_i64`, `idem_state_name`, `begin_action_to_i64`, `begin_action_from_i64`, `begin_action_name`
- Validation: `is_valid_token`, `is_valid_key`, `is_valid_request_hash`
- State machine:
  - `begin_request(store, key, request_hash, now_ms) -> BeginResult`
  - `complete_request(store, key, status_code, response_body, now_ms) -> StoreResult`
  - `abort_request(store, key) -> StoreResult`
- TTL & clock guards:
  - `is_clock_regressed(entry, now_ms) -> bool`
  - `is_entry_expired(entry, now_ms) -> bool` (fails closed to `false` on clock regression or negative timestamps)
  - `evict_expired(store, now_ms) -> EvictResult` (fails closed returning the store unchanged with `err = "clock_regression"` on clock regression)

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

Pure package (`allow = []`, zero runtime capabilities required). All public functions are deterministic and perform no filesystem, network, process, or FFI I/O.
