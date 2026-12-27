# `isurus_stack_kv` — Native Isurus KV, Cache & Double-Entry Ledger Library

Pure 0-capability Isurus (`.isr`) storage and FinTech library combining a RESP3 wire-protocol codec, contract-verified double-entry ledger validation with banker's rounding fees, and Jump Consistent Hash partitioning.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions are **pure** and require **zero** capabilities (no filesystem, network, process, environment, or FFI access).

## Features

- **RESP3 Command Builder & Parser**:
  - Command builders: `resp3_cmd_ping`, `resp3_cmd_set`, `resp3_cmd_get`, `resp3_cmd_del`, `resp3_cmd_incr`, `resp3_cmd_expire` (with non-empty key & CRLF-injection checks and positive TTL validation).
  - Bulk encoder: `resp3_encode_bulk`.
  - Response parser: `resp3_parse_response` returning `res[Resp3Value, str]` covering Simple String (`+`), Simple Error (`-`), Integer (`:`), Bulk String (`$`, including `$-1\r\n` null), RESP3 Null (`_`), and Boolean (`#t`/`#f`).
- **Double-Entry Ledger & Banker's Rounding**:
  - `bankers_round_div(num, denom)` — half-to-even rounding for non-negative dividends and positive divisors.
  - `compute_fee_bps_bankers(amount_cents, fee_bps)` — basis-point fee calculation with `pre`/`post` bounds contracts.
  - `ledger_net_after_fee(gross_cents, fee_cents)` — proves `net + fee == gross` via `pre`/`post`.
  - `ledger_is_balanced(total_debits, total_credits)` — proves `debit == credit` conservation via `pre`/`post`.
  - `ledger_transfer_conserves(...)` — proves total value conservation across source, destination, and fee accounts.
  - `calculate_fee_breakdown(gross_cents, fee_bps)` and `validate_ledger_entry(entry_id, lines)`.
  - Note: Isurus uses `pre`/`post` keywords for compile-time contracts (equivalent to `requires`/`ensures`).
- **Jump Consistent Hash Partition Selector**:
  - `jump_consistent_hash(key, num_buckets)` — pure Isurus implementation of Lamping & Veach (2014) Jump Consistent Hash with `pre`/`post` bounds contracts.
  - `fnv1a_hash_str(s)` and `select_partition_for_key(key, num_buckets)`.

## Verification

```sh
isurus check --manifest isurus.toml src/lib.isr
isurus test --manifest isurus.toml src/lib.isr
```

## API

See package source (`lib.isr` / `src/lib.isr`) for exported functions and types.
