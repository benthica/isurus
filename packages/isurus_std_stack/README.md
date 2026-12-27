# `isurus_std_stack`

Unified pure Isurus (`.isr`) standard-stack ergonomic facade mirroring the
54-module C99 runtime bridge (`runtime/isurus_isr_bridge.h`).

## Capabilities

Zero-capability package (`allow = []`). All helpers are pure and safe to run in
sandboxed or verified contexts.

## Modules / Helpers

- **HTTP API responses**: `ApiResponse`, `api_ok`, `api_error`, `api_route_matches`
- **TLS config validation**: `TlsConfig`, `validate_tls_config`
- **KV command building**: `kv_cmd_get`, `kv_cmd_set`, `kv_cmd_set_px`
- **Search query normalization**: `normalize_search_query`, `search_query_terms`
- **Ledger transfers**: `LedgerTransfer`, `bankers_round_div`, `compute_fee_bps_bankers`, `plan_ledger_transfer`

## Testing

```bash
isurus check packages/isurus_std_stack/src/lib.isr
isurus test packages/isurus_std_stack/src/lib.isr
```

## API

See package source (`lib.isr` / `src/lib.isr`) for exported functions and types.
