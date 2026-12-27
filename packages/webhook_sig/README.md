# webhook_sig

Zero-capability (`allow = []`) pure webhook signature header parser, timestamp replay-protection checker, payload size cap guard, and constant-time hex digest verifier for Isurus.

## Types

- `SigHeader`: `ok: bool`, `err: str`, `timestamp: i64`, `signature_hex: str`
- `VerifyPolicy`: `max_age_secs: i64`, `max_future_skew_secs: i64`, `max_payload_bytes: i64`, `expected_hex_len: i64`
- `VerifyResult`: `ok: bool`, `err: str`, `timestamp: i64`

## API

- Constructors:
  - `policy_new(max_age_secs, max_future_skew_secs, max_payload_bytes, expected_hex_len) -> VerifyPolicy`
  - `policy_default_sha256() -> VerifyPolicy` (`300s` max age, `30s` future skew, `1048576` max payload bytes, `64` hex chars)
- Hex validation:
  - `is_valid_hex(s) -> bool` — non-empty, even length, ASCII `[0-9a-fA-F]` only.
- Header parsing (fail-closed):
  - `parse_sig_header(header) -> SigHeader` — parses `t=<unix_sec>,v1=<hex>`. Rejects empty headers, `\r`/`\n`/`\t` control/CRLF injection, headers > 4096 bytes, empty/malformed segments, duplicate `t`/`v1`, unknown fields, non-decimal/leading-zero/overflowing timestamps (beyond `i64::MAX`), and empty/odd/non-hex signatures.
- Replay-window & future-skew check (overflow-safe):
  - `check_timestamp_window(ts, now, max_age_secs, max_future_skew_secs) -> VerifyResult` — subtracts the smaller non-negative timestamp from the larger (`now - ts` when `ts <= now`, `ts - now` when `ts > now`) so comparisons never overflow `i64`.
- Payload size cap:
  - `check_payload_size(payload, max_payload_bytes) -> VerifyResult`
- Constant-time digest comparison:
  - `digest_ct_eq(expected_hex, provided_hex) -> bool` — backed by Isurus's built-in `ct_eq` (`isurus_ct_eq_str`); normalizes ASCII hex case and rejects empty/non-hex inputs.
- Full verification pipeline:
  - `verify_webhook_signature(header, payload, expected_hex, now, policy) -> VerifyResult`
  - `is_webhook_valid(header, payload, expected_hex, now, policy) -> bool`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

Pure package (`allow = []`, zero runtime capabilities required). All public functions are deterministic and perform no filesystem, network, process, or FFI I/O.
