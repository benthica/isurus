# webhook_hmac_policy

Zero-capability (`allow = []`) webhook HMAC signature header parser, strict lowercase 64-hex digest validator, symmetric timestamp skew guard, replay-window nonce/id deduplication check, and constant-time comparator for Isurus. Pure policy evaluation only — no I/O, network, or ambient state.

## Types

- `WebhookHmacPolicy`: `max_skew_sec: i64`, `max_header_len: i64`, `max_id_len: i64`, `require_event_id: bool`
- `SigHeader`: `ok: bool`, `err: str`, `timestamp: i64`, `signature_hex: str`
- `PolicyDecision`: `allowed: bool`, `err: str`, `timestamp: i64`, `event_id: str`

## API

- Constructors:
  - `policy_new(max_skew_sec, max_header_len, max_id_len, require_event_id) -> WebhookHmacPolicy`
  - `policy_default() -> WebhookHmacPolicy` (300s skew, 4096-byte max header, 256-byte max id, id required)
- Guards & parsing (fail-closed):
  - `has_crlf(s) -> bool`
  - `is_valid_hex_lower_64(s) -> bool` — enforces exact 64 lowercase ASCII hex characters (`[0-9a-f]{64}`) and rejects CRLF.
  - `parse_sig_header(header) -> SigHeader` — strictly parses `t=<unix_sec>,v1=<64_lower_hex>` (4096-byte limit).
  - `parse_sig_header_with_limit(header, max_header_len) -> SigHeader` — rejects empty/oversized headers, CR/LF/tab, duplicates, unknown fields, malformed segments, invalid/overflowing timestamps, and non-64-lowercase-hex digests.
- Verification:
  - `check_timestamp_skew(ts, now, max_skew_sec) -> PolicyDecision` — overflow-safe `abs(now - ts) <= max_skew_sec`, failing closed on negative inputs.
  - `check_replay_id(event_id, seen_ids, max_id_len) -> PolicyDecision` — validates `event_id` and rejects duplicates via constant-time `ct_eq`.
  - `digest_ct_eq(expected_hex, provided_hex) -> bool` — constant-time comparison via `ct_eq`; fails closed on CRLF or non-64-lowercase-hex inputs.
  - `verify_webhook_hmac(header, expected_hex, event_id, seen_ids, now, policy) -> PolicyDecision`
  - `is_webhook_allowed(header, expected_hex, event_id, seen_ids, now, policy) -> bool`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
