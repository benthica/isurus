# `redis_resp3` — pure RESP3 codec & Pub/Sub state machine

Pure 0-capability Isurus package providing RESP3 frame classification, encode/decode helpers, Pub/Sub command builders with CRLF-injection defense, and an immutable subscription state machine.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions are **pure** and require **zero** capabilities (no filesystem, network, process, environment, or FFI access).

## Features

- **Frame Classification**: `resp3_classify` identifies RESP3-specific prefixes (`_` Null, `#` Boolean, `,` Double, `(` BigNumber, `>` Push, `%` Map, `~` Set, `=` Verbatim) as well as shared RESP2/RESP3 types (`+`, `-`, `:`, `$`, `*`, `!`).
- **Encode / Decode Helpers**:
  - Null (`resp3_encode_null`, `resp3_decode_null`)
  - Boolean (`resp3_encode_bool`, `resp3_decode_bool`)
  - Double (`resp3_encode_double`, `resp3_decode_double` — supports `inf`, `-inf`, `nan`, scientific notation, rejects CR/LF)
  - BigNumber (`resp3_encode_bignumber`, `resp3_decode_bignumber` — signed/unsigned decimal digits, rejects CR/LF)
  - Verbatim String (`resp3_encode_verbatim`, `resp3_decode_verbatim` — enforces 3-byte encoding tag + length verification)
  - Bulk String (`resp3_encode_bulk_string`, `resp3_decode_bulk_string` — binary-safe length prefix)
  - Map / Set / Push / Array headers and builders (`resp3_encode_map`, `resp3_encode_set`, `resp3_encode_push`, `resp3_encode_hello3`, `resp3_decode_*_len`)
- **Pub/Sub Command Builders (CRLF-injection defense)**:
  - `resp3_cmd_subscribe`, `resp3_cmd_unsubscribe`, `resp3_cmd_psubscribe`, `resp3_cmd_punsubscribe`, `resp3_cmd_publish`
  - Reject empty command targets where required and reject any channel/pattern containing `\r` or `\n`.
- **Pub/Sub Subscription State Machine**:
  - `PubSubState` with `pubsub_new`, `pubsub_on_subscribe`, `pubsub_on_unsubscribe`, `pubsub_on_psubscribe`, `pubsub_on_punsubscribe`, `pubsub_is_active`, `pubsub_subscription_count`, `pubsub_has_channel`, `pubsub_has_pattern`.

## Verification

```sh
isurus check --manifest isurus.toml redis_resp3.isr
isurus audit --manifest isurus.toml redis_resp3.isr
isurus test --manifest isurus.toml test_redis_resp3.isr
```
