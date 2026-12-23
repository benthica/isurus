# `redis_client` — Pure 0-cap RESP2 Wire Protocol Package

A self-contained, zero-capability (`allow = []`) Isurus package implementing the Redis Serialization Protocol (RESP2) encoder, parser, strict CRLF-injection defense, and common Redis command builders.

## Capabilities

- **Policy**: `allow = []` (pure module, zero I/O or FFI capabilities).
- **No socket I/O**: Builds wire-format requests and parses wire-format replies so callers can layer any transport (TCP/TLS) separately under least privilege.

## API Overview

### Types
- `RespValue { kind: str, str_val: str, int_val: i64, items: vec[str], is_null: bool }`
  - `kind`: `"simple_string"`, `"error"`, `"integer"`, `"bulk_string"`, `"null_bulk"`, `"array"`, `"null_array"`.
  - For `"array"`, `items` contains the raw encoded RESP2 frame for each element.
- `ParseResult { value: RespValue, next_pos: i64 }`

### Validation
- `has_crlf(s: str) -> bool`
- `parse_i64(s: str) -> opt[i64]`

### Encoders
- `encode_simple_string(s: str) -> res[str, str]` (rejects `\r`/`\n`)
- `encode_error(msg: str) -> res[str, str]` (rejects `\r`/`\n`)
- `encode_integer(n: i64) -> str`
- `encode_bulk_string(s: str) -> str`
- `encode_null_bulk() -> str` (`$-1\r\n`)
- `encode_null_array() -> str` (`*-1\r\n`)
- `encode_array_raw(raw_frames: vec[str]) -> str`
- `encode_command(cmd: str, args: vec[str]) -> res[str, str]` (rejects empty `cmd` and any `\r`/`\n` in `cmd` or `args`)

### Command Builders
All command builders reject empty required identifiers (keys, fields, channels) and any CR/LF characters:
- `cmd_ping() -> res[str, str]`
- `cmd_ping_msg(msg: str) -> res[str, str]`
- `cmd_get(key: str) -> res[str, str]`
- `cmd_set(key: str, value: str) -> res[str, str]`
- `cmd_set_opts(key: str, value: str, ex_seconds: i64, nx: bool) -> res[str, str]` (`ex_seconds == 0` omits `EX`; `< 0` returns `Err`)
- `cmd_del(key: str) -> res[str, str]`
- `cmd_expire(key: str, seconds: i64) -> res[str, str]` (`seconds < 0` returns `Err`)
- `cmd_incr(key: str) -> res[str, str]`
- `cmd_hget(key: str, field: str) -> res[str, str]`
- `cmd_hset(key: str, field: str, value: str) -> res[str, str]`
- `cmd_lpush(key: str, value: str) -> res[str, str]`
- `cmd_rpop(key: str) -> res[str, str]`
- `cmd_publish(channel: str, message: str) -> res[str, str]`

### Parsers & Helpers
- `parse_resp_at(raw: str, start: i64) -> res[ParseResult, str]`
- `parse_resp(raw: str) -> res[RespValue, str]`
- `resp_is_ok(v: RespValue) -> bool`
- `resp_is_null(v: RespValue) -> bool`
- `resp_is_error(v: RespValue) -> bool`

## Verification

```sh
isurus check redis_client.isr
isurus audit redis_client.isr
isurus test test_redis_client.isr
```
