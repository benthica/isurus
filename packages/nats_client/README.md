# nats_client

Pure-Isurus NATS Core wire protocol codec, subject validator, wildcard matcher, and server-frame parser (aligned with `runtime/isurus_nats_wire.h`).

## API

- `is_valid_subject(subject: str, allow_wildcards: bool) -> bool`
- `is_valid_publish_subject(subject: str) -> bool`
- `subject_matches(pattern: str, subject: str) -> bool`
- `has_wire_injection(s: str) -> bool`
- `encode_ping() -> str` / `encode_pong() -> str`
- `encode_connect(options_json: str) -> res[str, str]`
- `encode_pub(subject: str, reply_to: str, payload: str) -> res[str, str]`
- `encode_hpub(subject: str, reply_to: str, headers_block: str, payload: str) -> res[str, str]`
- `encode_sub(subject: str, queue_group: str, sid: str) -> res[str, str]`
- `encode_unsub(sid: str, max_msgs: i64) -> res[str, str]`
- `parse_server_frame(raw: str) -> res[NatsParseResult, str]`
- `parse_server_frame_at(raw: str, pos: i64, max_payload_bytes: i64) -> res[NatsParseResult, str]`

## Capabilities

None (`allow = []`). All encoders, validators, and parsers are pure deterministic functions with strict CRLF/whitespace/control-character injection checks.
