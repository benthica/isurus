# `json_codec` — pure typed JSON builders and extractors

Pure Isurus package providing typed JSON field builders, object/array wrappers, strict escaping, and fail-closed field extractors for backend APIs.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions are **pure** and require **zero** capabilities (no filesystem, network, process, environment, or FFI access).

## API

### Value Encoders

| Function | Signature | Behavior |
| --- | --- | --- |
| `json_str` | `pub fn json_str(value: str) -> str` | Escapes `value` with `json_escape` and wraps in double quotes. |
| `json_i64` | `pub fn json_i64(value: i64) -> str` | Encodes an `i64` as a JSON number string via `i64_to_str`. |
| `json_bool` | `pub fn json_bool(value: bool) -> str` | Encodes a `bool` as `"true"` or `"false"` via `json_encode_bool`. |
| `json_null` | `pub fn json_null() -> str` | Returns `"null"`. |

### Field Builders

| Function | Signature | Behavior |
| --- | --- | --- |
| `json_field_raw` | `pub fn json_field_raw(key: str, raw_value: str) -> str` | Escapes `key` and emits `"<key>":<raw_value>`. Caller is responsible for ensuring `raw_value` is valid JSON. |
| `json_field_str` | `pub fn json_field_str(key: str, value: str) -> str` | Escapes both `key` and `value` via `json_escape` and emits `"<key>":"<value>"`. |
| `json_field_i64` | `pub fn json_field_i64(key: str, value: i64) -> str` | Emits `"<key>":<number>`. |
| `json_field_bool` | `pub fn json_field_bool(key: str, value: bool) -> str` | Emits `"<key>":true\|false`. |
| `json_field_null` | `pub fn json_field_null(key: str) -> str` | Emits `"<key>":null`. |

### Object & Array Wrappers

| Function | Signature | Behavior |
| --- | --- | --- |
| `json_object_empty` | `pub fn json_object_empty() -> str` | Returns `"{}"`. |
| `json_object_1` | `pub fn json_object_1(f1: str) -> str` | Wraps 1 pre-built field in `{...}`. |
| `json_object_2` | `pub fn json_object_2(f1: str, f2: str) -> str` | Wraps 2 comma-separated fields in `{...}`. |
| `json_object_3` | `pub fn json_object_3(f1: str, f2: str, f3: str) -> str` | Wraps 3 comma-separated fields in `{...}`. |
| `json_object_fields` | `pub fn json_object_fields(fields: vec[str]) -> str` | Joins any number of pre-built fields in `{...}`. |
| `json_object_from_kv` | `pub fn json_object_from_kv(keys: vec[str], vals: vec[str]) -> str` | Builds a JSON object from parallel key and raw-value vectors via `json_object_build`. |
| `json_array_empty` | `pub fn json_array_empty() -> str` | Returns `"[]"`. |
| `json_array_1` | `pub fn json_array_1(v1: str) -> str` | Wraps 1 encoded JSON value in `[...]`. |
| `json_array_2` | `pub fn json_array_2(v1: str, v2: str) -> str` | Wraps 2 encoded JSON values in `[...]`. |
| `json_array_3` | `pub fn json_array_3(v1: str, v2: str, v3: str) -> str` | Wraps 3 encoded JSON values in `[...]`. |
| `json_array_items` | `pub fn json_array_items(items: vec[str]) -> str` | Joins encoded JSON values into `[...]` via `json_array_build`. |

### Validation & Extraction Helpers

| Function | Signature | Behavior |
| --- | --- | --- |
| `json_validate` | `pub fn json_validate(raw: str) -> bool` | Strict syntax, escape, nesting-depth, and size check via `json_is_valid`. |
| `json_key_exists` | `pub fn json_key_exists(raw: str, key: str) -> bool` | Returns `true` only if `raw` is valid JSON and contains `key`. |
| `json_get_raw_field` | `pub fn json_get_raw_field(raw: str, key: str) -> opt[str]` | Validates `raw` and returns the raw JSON value string for `key` via `json_get`, or `None`. |
| `json_get_str_field` | `pub fn json_get_str_field(raw: str, key: str) -> opt[str]` | Validates `raw` and extracts a string field via `json_get_str`, or `None`. |
| `json_get_i64_field` | `pub fn json_get_i64_field(raw: str, key: str) -> opt[i64]` | Validates `raw` and extracts an `i64` field via `json_get_i64`, or `None`. |
| `json_get_bool_field` | `pub fn json_get_bool_field(raw: str, key: str) -> opt[bool]` | Validates `raw` and extracts a `bool` field via `json_get_bool`, or `None`. |

## Safety Guarantees

- **Strict escaping**: All keys and string values encoded by `json_str`, `json_field_str`, and `json_field_raw` (key) pass through Isurus's `json_escape` C99 runtime helper (`isurus_json_escape` / `isurus_jx_escape_into`), which escapes quotes, backslashes, and control characters (`< 0x20`) as `\u00xx` (lowercase hex) and prevents JSON key/value injection.
- **Fail-closed extraction**: Every extractor (`json_key_exists`, `json_get_raw_field`, `json_get_str_field`, `json_get_i64_field`, `json_get_bool_field`) validates the input with `json_is_valid` before delegating to the runtime parser, so malformed, truncated, over-nested, or oversized JSON returns `false` or `None`.
- **Bounded runtime limits**: Validation and parsing enforce Isurus's runtime bounds (`ISURUS_MAX_JSON_DEPTH = 64` and `ISURUS_MAX_PARSE_BYTES = 16 MiB`).
- **Raw value caveat**: `json_field_raw`, `json_object_1`/`2`/`3`, `json_object_fields`, `json_object_from_kv`, and `json_array_*` accept pre-encoded JSON fragments for composability (such as nesting objects and arrays). Callers passing untrusted strings must encode them with `json_str` or verify them with `json_validate` first.

## Usage

```isurus
import lib

let meta = json_object_2(
    json_field_str("service", "auth"),
    json_field_bool("ok", true),
)
let payload = json_object_3(
    json_field_i64("id", 42),
    json_field_str("name", "alice \"admin\""),
    json_field_raw("meta", meta),
)
```

## Verification

```sh
isurus check --manifest isurus.toml lib.isr
isurus audit --manifest isurus.toml lib.isr
isurus test --manifest isurus.toml test_json_codec.isr
```
