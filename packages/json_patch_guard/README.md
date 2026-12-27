# json_patch_guard

Zero-capability (`allow = []`) pure RFC 6902 JSON Patch operation and RFC 6901 JSON Pointer validator for Isurus.

## Types

- `PatchValidationResult { ok: bool, err: str }`
- `PatchOp { op: str, path: str, from: str }`

## Rules Enforced

- **RFC 6901 syntax**: Pointer must be `""` (whole document) or start with `"/"` (`invalid_pointer_prefix`).
- **Strict escapes**: Every `~` must be followed by `0` (`~0`) or `1` (`~1`); rejects bare trailing `~`, `~2`, `~a`, `~~`, etc. (`invalid_pointer_escape`). Single-pass unescaping prevents `~01` from decoding to `/`.
- **Segment depth cap**: Rejects pointers exceeding `max_depth` (`pointer_depth_exceeded`) or negative `max_depth` (`invalid_max_depth`). Default depth cap is `16`.
- **Operation allowlist**: Case-sensitive RFC 6902 ops only: `add`, `remove`, `replace`, `test`, `move`, `copy` (`invalid_operation`), with optional caller-supplied subset (`operation_not_allowed`).
- **Forbidden segments**: Rejects `__proto__`, `constructor`, and `prototype` in decoded segments (`forbidden_segment`) for both `path` and `from`.
- **CRLF rejection**: Rejects `\r` and `\n` in operations, `path`, and `from` (`crlf_forbidden`).
- **Move descendant guard (RFC 6902 §4.4)**: Rejects `move` operations where `from` is a proper segment-boundary prefix of `path` (`move_into_descendant`).

## API

- Helpers & constructors:
  - `default_max_depth() -> i64` (`16`)
  - `patch_op_new(op, path, from) -> PatchOp`
  - `simple_patch_op(op, path) -> PatchOp`
  - `has_crlf(s) -> bool`
  - `has_valid_escapes(s) -> bool`
  - `unescape_segment(seg) -> str`
  - `escape_segment(seg) -> str`
  - `is_forbidden_segment(seg) -> bool`
  - `has_forbidden_segment(ptr) -> bool`
  - `parse_pointer_segments(ptr) -> vec[str]`
  - `pointer_depth(ptr) -> i64` (`-1` on invalid/CRLF)
  - `is_proper_prefix(prefix, target) -> bool`
  - `is_allowed_op(op) -> bool`
  - `op_requires_from(op) -> bool`
- Validation:
  - `validate_pointer(ptr, max_depth) -> PatchValidationResult`
  - `validate_pointer_default(ptr) -> PatchValidationResult`
  - `is_valid_pointer(ptr, max_depth) -> bool`
  - `validate_operation(op) -> PatchValidationResult`
  - `validate_operation_with_allowlist(op, allowed) -> PatchValidationResult`
  - `validate_patch_op(patch, max_depth) -> PatchValidationResult`
  - `validate_patch_op_with_allowlist(patch, allowed_ops, max_depth) -> PatchValidationResult`
  - `validate_patch_batch(ops, max_depth) -> PatchValidationResult`
  - `validate_patch_batch_with_allowlist(ops, allowed_ops, max_depth) -> PatchValidationResult`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
