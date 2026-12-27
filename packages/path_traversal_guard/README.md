# path_traversal_guard

Zero-capability (`allow = []`) relative file/asset path validator and normalizer for Isurus.

## Types

- `PathPolicy { max_length: i64, max_depth: i64, allowed_extensions: vec[str] }`
- `PathCheckResult { ok: bool, normalized: str, depth: i64, extension: str, error: str }`

## API

- Policies:
  - `path_policy_default() -> PathPolicy` (`max_length: 1024`, `max_depth: 16`, no extension allowlist restriction)
  - `path_policy_with_extensions(allowed_extensions) -> PathPolicy` (`max_length: 1024`, `max_depth: 16`, case-insensitive extension allowlist)
  - `path_policy_new(max_length, max_depth, allowed_extensions) -> PathPolicy` (clamps negative caps to `0`)
- Validation & Normalization:
  - `validate_path(raw) -> PathCheckResult`
  - `validate_path_with_policy(raw, policy) -> PathCheckResult`
  - `is_safe_path(raw) -> bool`
  - `is_safe_path_with_policy(raw, policy) -> bool`
  - `normalize_safe_path(raw, fallback) -> str`
- Extension Helpers:
  - `extract_extension(path) -> str` (returns lowercase extension without leading `.`, or `""` for dotfiles/extensionless names)
  - `has_allowed_extension(path, allowed_extensions) -> bool` (case-insensitive, optional leading `.` stripped from allowlist entries)

## Security Checks

- Enforces length cap and rejects empty paths (including paths that normalize to empty such as `.` or `./`).
- Rejects literal CR/LF, non-printable/control bytes (`0x00..=0x1F`, `0x7F`), and percent-encoded `%0D`, `%0A`, `%00`.
- Rejects double-encoding (`%25`).
- Rejects backslashes (`\` and percent-encoded `%5c`, case-insensitive).
- Rejects percent-encoded dots and slashes (`%2e`, `%2f`, case-insensitive).
- Rejects absolute paths (leading `/` and Windows drive prefixes such as `C:` or `d:`).
- Rejects `..` path segments while allowing harmless `..` inside filenames (e.g. `file..v2.txt`).
- Safely normalizes redundant `./` and `//` segments and trailing slashes.
- Enforces configurable segment depth cap and optional case-insensitive extension allowlist.

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
