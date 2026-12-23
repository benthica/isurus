# `json_snapshot` — validated JSON snapshot load/save

Minimal Isurus package for reading and writing UTF-8 JSON snapshot files with strict validation before returning or persisting data.

## API

| Function | Signature | Capabilities | Behavior |
| --- | --- | --- | --- |
| `snapshot_load` | `pub fn snapshot_load(path: str) -> res[str, str]` | `FS.Read` | Reads `path` via `fs_read`, validates contents with `json_is_valid`, and returns `Ok(body)` or `Err("snapshot_load: invalid JSON")` (or the underlying `fs_read` error). |
| `snapshot_save` | `pub fn snapshot_save(path: str, json: str) -> res[i64, str]` | `FS.Write` | Validates `json` with `json_is_valid` before touching disk; returns `Err("snapshot_save: invalid JSON")` on invalid input, or delegates to `fs_write(path, json)`. |

## Capabilities

Declared in `isurus.toml` under `[policy]`:

```toml
allow = ["FS.Read", "FS.Write"]
```

- `snapshot_load` requires only `FS.Read`.
- `snapshot_save` requires only `FS.Write`.
- Neither function requests network, process, environment, or FFI capabilities.

## Safety Guarantees

Validation is enforced by Isurus's C99 runtime helper `isurus_raw_json_is_valid` (`runtime/isurus_rt.h`):

- **Strict string escaping**:
  - Unescaped ASCII control characters (`0x00`–`0x1F`) inside strings are rejected.
  - Only standard JSON escapes are accepted: `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, and `\uXXXX` (four hex digits).
  - Invalid escape sequences and unterminated strings are rejected.
  - When constructing JSON strings in Isurus code, use `json_escape` (`isurus_jx_escape_into`), which escapes `"`, `\`, `\b`, `\f`, `\n`, `\r`, `\t` and encodes remaining control characters `< 0x20` as lowercase `\u00xx`.
- **Bounded nesting depth**:
  - Container nesting (`{...}` and `[...]`) is capped at `ISURUS_MAX_JSON_DEPTH = 64`: up to 64 nested containers are accepted, and depth 65+ is rejected to prevent stack exhaustion.
- **Bounded input size**:
  - Input length is capped at `ISURUS_MAX_PARSE_BYTES = 16 MiB` (`16 * 1024 * 1024` bytes).
- **Strict syntax**:
  - Only JSON whitespace (` `, `\t`, `\n`, `\r`) is skipped; trailing commas, unquoted keys, non-standard literals, and trailing tokens after the root value are rejected.
- **Fail-closed writes**:
  - `snapshot_save` validates before calling `fs_write`, so invalid JSON is never written to disk.
  - Note: `snapshot_save` uses `fs_write` (non-atomic overwrite). For crash-safe persistence, write to a temporary file and atomically rename.

## Usage

```isurus
import json_snapshot

let _ = snapshot_save("/tmp/state.json", "{\"ok\":true}")?
let raw = snapshot_load("/tmp/state.json")?
```

## Verification

```sh
isurus check --manifest isurus.toml
isurus audit --manifest isurus.toml
isurus test --manifest isurus.toml test_json_snapshot.isr
```
