---
title: Language & Stdlib Reference — Ur
---

[← Home](./) · [Quick Start](./getting-started) · [Benchmark](./benchmark) · [Changelog](./changelog)

# Language & Stdlib Reference

## Core Types & Modeling

- Primitives: `i64`, `bool`, `str`, `()`
- Composite: `struct` (with field access) and tagged `enum` (lowered to C99 tagged unions)
- Exhaustive `match`: both statement and expression forms (`E207_NON_EXHAUSTIVE_MATCH`)
- Error handling: `opt[T]` (`Some`/`None`), `res[T, E]` (`Ok`/`Err`), and postfix `?` propagation (`E208_INVALID_TRY_OP`)
- Contracts: runtime `pre <cond>` and `post (r) => <cond>` checked on every call and fuzzable via `ur fuzz`

## DAG Multi-File Modules

```ur
mod app
import v06_math
```

- Resolves `<mod>.ur` in topological order and exports only `pub struct`, `pub enum`, and `pub fn`.
- Enforces an acyclic module graph (`E211_CIRCULAR_IMPORT`, `E212_IMPORT_NOT_FOUND`).

## Perceus RC Collections

- `vec[T]`: `vec[T]()`, `[1, 2, 3]`, `push`, `pop`, `get`, `len`, bounds-checked `v[i]`, and `for x in v`
- `map[K, V]`: `map[K, V]()` (keys: `i64`, `bool`, `str`), `set`, `get`, `has`, `remove`, `len`
- Deterministic RC in `runtime/ur_rt.h`: unique in-place reuse when `rc == 1`, copy-on-write when `rc > 1`, telemetry via `rc_live()` and `rc_reuses()`.

## Structured Concurrency

```ur
scope {
  spawn worker("a")
  spawn worker("b")
}
```

Every `spawn` must live inside a lexical `scope { ... }` block (`E209_SPAWN_OUTSIDE_SCOPE`) and is joined automatically via POSIX threads before leaving the scope.

## Capability-Gated Standard Library

| Function | Signature | Required Capability |
| --- | --- | --- |
| `print` / `print_i64` / `print_bool` | `(str \| i64 \| bool) -> ()` | `IO` |
| `fs_read` | `(str) -> res[str, str]` | `FS.Read` |
| `fs_write` | `(str, str) -> res[i64, str]` | `FS.Write` |
| `env_get` | `(str) -> opt[str]` | `Env` |
| `clock_now_ms` | `() -> i64` | `Clock` |
| `http_get` | `(str) -> res[str, str]` | `Net.Http` |
| `http_post` | `(str, str) -> res[str, str]` | `Net.Http` |
| `proc_run` | `(str) -> res[str, str]` | `Proc` |
| `proc_status` | `(str) -> res[i64, str]` | `Proc` |

## Diagnostic Codes (`--ai` JSON)

| Code | Meaning |
| --- | --- |
| `E204_MISSING_CAPABILITY` | Function calls an effectful function without declaring it in `uses [...]` |
| `E206_UNKNOWN_CAPABILITY` | Unknown capability name in `uses [...]` |
| `E207_NON_EXHAUSTIVE_MATCH` | `match` is missing one or more enum/opt/res arms |
| `E208_INVALID_TRY_OP` | `?` used in a function with incompatible return type |
| `E209_SPAWN_OUTSIDE_SCOPE` | `spawn` called outside a lexical `scope { ... }` |
| `E210_POLICY_DENIED_CAPABILITY` | Capability blocked by `--allow`, `--deny`, or `ur.toml` `[policy]` |
| `E211_CIRCULAR_IMPORT` | Cycle detected in `import` graph |
| `E212_IMPORT_NOT_FOUND` | Imported module file not found |
| `E213_INVALID_MANIFEST` | Missing or malformed `ur.toml` |
