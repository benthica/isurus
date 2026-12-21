---
lang: en
alt_url: /th/language
title: Language and stdlib
---

# Language and stdlib

## Types and control flow

- Primitives: `i64`, `f64`, `bool`, `str`, `()`
- Generic functions: `fn id[T](x: T) -> T` lowered via zero-cost compile-time monomorphization
- Composite data: `struct` with field access, tagged `enum` lowered to C99 tagged unions
- Exhaustive `match`: statement and expression forms (`E207_NON_EXHAUSTIVE_MATCH`)
- Error propagation: `opt[T]` (`Some`/`None`), `res[T, E]` (`Ok`/`Err`), and postfix `?` (`E208_INVALID_TRY_OP`)
- Contracts: runtime `pre <cond>` and `post (r) => <cond>` verified at execution and via `ur fuzz`

## DAG multi-file modules

```ur
mod app
import v06_math
```

The loader resolves `<mod>.ur` in topological order, exposes only `pub` declarations, and rejects import cycles at compile time (`E211_CIRCULAR_IMPORT`, `E212_IMPORT_NOT_FOUND`).

## Perceus RC collections

- `vec[T]`: `vec[T]()`, `[1, 2, 3]`, `push`, `pop`, `get`, `len`, bounds-checked `v[i]`, `for x in v`
- `map[K, V]`: `map[K, V]()` with `i64`, `bool`, or `str` keys, plus `set`, `get`, `has`, `remove`, `len`
- Memory behavior in `runtime/ur_rt.h`: in-place mutation when `rc == 1`, copy-on-write when `rc > 1`, telemetry via `rc_live()` and `rc_reuses()`.

## Structured concurrency

```ur
scope {
  spawn worker("a")
  spawn worker("b")
}
```

`spawn` is valid only inside a lexical `scope { ... }` (`E209_SPAWN_OUTSIDE_SCOPE`) and rejects non-`Send` Perceus RC handles (`vec[T]`, `map[K, V]`) at compile time (`E215_NON_SEND_SPAWN_ARG`). All spawned native threads (POSIX pthreads / Win32 threads) join before exiting the scope.

## Capability-gated standard library

| Function | Signature | Capability |
| --- | --- | --- |
| `print`, `print_i64`, `print_f64`, `print_bool` | `(str \| i64 \| f64 \| bool) -> ()` | `IO` |
| `fs_read` | `(str) -> res[str, str]` | `FS.Read` |
| `fs_write`, `fs_remove` | `(str, str) -> res[i64, str]` / `(str) -> res[i64, str]` | `FS.Write` |
| `fs_exists` | `(str) -> bool` | `FS.Read` |
| `env_get`, `args_len`, `args_get` | `(str) -> opt[str]` / `() -> i64` / `(i64) -> opt[str]` | `Env` |
| `clock_now_ms` | `() -> i64` | `Clock` |
| `http_get` | `(str) -> res[str, str]` | `Net.Http` |
| `http_post` | `(str, str) -> res[str, str]` | `Net.Http` |
| `proc_run` | `(str) -> res[str, str]` | `Proc` |
| `proc_status` | `(str) -> res[i64, str]` | `Proc` |
| `http_serve_once`, `http_serve_n` | `(i64, str) -> res[str, str]` / `(i64, i64, str) -> res[i64, str]` | `Net.Listen` |
| `str_len`, `str_concat`, `str_contains`, `str_trim`, `str_eq`, `str_starts_with`, `str_slice` | pure string utilities | pure |
| `i64_to_str`, `i64_to_f64`, `f64_to_i64`, `f64_to_str`, `f64_abs` | pure numeric conversions & math | pure |
| `json_get` | `(str, str) -> opt[str]` | pure |
| `assert`, `assert_eq`, `assert_str_eq` | unit test assertions | pure |

## Diagnostic codes

| Code | Condition |
| --- | --- |
| `E204_MISSING_CAPABILITY` | Effectful call missing from function `uses [...]` |
| `E206_UNKNOWN_CAPABILITY` | Unrecognized capability name in `uses [...]` |
| `E207_NON_EXHAUSTIVE_MATCH` | Missing variant arm in `match` |
| `E208_INVALID_TRY_OP` | `?` used in a function with incompatible return type |
| `E209_SPAWN_OUTSIDE_SCOPE` | `spawn` used outside a lexical `scope { ... }` |
| `E210_POLICY_DENIED_CAPABILITY` | Capability rejected by `--allow`, `--deny`, or `ur.toml` |
| `E211_CIRCULAR_IMPORT` | Cycle detected in module `import` graph |
| `E212_IMPORT_NOT_FOUND` | Referenced module file does not exist |
| `E213_INVALID_MANIFEST` | Missing or malformed `ur.toml` |
| `E214_DEPENDENCY_CAP_EXCEEDED` | Dependency declares a capability outside its `[dep_caps]` budget |
