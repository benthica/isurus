# Ur v0.6 — One-Page Language Specification (AI-Native 90/10)

## 1. Design Invariants
- **90/10 Split:** AI writes 90% of the code (`ur check --ai`, `ur fmt`, `ur fuzz`, `ur mcp`); humans audit 10% (`ur audit`, `ur audit --diff`, `--allow`/`--deny` policies).
- **DAG Modules:** Multi-file `import <mod>` resolves `<mod>.ur` in strict topological DAG order; circular imports fail at compile time (`E211_CIRCULAR_IMPORT`). Only `pub` declarations are exported.
- **Perceus Reference Counting:** Value semantics by default; `vec[T]` and `map[K, V]` use deterministic RC with unique in-place reuse (`rc == 1`) and copy-on-write on shared aliases (`rc > 1`).
- **Structured Concurrency:** `spawn fn(args...)` is only valid inside `scope { ... }` (`E209_SPAWN_OUTSIDE_SCOPE`), with automatic lexical thread join.

## 2. Types & Stdlib
- Primitives: `i64`, `bool`, `str`, `unit`
- User types: `struct`, tagged `enum`; Generics: `opt[T]`, `res[T, E]`, `vec[T]`, `map[K, V]` (`K` in `i64 | bool | str`)
- Capability-gated stdlib (`uses [...]`, enforced transitively `E204` + policy `E210`):
  - `IO`: `print`, `print_i64`, `print_bool`
  - `FS.Read`: `fs_read(path: str) -> res[str, str]`
  - `FS.Write`: `fs_write(path: str, content: str) -> res[i64, str]`
  - `Env`: `env_get(key: str) -> opt[str]`
  - `Clock`: `clock_now_ms() -> i64`

## 3. CLI & MCP Commands
```text
ur mcp                                              # JSON-RPC 2.0 stdio MCP server (7 tools)
ur fmt [--check | --stdout] <file.ur>
ur check [--ai] [--allow <caps>] [--deny <caps>] <file.ur>
ur audit <file.ur>
ur audit --diff [--ai] <old.ur> <new.ur>
ur fuzz [--ai] [--iters N] <file.ur>
ur emit-c <file.ur>
ur build [--allow <caps>] [--deny <caps>] <file.ur> [-o <out>]
ur run [--allow <caps>] [--deny <caps>] <file.ur>
```


## v0.7 Additions
- **Network & Process Stdlib**:
  - `http_get(url: str) -> res[str, str]` and `http_post(url: str, body: str) -> res[str, str]` (require `uses [Net.Http]`; pure POSIX TCP HTTP/1.0 client in `runtime/ur_rt.h`)
  - `proc_run(cmd: str) -> res[str, str]` and `proc_status(cmd: str) -> res[i64, str]` (require `uses [Proc]`)
- **Project Manifest (`ur.toml`)**:
  - Zero-dependency TOML manifest (`[package]`, `[policy]`, `[fuzz]`) auto-discovered when no `<file.ur>` is passed or via `--manifest <path>`, plus `ur init [dir]` (`E213_INVALID_MANIFEST`)
- **AI Self-Repair Benchmark**:
  - Reproducible live harness in `bench/self_repair_bench.py` comparing `ur mcp` JSON-RPC self-repair loops against `rustc --error-format=json`
