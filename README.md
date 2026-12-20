# Ur

**Ur** is an AI-native (90/10) systems programming language implemented in zero-dependency Pure Rust with a fast ISO C99 + POSIX threads backend (`runtime/ur_rt.h`), strict DAG multi-file imports, Perceus RC collections (`vec[T]`, `map[K, V]`), compiler-enforced capability policies, semantic audit diffs, contract-driven auto-fuzzing, and a built-in MCP server (`ur mcp`).

## Implemented Features (v0.1 – v0.6)
- **Type & Effect Core:** Lexer, parser, bidirectional type checker, transitive capability effects (`uses [...]`), `struct` + field access, tagged `enum`, exhaustive `match` (`E207`), `opt[T]` / `res[T, E]` + `?` (`E208`), `pre`/`post` contracts
- **DAG Multi-File Modules:** `import <mod>` with automatic topological linking, `pub`-only visibility, and compile-time cycle detection (`E211_CIRCULAR_IMPORT`, `E212_IMPORT_NOT_FOUND`)
- **Perceus RC Collections & Structured Concurrency:** `vec[T]` and `map[K, V]` (`set`, `get`, `has`, `remove`, `len`) with unique in-place reuse (`rc == 1`) and COW (`rc > 1`); `scope { spawn fn(args...) }` on POSIX threads with automatic lexical join (`E209`)
- **Capability-Gated Stdlib:** `fs_read` (`FS.Read`), `fs_write` (`FS.Write`), `env_get` (`Env`), `clock_now_ms` (`Clock`), `print*` (`IO`)
- **Security & AI-Native Tooling:** `--allow`/`--deny` capability policies (`E210`), `ur audit --diff`, `ur fuzz`, `ur fmt [--check]`, and 7-tool `ur mcp` JSON-RPC 2.0 server

## Quick Start
```bash
cargo build --release
cargo test --release

./target/release/ur run examples/v06_app_map.ur
./target/release/ur check --ai examples/cycle_a.ur
./target/release/ur fuzz --iters 500 examples/buggy_contract.ur
```
