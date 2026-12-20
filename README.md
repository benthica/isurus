# Ur

> Documentation: **https://dek1billiontoken.github.io/ur/**

**Ur** is an AI-native (90/10) systems programming language implemented in zero-dependency Pure Rust with a fast ISO C99 + POSIX threads backend (`runtime/ur_rt.h`), `ur.toml` project manifests, strict DAG multi-file imports, Perceus RC collections (`vec[T]`, `map[K, V]`), capability-gated stdlib (`FS`, `Env`, `Clock`, `Net.Http`, `Proc`), compiler-enforced capability policies, semantic audit diffs, contract-driven auto-fuzzing, and a built-in MCP server (`ur mcp`).

## Implemented Features (v0.1 – v0.7)
- **Type & Effect Core:** Lexer, parser, bidirectional type checker, transitive capability effects (`uses [...]`), `struct` + field access, tagged `enum`, exhaustive `match` (`E207`), `opt[T]` / `res[T, E]` + `?` (`E208`), `pre`/`post` contracts
- **DAG Multi-File Modules:** `import <mod>` with automatic topological linking, `pub`-only visibility, and compile-time cycle detection (`E211_CIRCULAR_IMPORT`, `E212_IMPORT_NOT_FOUND`)
- **Perceus RC Collections & Structured Concurrency:** `vec[T]` and `map[K, V]` (`set`, `get`, `has`, `remove`, `len`) with unique in-place reuse (`rc == 1`) and COW (`rc > 1`); `scope { spawn fn(args...) }` on POSIX threads with automatic lexical join (`E209`)
- **Capability-Gated Stdlib:** `fs_read` (`FS.Read`), `fs_write` (`FS.Write`), `env_get` (`Env`), `clock_now_ms` (`Clock`), `http_get` / `http_post` (`Net.Http`), `proc_run` / `proc_status` (`Proc`), `print*` (`IO`)
- **Project Manifest (`ur.toml`):** `[package]` (`name`, `version`, `entry`), `[policy]` (`allow`, `deny`), `[fuzz]` (`iters`), `--manifest <path>`, and `ur init [dir]` (`E213_INVALID_MANIFEST`)
- **Security & AI-Native Tooling:** `--allow`/`--deny` capability policies (`E210`), `ur audit --diff`, `ur fuzz`, `ur fmt [--check]`, and 7-tool `ur mcp` JSON-RPC 2.0 server

## AI Self-Repair Benchmark (`ur mcp` vs `rustc`)
Executed live via `python3 bench/self_repair_bench.py` (full table in [`bench/RESULTS.md`](bench/RESULTS.md)):
- **Invariants caught automatically:** Ur `ur mcp` **6/6** vs `rustc` **2/6** (capabilities, structured concurrency, `--deny` policy, and contract post-condition fuzzing)
- **1-round deterministic self-repair rate (Ur):** **6/6 (100%)**
- **Total wall-clock check/fuzz loop time:** Ur **115.2 ms** vs `rustc` **585.8 ms** (~5x faster; `ur_check` over MCP stdio takes 0.2–0.4 ms per call)

## Quick Start
```bash
cargo build --release
cargo test --release

./target/release/ur run examples/v06_app_map.ur
./target/release/ur check --manifest examples/ur_project/ur.toml
./target/release/ur check --ai --deny Net.Http,Proc examples/v07_proc_http.ur
./target/release/ur fuzz --iters 500 examples/buggy_contract.ur
python3 bench/self_repair_bench.py
```
