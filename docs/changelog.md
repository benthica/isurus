---
title: Changelog — Ur
---

[← Home](./) · [Quick Start](./getting-started) · [Language & Stdlib](./language) · [Benchmark](./benchmark)

# Changelog & Releases

All releases are published on [GitHub Releases](https://github.com/dek1billiontoken/ur/releases).

## [v0.7.0](https://github.com/dek1billiontoken/ur/releases/tag/v0.7.0) (Latest)
- Capability-gated `Net.Http` (`http_get`, `http_post` via pure POSIX TCP HTTP/1.0 client) and `Proc` (`proc_run`, `proc_status`) stdlib
- Zero-dependency `ur.toml` project manifest (`[package]`, `[policy]`, `[fuzz]`), `--manifest <path>`, auto-discovery, and `ur init [dir]` (`E213_INVALID_MANIFEST`)
- Reproducible AI Self-Repair Benchmark (`bench/self_repair_bench.py`) integrated into GitHub Actions CI

## [v0.6.0](https://github.com/dek1billiontoken/ur/releases/tag/v0.6.0)
- Multi-file DAG module loader (`import <mod>`, `pub`-only exports, `E211_CIRCULAR_IMPORT`, `E212_IMPORT_NOT_FOUND`)
- Built-in `map[K, V]` with Perceus RC in-place reuse (`rc == 1`) and copy-on-write (`rc > 1`)

## [v0.5.0](https://github.com/dek1billiontoken/ur/releases/tag/v0.5.0)
- Compiler-enforced capability policies (`--allow`, `--deny`, `E210_POLICY_DENIED_CAPABILITY`)
- Semantic security diff (`ur audit --diff [--ai]`)
- Contract-driven auto-fuzzer (`ur fuzz`) and 7-tool `ur mcp` server

## [v0.4.0](https://github.com/dek1billiontoken/ur/releases/tag/v0.4.0)
- Zero-dependency JSON-RPC 2.0 MCP stdio server (`ur mcp`)
- Capability-gated stdlib (`fs_read`, `fs_write`, `env_get`, `clock_now_ms`)
- Structured concurrency `scope { spawn ... }` on POSIX threads (`E209_SPAWN_OUTSIDE_SCOPE`)

## [v0.3.0](https://github.com/dek1billiontoken/ur/releases/tag/v0.3.0)
- `opt[T]`, `res[T, E]`, and postfix `?` operator (`E208_INVALID_TRY_OP`)
- Perceus RC `vec[T]` with unique in-place reuse and COW
- Canonical formatter `ur fmt [--check | --stdout]`

## [v0.2.0](https://github.com/dek1billiontoken/ur/releases/tag/v0.2.0)
- `struct` with field access, tagged `enum`, and exhaustive `match` (`E207_NON_EXHAUSTIVE_MATCH`)

## [v0.1.0](https://github.com/dek1billiontoken/ur/releases/tag/v0.1.0)
- Initial prototype Pure Rust compiler: lexer, parser, bidirectional type & capability checker, `pre`/`post` contracts, `ur audit`, `--ai` JSON diagnostics, and ISO C99 backend
