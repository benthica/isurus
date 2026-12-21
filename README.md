<p align="center">
  <img src="https://raw.githubusercontent.com/dek1billiontoken/ur/main/assets/banner.jpg" alt="Ur — AI-Native Systems Language" width="100%">
</p>

# Ur (`v1.3.1`)

> Documentation: **https://dek1billiontoken.github.io/ur/**

**Ur** is an AI-native (90/10) systems programming language implemented in zero-dependency Pure Rust compiling to C99 on Windows, macOS and Linux. The runtime header is built into the compiler.

[Download Ur](https://dek1billiontoken.github.io/ur/download) · [Browser playground](https://dek1billiontoken.github.io/ur/playground) · [Quick start](https://dek1billiontoken.github.io/ur/getting-started)

## Install

Extract an archive from [GitHub Releases](https://github.com/dek1billiontoken/ur/releases/latest) and add the executable directory to your PATH. To install from [crates.io](https://crates.io/crates/ur-lang), run the following command.

```sh
cargo install --locked ur-lang
```

On macOS or Linux, install from the [Homebrew tap](https://github.com/dek1billiontoken/homebrew-tap) with `brew install dek1billiontoken/tap/ur-lang`. On Windows, use the ZIP or Cargo while [WinGet catalog review](https://github.com/microsoft/winget-pkgs/pull/512738) is pending.

[Download the VS Code extension](https://github.com/dek1billiontoken/ur/releases/download/v1.3.1/ur-lang-1.3.1.vsix) and run `code --install-extension ur-lang-1.3.1.vsix` from your downloads folder. The [editor guide](editors/vscode/README.md) covers language server setup.

Use a local C compiler (GCC, Clang or Zig) for native builds, tests and runs. Set `CC` to choose the executable. The checker runs without a C compiler.

```sh
ur --version
ur init my_app
cd my_app
ur check --ai
ur run
```

## Implemented Features (v0.1 – v1.3.1)
- **Type & Effect Core:** Lexer, parser, bidirectional type checker, transitive capability effects (`uses [...]`), `struct`, tagged `enum`, exhaustive `match` (`E207`), `opt[T]` / `res[T, E]` + `?` (`E208`), `pre`/`post` runtime contracts
- **DAG Multi-File Modules:** `import <mod>` with topological linking, `pub`-only visibility, cycle detection (`E211_CIRCULAR_IMPORT`, `E212_IMPORT_NOT_FOUND`)
- **Perceus RC & Structured Concurrency:** `vec[T]` and `map[K, V]` with unique in-place reuse (`rc == 1`) and COW (`rc > 1`); `scope { spawn fn(args...) }` on native threads (`E209`)
- **Capability-Gated Stdlib:** `IO`, `FS.Read`, `FS.Write`, `Env`, `Clock`, `Net.Http` (`http_get`, `http_post`), `Net.Listen` (`http_serve_once`), `Proc` (`proc_run`, `proc_status`), plus pure `str_*`, `i64_to_str`, and `json_get`
- **Project Manifest, Scoped Policies & Supply-Chain Lockfile:** Zero-dependency `ur.toml` (`[package]`, `[policy]` with `allow`/`deny`/`allow_hosts`/`allow_paths`, `[fuzz]`, `[dependencies]`, `[dep_caps]`), `ur init`, and `ur lock` (`ur.lock` with `E214_DEPENDENCY_CAP_EXCEEDED`)
- **AI-Native & Editor Tooling:** `ur test [--ai]`, `ur fuzz [--ai]`, `ur audit --diff [--ai]`, `ur fmt [--check]`, 8-tool `ur mcp` JSON-RPC 2.0 server, and built-in `ur lsp` Language Server
- **v1.1.0 Production Systems & Sandbox:** `args_len`/`args_get` (`ur run -- <args...>`), `fs_exists`/`fs_remove`, `str_starts_with`/`str_slice`, 4-pillar runtime sandbox (`allow_hosts`, `allow_paths`, `allow_cmds`, `allow_env`), `ur audit --sarif` (SARIF 2.1.0), `ur lsp` go-to-definition + formatting, and `ur build --release` (`-O3`)
- **v1.2.0 Generics, `f64`, Static Data-Race Safety & TLS:** `f64` + math stdlib, zero-cost monomorphized generic functions (`fn id[T](x: T) -> T`), compile-time `Send` check on `spawn` (`E215_NON_SEND_SPAWN_ARG`), `https://` TLS support in `http_get`/`http_post` (enforcing `allow_hosts`), and multi-request `http_serve_n`
- **v1.3.0–v1.3.1:** Native Windows, macOS and Linux distributions, embedded C runtime, Zig compiler detection, `ur --version` and a single-file browser checker.
- **v1.4.0 Checked Arithmetic:** `i64` `+`/`-`/`*`/`/`/`%`/unary `-` trap on overflow or division by zero (exit `106`, no C signed-overflow UB); explicit `wrapping_add`/`wrapping_sub`/`wrapping_mul`/`wrapping_neg` builtins
- **v1.4.0 Unsigned Integers and Bytes:** checked `u8` (`byte`), `u32`, and `u64` arithmetic, bitwise operators and rotations, and value-semantic `bytes[N]` with bounds-checked access
- **Self-Hosted Demo:** `examples/ur_healthcheck.ur` — HTTP JSON health-checker written in Ur with built-in unit tests

## AI Self-Repair Benchmark (`ur mcp` vs `rustc`)
Executed live via `python3 bench/self_repair_bench.py` (full 10-task table in [`bench/RESULTS.md`](bench/RESULTS.md)):
- **Invariants caught automatically:** Ur `ur mcp` **10/10** vs `rustc` **3/10**
- **1-round deterministic self-repair rate (Ur):** **10/10 (100%)**
- **Total wall-clock check/test/fuzz loop time:** Ur **213.7 ms** vs `rustc` **818.4 ms**

## Quick Start
```bash
cargo build --release
cargo test --release

./target/release/ur test examples/ur_healthcheck.ur
./target/release/ur check --manifest examples/ur_project/ur.toml
./target/release/ur fuzz --iters 500 examples/buggy_contract.ur
python3 bench/self_repair_bench.py
```

## Roadmap

The post-v1.3.1 security and crypto roadmap (checked arithmetic, unsigned/byte
types, `secret[T]`, hardware-backed keys, audited crypto primitives, linear
resources, and AI-deception primitives) is tracked in [ROADMAP.md](ROADMAP.md).
