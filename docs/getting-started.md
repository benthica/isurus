---
lang: en
alt_url: /th/getting-started
title: Quick start
---

# Quick start

[Download Ur](./download) and put the executable on your PATH. To compile the compiler from source, install Rust and a C compiler and run the following commands.

```bash
git clone https://github.com/dek1billiontoken/ur.git
cd ur
cargo test --locked --release
cargo install --locked --path .
```

## Initialize a project

Create a project directory containing `ur.toml` and `src/main.ur`:

```bash
ur init my_app
cd my_app
```

Default `ur.toml`:

```toml
[package]
name = "my_app"
version = "0.1.0"
entry = "src/main.ur"

[policy]
allow = ["IO"]
deny = ["Proc", "Net.Http", "FFI"]

[fuzz]
iters = 500
```

When no `.ur` file is passed, `ur` loads `./ur.toml` automatically (or pass `--manifest <path>`):

```bash
ur check
ur run
ur build
ur audit
ur fuzz --ai
```

## Command reference

| Command | Action |
| --- | --- |
| `ur init [dir]` | Scaffold `ur.toml` and `src/main.ur` |
| `ur check [--ai] [--manifest <ur.toml>] [--allow <caps>] [--deny <caps>] [<file.ur>]` | Check types, capabilities, and policy |
| `ur run [--release] [--manifest <ur.toml>] [<file.ur>] [-- <args...>]` | Compile to ISO C99 native binary and execute with optional CLI args |
| `ur build [--release] [--manifest <ur.toml>] [<file.ur>] [-o <out>]` | Build a native binary (`--release` enables `-O3 -DNDEBUG`) |
| `ur audit [--sarif] [--manifest <ur.toml>] [<file.ur>]` | Print the 10% human audit surface (or SARIF 2.1.0 JSON) |
| `ur audit --diff [--ai] <old.ur> <new.ur>` | Compare capability and contract changes between revisions |
| `ur test [--ai] [--manifest <ur.toml>] [<file.ur>]` | Run built-in `test_*` unit tests |
| `ur fuzz [--ai] [--iters N] [<file.ur>]` | Fuzz pure contracted functions for counterexamples |
| `ur lock [--ai] [--manifest <ur.toml>]` | Generate `ur.lock` and verify `[dep_caps]` budgets |
| `ur lsp` | Start the built-in Language Server over stdio |
| `ur fmt [--check \| --stdout] <file.ur>` | Format source to canonical layout |
| `ur mcp` | Start the 8-tool JSON-RPC 2.0 MCP stdio server |

## Connect an agent over MCP

```json
{
  "mcpServers": {
    "ur": {
      "command": "/path/to/ur",
      "args": ["mcp"]
    }
  }
}
```

Tools exposed by `ur mcp`: `ur_check`, `ur_audit`, `ur_audit_diff`, `ur_fuzz`, `ur_test`, `ur_fmt`, `ur_emit_c`, and `ur_run`.
