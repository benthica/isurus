---
lang: en
alt_url: /th/getting-started
title: Quick start
---

# Quick start

[Download Yant](./download) and put the executable on your PATH. To compile the compiler from source, install Rust and a C compiler and run the following commands.

```bash
git clone https://github.com/dek1billiontoken/yant.git
cd yant
cargo test --locked --release
cargo install --locked --path .
```

## Initialize a project

Create a project directory containing `yant.toml` and `src/main.yant`:

```bash
yant init my_app
cd my_app
```

Default `yant.toml`:

```toml
[package]
name = "my_app"
version = "0.1.0"
entry = "src/main.yant"

[policy]
allow = ["IO"]
deny = ["Proc", "Net.Http", "FFI"]

[fuzz]
iters = 500
```

When no `.yant` file is passed, `yant` loads `./yant.toml` automatically (or pass `--manifest <path>`):

```bash
yant check
yant run
yant build
yant audit
yant fuzz --ai
```

## Command reference

| Command | Action |
| --- | --- |
| `yant init [dir]` | Scaffold `yant.toml` and `src/main.yant` |
| `yant check [--ai] [--manifest <yant.toml>] [--allow <caps>] [--deny <caps>] [<file.yant>]` | Check types, capabilities, and policy |
| `yant run [--release] [--manifest <yant.toml>] [<file.yant>] [-- <args...>]` | Compile to ISO C99 native binary and execute with optional CLI args |
| `yant build [--release] [--manifest <yant.toml>] [<file.yant>] [-o <out>]` | Build a native binary (`--release` enables `-O3 -DNDEBUG`) |
| `yant audit [--sarif] [--manifest <yant.toml>] [<file.yant>]` | Print the 10% human audit surface (or SARIF 2.1.0 JSON) |
| `yant audit --diff [--ai] <old.yant> <new.yant>` | Compare capability and contract changes between revisions |
| `yant test [--ai] [--manifest <yant.toml>] [<file.yant>]` | Run built-in `test_*` unit tests |
| `yant fuzz [--ai] [--iters N] [<file.yant>]` | Fuzz pure contracted functions for counterexamples |
| `yant lock [--ai] [--manifest <yant.toml>]` | Generate `yant.lock` and verify `[dep_caps]` budgets |
| `yant lsp` | Start the built-in Language Server over stdio |
| `yant fmt [--check \| --stdout] <file.yant>` | Format source to canonical layout |
| `yant mcp` | Start the 8-tool JSON-RPC 2.0 MCP stdio server |

## Connect an agent over MCP

```json
{
  "mcpServers": {
    "yant": {
      "command": "/path/to/yant",
      "args": ["mcp"]
    }
  }
}
```

Tools exposed by `yant mcp`: `yant_check`, `yant_audit`, `yant_audit_diff`, `yant_fuzz`, `yant_test`, `yant_fmt`, `yant_emit_c`, and `yant_run`.
