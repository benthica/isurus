---
title: Quick Start — Ur
---

[← Home](./) · [Language & Stdlib](./language) · [Benchmark](./benchmark) · [Changelog](./changelog)

# Quick Start

## Build from Source

Ur has **zero external Rust dependencies** and only requires `cargo` and a C99 compiler (`cc`).

```bash
git clone https://github.com/dek1billiontoken/ur.git
cd ur
cargo build --release
cargo test --release
```

## Create a Project (`ur.toml`)

```bash
./target/release/ur init my_app
cd my_app
```

Generated `ur.toml`:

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

Run commands directly against `ur.toml` (auto-discovered in the current directory or via `--manifest <path>`):

```bash
ur check
ur run
ur build
ur audit
ur fuzz --ai
```

## Core CLI Commands

| Command | Purpose |
| --- | --- |
| `ur init [dir]` | Scaffold `ur.toml` and `src/main.ur` |
| `ur check [--ai] [--manifest <ur.toml>] [--allow <caps>] [--deny <caps>] [<file.ur>]` | Type, capability, and policy check |
| `ur run [--manifest <ur.toml>] [<file.ur>]` | Compile to ISO C99 native binary and run |
| `ur build [--manifest <ur.toml>] [<file.ur>] [-o <out>]` | Emit native binary |
| `ur audit [--manifest <ur.toml>] [<file.ur>]` | Human 10% security & contract view |
| `ur audit --diff [--ai] <old.ur> <new.ur>` | Semantic security diff for PR reviews |
| `ur fuzz [--ai] [--iters N] [<file.ur>]` | Contract-driven auto-fuzzer |
| `ur fmt [--check \| --stdout] <file.ur>` | Canonical formatter |
| `ur mcp` | Start 7-tool JSON-RPC 2.0 MCP stdio server |

## Connecting an AI Agent via MCP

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

Available MCP tools: `ur_check`, `ur_audit`, `ur_audit_diff`, `ur_fuzz`, `ur_fmt`, `ur_emit_c`, and `ur_run`.
