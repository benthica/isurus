# Isurus IDE, LSP & Native Debugging Guide

## 1. Language Server (`isurus lsp`)

`isurus lsp` ships inside the single `isurus` binary with zero external runtime dependencies.

Supported LSP capabilities:
- **Diagnostics (`publishDiagnostics`)**: real-time parse, type, capability (`uses [...]`), and contract checks.
- **Hover (`textDocument/hover`)**: full function signatures, declared capabilities (`uses [...]`), `#[no_heap]` badges, and `pre` / `post` contract clauses.
- **Go to Definition (`textDocument/definition`)**: resolves functions, structs, enums, traits, `impl` methods, and enum variants.
- **Document Symbols (`textDocument/documentSymbol`)**: outline view for structs, enums, traits, functions, and `impl` methods.
- **Context-Aware Completion (`textDocument/completion`)**: keywords, built-in types (`i64`, `u64`, `str`, `bool`, `vec`, `map`, `opt`, `res`), and document symbols (omitting statement keywords in `:` / `->` type positions).
- **Formatting (`textDocument/formatting`)** and **Inlay Hints (`textDocument/inlayHint`)**.

## 2. VS Code Setup

1. Open `editors/vscode/` and install or run the extension (`F5` in VS Code Extension Development Host).
2. Ensure `isurus` is on your `PATH` (or configure `isurus.path` in VS Code settings).

## 3. Native Debugging with LLDB / GDB (DWARF)

Isurus compiles `.isr` directly to ISO C99 with `#line` source mappings (`src/line_map.rs`) so standard native debuggers map breakpoints back to `.isr` lines:

```sh
isurus build examples/isurus_saas_api/src/main.isr -o ./saas_api
lldb ./saas_api
# or
gdb ./saas_api
```

Copy `tools/debug/isurus_debug_launch.json` into `.vscode/launch.json` for one-click `F5` debugging in VS Code.
