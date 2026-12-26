# Isurus Language Support for VS Code (`vscode-isurus`)

Zero-dependency VS Code extension for the [Isurus](https://github.com/benthica/isurus) systems language.

## Features

- **Syntax Highlighting** (`syntaxes/isurus.tmLanguage.json`):
  - Full keyword coverage (`fn`, `let`, `mut`, `mod`, `import`, `pub`, `struct`, `linear`, `enum`, `trait`, `impl`, `extern`, `if`, `else`, `match`, `for`, `in`, `while`, `return`, `break`, `continue`, `scope`, `spawn`, `async`, `await`, `uses`, `pre`, `post`, `invariant`, `test`, `mock`, `true`, `false`, `Ok`, `Err`, `Some`, `None`).
  - Capabilities (`IO`, `Net`, `Net.Http`, `Net.Listen`, `Net.Tls`, `FS.Read`, `FS.Write`, `Fs`, `Clock`, `Env`, `Proc`, `Crypto`, `Rand`, `DB`).
  - Attributes (`#[derive(Json)]`, `#[no_heap]`).
  - Primitive & generic types (`i64`, `u8`, `u32`, `u64`, `f32`, `f64`, `int`, `float`, `bool`, `str`, `unit`, `ptr`, `bytes`, `tensor`, `secret`, `untrusted`, `canary`, `uncertain`, `vec`, `map`, `opt`, `res`, `chan`, `Task`).
  - FIPS PQC & HTTP server built-ins (`pqc_mldsa_*`, `pqc_mlkem_*`, `pqc_xwing_*`, `http_server_*`).
  - Operators (`?`, `->`, `=>`, `..`, `..=`), strings with escapes, f-strings, numbers, and `//` / `/* */` comments.
- **Snippets** (`snippets/isurus.json`): `fn`, `fnet`, `fcontract`, `struct`, `test`, `match res`, `match opt`.
- **Built-in LSP Client** (`src/extension.js`):
  - Pure Node.js stdio bridge (`Content-Length` JSON-RPC 2.0 framing) with **zero npm runtime dependencies**.
  - Connects to `isurus lsp` for real-time diagnostics, hover (signatures, capabilities, contracts), completion (`.` and `:` triggers), go-to-definition, document symbols, code actions, inlay hints, and formatting.
- **Code Actions (`textDocument/codeAction`)**:
  - Advertised via `codeActionProvider: true`.
  - **Add missing capability**: When a diagnostic reports a missing capability (e.g. `IO`, `Net`, `FS`, `Crypto`), offers a `WorkspaceEdit` quick-fix `"Add uses [<Cap>] to function"` that inserts or appends `<Cap>` into the enclosing function's `uses [...]` clause.
  - **Prefix unused binding**: When a diagnostic reports an unused variable/binding `x`, offers a quick-fix `"Prefix with underscore (_x)"`.
- **Inlay Hints (`textDocument/inlayHint`)**:
  - Advertised via `inlayHintProvider: true`.
  - Emits inferred type hints (`: i64`, `: str`, `: bool`, `: f64`, `: vec[...]`, `: opt[...]`, `: res[...]`, `: Task[_]`, etc.) for untyped `let` / `let mut` bindings within the requested line range.
  - Also displays Perceus `&borrowed` parameter badges, inferred `uses [...]` capabilities, and `#[no_heap]` status on function headers.

## Configuration

| Setting | Default | Description |
| --- | --- | --- |
| `isurus.lsp.enable` | `true` | Enable the built-in `isurus lsp` language server. |
| `isurus.lsp.path` | `"isurus"` | Path to the `isurus` compiler binary. |
| `isurus.formatOnSave` | `false` | Format `.isr` files on save via `textDocument/formatting`. |

## Packaging a `.vsix` Locally

```sh
cd editors/vscode-isurus
npm run check
npm run package
code --install-extension vscode-isurus-3.2.0.vsix
```
