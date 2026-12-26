# Isurus Language Support for VS Code (`vscode-isurus`)

Zero-dependency VS Code extension for the [Isurus](https://github.com/benthica/isurus) systems language.

## Features

- **Syntax Highlighting** (`syntaxes/isurus.tmLanguage.json`):
  - Full keyword coverage (`fn`, `let`, `mut`, `mod`, `import`, `pub`, `struct`, `linear`, `enum`, `trait`, `impl`, `extern`, `if`, `else`, `match`, `for`, `in`, `while`, `return`, `break`, `continue`, `scope`, `spawn`, `uses`, `pre`, `post`, `invariant`, `test`, `mock`, `true`, `false`, `Ok`, `Err`, `Some`, `None`).
  - Capabilities (`IO`, `Net`, `Net.Http`, `Net.Listen`, `Net.Tls`, `FS.Read`, `FS.Write`, `Fs`, `Clock`, `Env`, `Proc`, `Crypto`, `Rand`, `DB`).
  - Attributes (`#[derive(Json)]`, `#[no_heap]`).
  - Primitive & generic types (`i64`, `u8`, `u32`, `u64`, `f32`, `f64`, `int`, `float`, `bool`, `str`, `unit`, `ptr`, `bytes`, `tensor`, `secret`, `untrusted`, `canary`, `uncertain`, `vec`, `map`, `opt`, `res`, `chan`).
  - Operators (`?`, `->`, `=>`, `..`, `..=`), strings with escapes, f-strings, numbers, and `//` / `/* */` comments.
- **Snippets** (`snippets/isurus.json`): `fn`, `fnet`, `fcontract`, `struct`, `test`, `match res`, `match opt`.
- **Built-in LSP Client** (`src/extension.js`):
  - Pure Node.js stdio bridge (`Content-Length` JSON-RPC 2.0 framing) with **zero npm runtime dependencies**.
  - Connects to `isurus lsp` for real-time diagnostics, hover (signatures, capabilities, contracts), completion (`.` and `:` triggers), go-to-definition, document symbols, inlay hints, and formatting.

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
