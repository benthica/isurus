# Isurus Distribution & IDE Setup Guide

This guide covers installing Isurus with one command, verifying release checksums, packaging and installing the zero-dependency VS Code extension (`editors/vscode-isurus/`), and configuring native LLDB/GDB debugging.

## 1. One-Command Install

### Linux (`x86_64` / `aarch64`) & macOS (`x86_64` / `arm64`)

```sh
curl -fsSL https://github.com/benthica/isurus/releases/latest/download/install.sh | bash
```

Options supported by `scripts/install.sh`:

```sh
bash scripts/install.sh --version v3.2.0 --prefix /usr/local
bash scripts/install.sh --from-source --prefix "$HOME/.local"
bash scripts/install.sh --dry-run
bash scripts/install.sh --help
```

- Automatically detects OS/architecture (`linux`/`macos`, `x86_64`/`arm64`).
- Verifies SHA-256 checksums via `sha256sum` or `shasum -a 256` before extraction.
- Checks C compiler (`cc`/`gcc`/`clang`) availability because Isurus compiles `.isr` to ISO C99.
- Prints `PATH` setup instructions if `<prefix>/bin` is not already in `$PATH`.

### Windows PowerShell (`x86_64` / `arm64`)

```powershell
irm https://github.com/benthica/isurus/releases/latest/download/install.ps1 | iex
```

Options supported by `scripts/install.ps1`:

```powershell
.\scripts\install.ps1 -Version v3.2.0 -Prefix "$env:LOCALAPPDATA\Isurus"
.\scripts\install.ps1 -DryRun
```

- Verifies SHA-256 checksums via `Get-FileHash -Algorithm SHA256`.
- Adds `<Prefix>\bin` to the User `PATH` without duplicates.

## 2. Release Checksum Verification

To verify a downloaded archive manually against `SHA256SUMS`:

```sh
# Linux
sha256sum -c SHA256SUMS --ignore-missing

# macOS
shasum -a 256 -c SHA256SUMS
```

```powershell
# Windows
Get-FileHash .\isurus-windows-x86_64.zip -Algorithm SHA256
```

## 3. VS Code Extension (`editors/vscode-isurus/`)

The `vscode-isurus` extension is zero-dependency: it talks to `isurus lsp` directly over stdio using Node.js built-in `child_process` and `Content-Length` JSON-RPC 2.0 framing.

### Build & Install `.vsix` Locally

```sh
cd editors/vscode-isurus
npm run check      # syntax-checks src/extension.js
npm run package    # builds vscode-isurus-3.2.0.vsix via @vscode/vsce
code --install-extension vscode-isurus-3.2.0.vsix
```

### Configuration Settings

| Setting | Default | Purpose |
| --- | --- | --- |
| `isurus.lsp.enable` | `true` | Enable/disable `isurus lsp` integration. |
| `isurus.lsp.path` | `"isurus"` | Path to the `isurus` compiler binary. |
| `isurus.formatOnSave` | `false` | Run `textDocument/formatting` on `.isr` save. |

## 4. LSP & Native Debugging (LLDB / GDB)

The built-in `isurus lsp` server supports:
- `textDocument/publishDiagnostics` (real-time parse, type, capability, and contract errors)
- `textDocument/hover` (signatures, `uses [...]`, `#[no_heap]`, `pre`/`post` clauses)
- `textDocument/definition` (functions, structs, enums, traits, `impl` methods, variants)
- `textDocument/documentSymbol` (document outline)
- `textDocument/completion` (context-aware keywords, types, and symbols; `.` / `:` triggers)
- `textDocument/formatting` and `textDocument/inlayHint`

For native DWARF debugging back to `.isr` lines:

```sh
isurus build examples/isurus_saas_api/src/main.isr -o ./saas_api
lldb ./saas_api
# or
gdb ./saas_api
```

Copy `tools/debug/isurus_debug_launch.json` into `.vscode/launch.json` to enable one-click `F5` LLDB/GDB debugging in VS Code.
