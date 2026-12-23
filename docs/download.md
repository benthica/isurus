---
lang: en
alt_url: /th/download
title: Download
---

# Download Isurus

[Get the latest release on GitHub](https://github.com/__ORG_ISURUSNA__/isurus/releases/latest) or [try the browser playground](./playground). Choose the archive for your system from **Assets**.

| System | Archive |
| --- | --- |
| Windows x64 | `isurus-windows-x86_64.zip` |
| macOS Apple silicon | `isurus-macos-arm64.tar.gz` |
| macOS Intel | `isurus-macos-x86_64.tar.gz` |
| Linux x64 (glibc) | `isurus-linux-x86_64.tar.gz` |
| Linux ARM64 (glibc) | `isurus-linux-arm64.tar.gz` |

Compare the archive's SHA-256 digest with the matching entry in **SHA256SUMS**. Use `Get-FileHash` in PowerShell, `shasum -a 256` on macOS or `sha256sum` on Linux.

Extract the archive and add the directory containing `isurus` or `isurus.exe` to your PATH. Open a fresh terminal in the extracted folder.

```sh
isurus --version
isurus check hello.isr
isurus run hello.isr
```

**Native builds** need a C compiler. Install GCC or Clang on Linux, Xcode Command Line Tools on macOS, or Clang or Zig on Windows. Set `CC` to select a compiler executable. The runtime is included in Isurus.

## Install from crates.io

With Rust installed, build [isurus](https://crates.io/crates/isurus) from the registry.

```sh
cargo install --locked isurus
```

## One-line installers & GitHub Action

Using [`__ORG_ISURUSNA__/setup-isurus`](https://github.com/__ORG_ISURUSNA__/setup-isurus) with automatic SHA-256 verification:

```sh
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/__ORG_ISURUSNA__/setup-isurus/main/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/__ORG_ISURUSNA__/setup-isurus/main/install.ps1 | iex
```

In GitHub Actions: `uses: __ORG_ISURUSNA__/setup-isurus@v1`.

## Homebrew on macOS and Linux

```sh
brew install __ORG_ISURUSNA__/tap/isurus
isurus --version
```

The [Homebrew tap](https://github.com/__ORG_ISURUSNA__/homebrew-tap) supports Intel and ARM64.

## Scoop on Windows

```powershell
scoop bucket add isurus https://github.com/__ORG_ISURUSNA__/scoop-bucket
scoop install isurus/isurus
isurus --version
```

## WinGet on Windows x64

The `2.7.0` manifest lives under `packaging/winget/2.7.0/` and is validated in CI. Once published to the catalog, install it with `winget install --id IsurusLang.Isurus --exact`.

## Visual Studio Code

Download the [Isurus extension](https://github.com/__ORG_ISURUSNA__/isurus/releases/download/v1.3.1/isurus-1.3.1.vsix) and compare its digest with the [VSIX checksum](https://github.com/__ORG_ISURUSNA__/isurus/releases/download/v1.3.1/isurus-1.3.1.vsix.sha256). From the download directory, run the following command or select **Extensions → Install from VSIX** in VS Code.

```sh
code --install-extension isurus-1.3.1.vsix
```

Open a `.isr` file for highlighting and snippets. Install the compiler separately for diagnostics, hover, F12 and formatting. In a trusted workspace, set `isurus.executablePath` to the absolute executable path if Isurus is outside PATH. Run **Isurus: Restart Language Server**, then try **Isurus: Check Current File** or **Isurus: Audit Current File**.

[Create your first project](./getting-started)
