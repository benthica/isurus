---
lang: en
alt_url: /th/download
title: Download
---

# Download Ur

[Get the latest release on GitHub](https://github.com/dek1billiontoken/ur/releases/latest) or [try the browser playground](./playground). Choose the archive for your system from **Assets**.

| System | Archive |
| --- | --- |
| Windows x64 | `ur-windows-x86_64.zip` |
| macOS Apple silicon | `ur-macos-arm64.tar.gz` |
| macOS Intel | `ur-macos-x86_64.tar.gz` |
| Linux x64 (glibc) | `ur-linux-x86_64.tar.gz` |
| Linux ARM64 (glibc) | `ur-linux-arm64.tar.gz` |

Compare the archive's SHA-256 digest with the matching entry in **SHA256SUMS**. Use `Get-FileHash` in PowerShell, `shasum -a 256` on macOS or `sha256sum` on Linux.

Extract the archive and add the directory containing `ur` or `ur.exe` to your PATH. Open a fresh terminal in the extracted folder.

```sh
ur --version
ur check hello.ur
ur run hello.ur
```

**Native builds** need a C compiler. Install GCC or Clang on Linux, Xcode Command Line Tools on macOS, or Clang or Zig on Windows. Set `CC` to select a compiler executable. The runtime is included in Ur.

## Install from crates.io

With Rust installed, build [ur-lang](https://crates.io/crates/ur-lang) from the registry.

```sh
cargo install --locked ur-lang
```

## Homebrew on macOS and Linux

```sh
brew install dek1billiontoken/tap/ur-lang
ur --version
```

The [Homebrew tap](https://github.com/dek1billiontoken/homebrew-tap) supports Intel and ARM64.

## WinGet on Windows x64

[Microsoft's catalog review](https://github.com/microsoft/winget-pkgs/pull/512738) is pending. Use the Windows ZIP above or Cargo until the package is listed. Once available, install it with `winget install --id UrLang.Ur --exact`.

## Visual Studio Code

Download the [Ur extension](https://github.com/dek1billiontoken/ur/releases/download/v1.3.1/ur-lang-1.3.1.vsix) and compare its digest with the [VSIX checksum](https://github.com/dek1billiontoken/ur/releases/download/v1.3.1/ur-lang-1.3.1.vsix.sha256). From the download directory, run the following command or select **Extensions → Install from VSIX** in VS Code.

```sh
code --install-extension ur-lang-1.3.1.vsix
```

Open a `.ur` file for highlighting and snippets. Install the compiler separately for diagnostics, hover, F12 and formatting. In a trusted workspace, set `ur.executablePath` to the absolute executable path if Ur is outside PATH. Run **Ur: Restart Language Server**, then try **Ur: Check Current File** or **Ur: Audit Current File**.

[Create your first project](./getting-started)
