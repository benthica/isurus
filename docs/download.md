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

## Install from GitHub with Cargo

With Rust and Git installed, run this command to build from source.

```sh
cargo install --locked --git https://github.com/dek1billiontoken/ur.git --tag v1.3.1 ur-lang
```

[Create your first project](./getting-started)
