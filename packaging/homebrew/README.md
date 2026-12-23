# Homebrew Packaging Starter (`isurus`)

This directory contains a starter Homebrew formula (`isurus.rb`) aligned with:

- `Cargo.toml`: package `isurus`, version `3.2.0`, license `MIT`, homepage `https://benthica.github.io/isurus/`, repository `https://github.com/benthica/isurus`
- `.github/workflows/release.yml`: Unix release tarballs (`isurus-macos-arm64.tar.gz`, `isurus-macos-x86_64.tar.gz`, `isurus-linux-arm64.tar.gz`, `isurus-linux-x86_64.tar.gz`)

> **Important:** `isurus.rb` ships with explicit `REPLACE_WITH_SHA256_*` placeholders. Never invent or guess checksums. Populate them from the verified `SHA256SUMS` asset attached to the GitHub Release before publishing.

## Archive Layout

Per `.github/workflows/release.yml` (`Archive Unix distribution`), each `.tar.gz` archive contains:

- `isurus` (compiled release binary)
- `LICENSE`
- `hello.isr`

`isurus-windows-x86_64.zip` is distributed for Windows (see `packaging/winget/`) and is not included in the Homebrew formula.

## Filling Real Checksums at Release Time

1. Publish or download the `SHA256SUMS` file from the release draft created by `.github/workflows/release.yml`:

   ```bash
   gh release download v3.2.0 --repo benthica/isurus --pattern SHA256SUMS
   cat SHA256SUMS
   ```

   (`SHA256SUMS` is generated in the workflow `draft` job via `sha256sum isurus-*.tar.gz isurus-*.zip > SHA256SUMS` and verified with `sha256sum --check SHA256SUMS`.)

2. Map each archive line from `SHA256SUMS` to its placeholder in `isurus.rb`:

   | Archive | Target | Placeholder in `isurus.rb` |
   | --- | --- | --- |
   | `isurus-macos-arm64.tar.gz` | `aarch64-apple-darwin` | `REPLACE_WITH_SHA256_MACOS_ARM64` |
   | `isurus-macos-x86_64.tar.gz` | `x86_64-apple-darwin` | `REPLACE_WITH_SHA256_MACOS_X86_64` |
   | `isurus-linux-arm64.tar.gz` | `aarch64-unknown-linux-gnu` | `REPLACE_WITH_SHA256_LINUX_ARM64` |
   | `isurus-linux-x86_64.tar.gz` | `x86_64-unknown-linux-gnu` | `REPLACE_WITH_SHA256_LINUX_X86_64` |

3. Optionally update the hashes in place using a quick script:

   ```bash
   python3 - <<'EOF'
   from pathlib import Path

   mapping = {
       "isurus-macos-arm64.tar.gz": "REPLACE_WITH_SHA256_MACOS_ARM64",
       "isurus-macos-x86_64.tar.gz": "REPLACE_WITH_SHA256_MACOS_X86_64",
       "isurus-linux-arm64.tar.gz": "REPLACE_WITH_SHA256_LINUX_ARM64",
       "isurus-linux-x86_64.tar.gz": "REPLACE_WITH_SHA256_LINUX_X86_64",
   }
   sums = {}
   for line in Path("SHA256SUMS").read_text().splitlines():
       digest, name = line.strip().split(None, 1)
       sums[name.lstrip("*")] = digest

   formula = Path("isurus.rb")
   text = formula.read_text()
   for archive, placeholder in mapping.items():
       if archive not in sums:
           raise SystemExit(f"Missing {archive} in SHA256SUMS")
       text = text.replace(placeholder, sums[archive])
   formula.write_text(text)
   EOF
   ```

4. Confirm no placeholders remain:

   ```bash
   ! grep -n "REPLACE_WITH_SHA256_" isurus.rb
   ```

5. Validate before publishing to a Homebrew tap (e.g., `benthica/homebrew-tap` as `Formula/isurus.rb`):

   ```bash
   ruby -c isurus.rb
   brew install --build-from-source ./isurus.rb   # or from your tap
   brew test isurus
   brew audit --strict isurus
   ```

## Notes

- For future releases, bump `version` in `isurus.rb` to match `Cargo.toml` (and the `v<version>` Git tag) and refresh all four SHA-256 digests from the new release's `SHA256SUMS`.
- Native compilation/execution of Isurus programs via `isurus run` requires a C compiler (such as Clang or Zig); the formula test only runs `isurus --version`.
