# `setup-isurus` v2 Blueprint

Ready-to-apply upgrade blueprint for the external [`benthica/setup-isurus`](https://github.com/benthica/setup-isurus) GitHub Action (`v2`). This replaces the legacy `v1` composite action (`.github/actions/setup-isurus/action.yml`) with full cross-OS support, fail-closed `SHA256SUMS` verification, and built-in toolchain caching.

## What Changed vs. v1

| Area | v1 (`.github/actions/setup-isurus/`) | v2 (`tools/setup-isurus-v2/`) |
| --- | --- | --- |
| **Windows support** | README still listed Windows as a limitation; relied on `install -m 0755` even for `.exe` | First-class `windows-latest` support (`isurus-windows-x86_64.zip`, `%LOCALAPPDATA%\Programs\isurus`, `pwsh` `Get-FileHash` & `Expand-Archive` fallback) |
| **Toolchain caching** | None (re-downloads on every CI run) | Opt-in/default-on `actions/cache@v4` keyed by `os-name`, `arch-name`, resolved version tag, and optional `cache-key-suffix` |
| **Latest version resolution** | Always hits `/releases/latest/download` | Resolves `latest` to an immutable `vX.Y.Z` tag via GitHub API (with optional `github-token`) so cache keys stay accurate |
| **Download resilience** | Single attempt | `--retry 3 --retry-delay 2` (`curl`) / `--tries=3` (`wget`) over strict HTTPS TLS 1.2+ |
| **SHA-256 verification** | `sha256sum` / `shasum` only | Adds `pwsh` `Get-FileHash -Algorithm SHA256` fallback; fails closed unless `allow-insecure: true` |
| **PATH control** | Always appends to `GITHUB_PATH` | Adds `add-to-path` input (default `'true'`) |
| **Outputs** | `version`, `binary-path`, `sha256-verified` | Adds `bin-dir` and `cache-hit` |

## Supported Release Assets

Matches `.github/workflows/release.yml` exactly:

- `isurus-linux-x86_64.tar.gz` (`x86_64-unknown-linux-gnu`)
- `isurus-linux-arm64.tar.gz` (`aarch64-unknown-linux-gnu`)
- `isurus-macos-arm64.tar.gz` (`aarch64-apple-darwin`)
- `isurus-macos-x86_64.tar.gz` (`x86_64-apple-darwin`)
- `isurus-windows-x86_64.zip` (`x86_64-pc-windows-msvc`)
- `SHA256SUMS`

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `version` | `'latest'` | Release version to install (e.g. `3.3.0`, `v3.3.0`, `3.2.0`, or `latest`). |
| `prefix` | `''` | Installation prefix (`<prefix>/bin/isurus(.exe)`). Defaults to `~/.local` (Unix) or `%LOCALAPPDATA%\Programs\isurus` (Windows). |
| `cache` | `'true'` | Restore/save the compiler binary via `actions/cache@v4`. |
| `cache-key-suffix` | `''` | Optional suffix appended to the cache key. |
| `add-to-path` | `'true'` | Append the installed binary directory to `GITHUB_PATH`. |
| `allow-insecure` | `'false'` | Allow installation when SHA-256 verification cannot run (not recommended). |
| `github-token` | `''` | Optional token for resolving `latest` via the GitHub API when caching is enabled. |

## Outputs

| Output | Description |
| --- | --- |
| `version` | Resolved release tag (e.g. `v3.2.0` or `latest`). |
| `binary-path` | Full path to the installed `isurus` / `isurus.exe` binary. |
| `bin-dir` | Directory containing the installed binary. |
| `sha256-verified` | `'true'` or `'false'`. |
| `cache-hit` | `'true'` if restored from `actions/cache@v4`, otherwise `'false'`. |

## Usage Example

```yaml
name: Isurus CI

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  check:
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-latest, macos-15-intel, windows-latest]
    runs-on: ${{ matrix.os }}
    steps:
      - uses: actions/checkout@v4
      - uses: benthica/setup-isurus@v2
        id: isurus
        with:
          version: v3.3.0
          cache: 'true'
      - name: Verify project
        shell: bash
        run: |
          isurus --version
          isurus fmt --check src/main.isr
          isurus check --manifest isurus.toml
          isurus audit --manifest isurus.toml
```

## Rollout Checklist (External Repo `benthica/setup-isurus`)

1. Copy `tools/setup-isurus-v2/action.yml` and `tools/setup-isurus-v2/README.md` into `benthica/setup-isurus` on a branch (`feat/v2`).
2. Add a workflow matrix test in `benthica/setup-isurus` running on `ubuntu-latest`, `ubuntu-24.04-arm`, `macos-15-intel`, and `windows-latest` (cold install + warm cache hit + invalid checksum negative test).
3. Tag `v2.0.0` and move the `v2` major tag to the verified commit SHA.
4. Update `.github/workflows/install.yml` and docs in `benthica/isurus` to reference `benthica/setup-isurus@v2` (pinned to full commit SHA in production workflows).
