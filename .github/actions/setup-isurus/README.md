# setup-isurus

Composite GitHub Action to install the [Isurus](https://github.com/benthica/isurus) compiler from official GitHub Releases with strict HTTPS and `SHA256SUMS` verification.

## Features

- Aligned with `install.sh` asset naming and checksum conventions from `benthica/isurus`:
  - `isurus-linux-x86_64.tar.gz` (`x86_64-unknown-linux-gnu`)
  - `isurus-linux-arm64.tar.gz` (`aarch64-unknown-linux-gnu`)
  - `isurus-macos-arm64.tar.gz` (`aarch64-apple-darwin`)
  - `isurus-macos-x86_64.tar.gz` (`x86_64-apple-darwin`)
  - `SHA256SUMS` (64-hex SHA-256 digest checked via `sha256sum` or `shasum -a 256`)
- Fails closed if `SHA256SUMS` is missing, unreadable, malformed, or does not match unless `allow-insecure: true` is explicitly set.
- Passes all action inputs via `env:` (no `${{ inputs.* }}` interpolation inside `run:`) to prevent script injection.
- Validates `version`, `allow-insecure`, and rejects newlines before writing to `GITHUB_PATH` / `GITHUB_OUTPUT`.
- Enforces HTTPS with TLS 1.2+ (`curl --proto '=https' --tlsv1.2` or `wget --https-only --secure-protocol=TLSv1_2`).

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `version` | `'latest'` | Release version to install (e.g. `3.2.0`, `v3.2.0`, or `latest`). |
| `prefix` | `''` (`$HOME/.local`) | Installation prefix; installs binary to `<prefix>/bin/isurus`. |
| `allow-insecure` | `'false'` | Allow installation if SHA-256 verification cannot be performed (not recommended). |

## Outputs

| Output | Description |
| --- | --- |
| `version` | Normalized version requested (`latest` or `vX.Y.Z`). |
| `binary-path` | Full path to the installed `isurus` binary. |
| `sha256-verified` | Whether `SHA256SUMS` verification succeeded (`true` or `false`). |

## Example Workflow

```yaml
name: Isurus Check

on:
  push:
    branches: [ main ]
  pull_request:
    branches: [ main ]

permissions:
  contents: read

concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

jobs:
  check:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
      - uses: benthica/setup-isurus@v1 # or local path ./.github/actions/setup-isurus
        id: isurus
        with:
          version: v3.2.0
      - name: Verify Isurus project
        run: |
          isurus --version
          isurus fmt --check src/main.isr
          isurus check --manifest isurus.toml
          isurus audit --manifest isurus.toml
```

## Notes & Limitations

- **Windows runners:** `install.sh` currently targets Linux and macOS (`.tar.gz`). Windows release archives (`isurus-windows-x86_64.zip`) are produced by `.github/workflows/release.yml`, so a future revision can add a `pwsh` step for `windows-latest`.
- **Self-contained vs `install.sh`:** `.github/workflows/release.yml` currently publishes `isurus-*` archives and `SHA256SUMS` (not `install.sh`). This action performs the download and verification logic directly rather than assuming `install.sh` is attached to every release tag.
- **Pinning:** For maximum supply-chain safety in production workflows, pin third-party actions (including `actions/checkout` and `setup-isurus`) to full commit SHAs.
