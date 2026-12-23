# Release Checklist — `yant` v2.8.0

## Pre-Release Verification
- Confirm `Cargo.toml` version is bumped to `2.8.0` and `Cargo.lock` matches.
- Verify `packaging/winget/` manifest and expected `yant --version` string match `2.8.0` (currently `2.7.0` in `.github/workflows/winget.yml`).
- Ensure `ci.yml` passes across all matrix legs (`ubuntu-latest`, `macos-latest`, `windows-latest`) and `asan-lsan` with `fail-fast: false`.
- Note on macOS runner availability:
  - `macos-latest` (ARM64, `15 min` timeout) — fallback to `macos-14` if runner queues stall or image availability shifts.
  - `macos-15-intel` (x86_64, `15 min` timeout) — if retired or heavily queued, fallback to cross-compiling `x86_64-apple-darwin` from an ARM64 macOS runner.

## Lockstep Release Sequence
1. **Merge `#111`**: Confirm all CI checks are green on `#111` and merge to `main`.
2. **Tag & release `v2.8.0`**:
   - Create and push annotated tag `v2.8.0` on the merged `main` commit.
   - Wait for `Release Binaries` (`.github/workflows/release.yml`) to build all 5 binary targets + VS Code `.vsix`, verify `SHA256SUMS`, and create the draft GitHub release.
   - Inspect artifacts and publish the `v2.8.0` release.
   - Run `Publish yant-lang` (`.github/workflows/crates.yml`) via `workflow_dispatch` on ref `refs/tags/v2.8.0` once ready to publish to crates.io.
3. **Re-run `sonar#7`**: Trigger a fresh CI run on `sonar#7` against the published `v2.8.0` release artifacts/tag.
4. **Update & merge `homebrew-tap#1`**: Bump the formula version and SHA256 checksums from `v2.8.0`'s `SHA256SUMS`, verify `brew audit` / install, and merge `homebrew-tap#1`.
5. **Update `registry`**: Publish/update the `v2.8.0` entry in `registry` referencing the released artifacts and checksums.

## Post-Release Sanity Checks
- Verify release binary assets (5 archives + `.vsix` + `SHA256SUMS`) download cleanly and pass `sha256sum --check`.
- Confirm `crates.io` (`yant-lang` 2.8.0), VS Code Marketplace / OpenVSX (if `VSCE_PAT` / `OVSX_PAT` configured), Homebrew tap, and registry all report `2.8.0`.
