# CI Cost & Speed Architecture

GitHub Actions bills runners using OS multipliers: **Linux = 1x**, **Windows = 2x**, **macOS = 10x** (rounded up to the nearest minute per job).

## Key Optimizations Applied

| Area | Before | After | Impact |
| --- | --- | --- | --- |
| Push to `main` runners | 4× macOS (40x) + 4× Windows (8x) + 3× Linux | 1–2× Linux only (`ubuntu-latest`) | **~90–95% lower billed minutes** |
| Rust compiler builds per Linux CI run | 3× `cargo build --release` (`-O3`) | 1× `cargo build` (`opt-level=1`), shared via artifact | **~3–4× faster compile**, zero duplicate builds |
| `.isr` package & C99 ASan/UBSan tests | Sequential `for` loops (1 core) | Parallel `xargs -P $(nproc)` (all 4 cores) | **~3–4× faster test execution** |
| `cross_os_parity.yml` | 6 auto-triggered jobs on push/PR | 2 consolidated jobs (`macos-14` + `windows-latest`), manual `workflow_dispatch` only | **0 automatic burn**, 3× fewer boots when run |
| `release.yml` macOS builds | 2 separate `macos-15-intel` runners | 1 single `macos-14` runner building both `arm64` & `x86_64` | **50% lower macOS release cost** |
| Non-code edits (`docs/`, `editors/`, `bench/`, `*.md`) | Triggered CI jobs | Ignored via `paths-ignore` | **0 CI minutes** |

## Running Cross-OS Checks On Demand

- **Cross-OS smoke test**: Actions → `CI` → Run workflow → check `include_cross_os`.
- **Full macOS + Windows parity (SQLite/Postgres shims, Z3, dSYM/PDB)**: Actions → `Cross-OS Parity & Debug Symbols` → Run workflow.
- **Zero-CI local verification**: Run `cargo test --locked` and `bash scripts/run_compiler_fuzz_audit.sh` locally, and include `[skip ci]` in commit/PR messages when batching verified changes.
