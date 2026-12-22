# ENGINE.md — Yant Ecosystem Lockstep Development Guide

This document defines the cross-repository engineering rule for the **`yantna`** organization so compiler/language changes in `yant` and all downstream repositories evolve **together in lockstep** instead of drifting apart.

## Core Rule: Always Develop & Propagate Together

Whenever a language feature, capability, builtin, manifest field, CLI flag, or breaking change lands in `yantna/yant`:

1. **Check every downstream repository immediately** — do not leave downstream repos broken against `yant` `main`.
2. **Split work across parallel agents (one agent/branch per repo)** so updates, checks, and incremental improvements move forward together.
3. **Follow the same PR discipline on every repo**: feature branch → local verification (`yant check`, `yant test`, `yant prove` / ASan when relevant) → PR → CI green → squash-merge → delete branch. Never push directly to `main`.

## `yantna` Ecosystem Matrix (10 Repos)

| Repository | Role | Lockstep Check on `yant` Change |
| :--- | :--- | :--- |
| `yantna/yant` | Core Pure Rust compiler, ISO C99 runtime, CLI, LSP, MCP, `packages/` | `cargo test`, ASan/UBSan/LSan (`-Wall -Wextra -Werror`), 4-OS CI |
| `yantna/kala` | Signed time/duration/cron package | `yant check --manifest yant.toml`, `yant test`, `yant prove` |
| `yantna/sonar` | Post-Quantum + Honey acoustic dialect & Rosetta CLI | `yant check --manifest yant.toml`, `yant check src/translate.yant`, `yant test`, `yant prove` |
| `yantna/seabox` | Autonomous ML ecosystem daemon, Live Aquarium & Sonar Mesh | `yant check --manifest yant.toml`, `--leak-check`, sync `kala`/`sonar` deps |
| `yantna/registry` | Canonical ML-DSA-65 signed package index | Re-publish/update version records when `kala`/`sonar` change API or entry |
| `yantna/showcase` | Ecosystem demos and example apps | Re-run showcase checks against latest `yant` |
| `yantna/setup-yant` | GitHub Action & installers (`install.sh`, `install.ps1`) | Update version/checksums on `yant` release |
| `yantna/homebrew-tap` | Homebrew formula | Update formula on `yant` release |
| `yantna/scoop-bucket` | Scoop manifest | Update manifest on `yant` release |
| `yantna/.github` | Org profile & shared community metadata | Keep ecosystem matrix and links in sync |

## Propagation Checklist (Per Compiler Change)

- [ ] **Capability / signature change** (e.g. PR #103 moving `cli_flag` from `Env` to `CLI`): grep all downstream repos for affected builtins (`cli_flag`, `args_get`, `env_get`, etc.) and open companion PRs immediately (e.g. `yantna/sonar#6`).
- [ ] **Package / manifest change**: verify `entry` (`lib.yant` vs `src/main.yant`), `yant.lock`, and `yantna/registry` records match.
- [ ] **New language/runtime primitive** (e.g. `str_split`/`str_join`, `tcp_connect_timeout`, `packages/micro_mind/`): identify downstream repos that can adopt it to simplify code or remove workarounds, and queue follow-up PRs in parallel.
- [ ] **Regression guard**: never squash-merge overlapping PRs without rebasing cleanly on `main` first (check EOF of `tests/integration.rs`).
