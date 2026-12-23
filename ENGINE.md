# ENGINE.md — Isurus Ecosystem Lockstep Development Guide

This document defines the cross-repository engineering rule for the **`__ORG_ISURUSNA__`** organization so compiler/language changes in `isurus` and all downstream repositories evolve **together in lockstep** instead of drifting apart.

## Core Rule: Always Develop & Propagate Together

Whenever a language feature, capability, builtin, manifest field, CLI flag, or breaking change lands in `__ORG_ISURUSNA__/isurus`:

1. **Check every downstream repository immediately** — do not leave downstream repos broken against `isurus` `main`.
2. **Split work across parallel agents (one agent/branch per repo)** so updates, checks, and incremental improvements move forward together.
3. **Follow the same PR discipline on every repo**: feature branch → local verification (`isurus check`, `isurus test`, `isurus prove` / ASan when relevant) → PR → CI green → squash-merge → delete branch. Never push directly to `main`.

## `__ORG_ISURUSNA__` Ecosystem Matrix (10 Repos)

| Repository | Role | Lockstep Check on `isurus` Change |
| :--- | :--- | :--- |
| `__ORG_ISURUSNA__/isurus` | Core Pure Rust compiler, ISO C99 runtime, CLI, LSP, MCP, `packages/` | `cargo test`, ASan/UBSan/LSan (`-Wall -Wextra -Werror`), 4-OS CI |
| `__ORG_ISURUSNA__/shoal` | Signed time/duration/cron package | `isurus check --manifest isurus.toml`, `isurus test`, `isurus prove` |
| `__ORG_ISURUSNA__/sonar` | Post-Quantum + Honey acoustic dialect & Rosetta CLI | `isurus check --manifest isurus.toml`, `isurus check src/translate.isr`, `isurus test`, `isurus prove` |
| `__ORG_ISURUSNA__/seabox` | Autonomous ML ecosystem daemon, Live Aquarium & Sonar Mesh | `isurus check --manifest isurus.toml`, `--leak-check`, sync `shoal`/`sonar` deps |
| `__ORG_ISURUSNA__/registry` | Canonical ML-DSA-65 signed package index | Re-publish/update version records when `shoal`/`sonar` change API or entry |
| `__ORG_ISURUSNA__/showcase` | Ecosystem demos and example apps | Re-run showcase checks against latest `isurus` |
| `__ORG_ISURUSNA__/setup-isurus` | GitHub Action & installers (`install.sh`, `install.ps1`) | Update version/checksums on `isurus` release |
| `__ORG_ISURUSNA__/homebrew-tap` | Homebrew formula | Update formula on `isurus` release |
| `__ORG_ISURUSNA__/scoop-bucket` | Scoop manifest | Update manifest on `isurus` release |
| `__ORG_ISURUSNA__/.github` | Org profile & shared community metadata | Keep ecosystem matrix and links in sync |

## Propagation Checklist (Per Compiler Change)

- [ ] **Capability / signature change** (e.g. PR #103 moving `cli_flag` from `Env` to `CLI`): grep all downstream repos for affected builtins (`cli_flag`, `args_get`, `env_get`, etc.) and open companion PRs immediately (e.g. `__ORG_ISURUSNA__/sonar#6`).
- [ ] **Package / manifest change**: verify `entry` (`lib.isr` vs `src/main.isr`), `isurus.lock`, and `__ORG_ISURUSNA__/registry` records match.
- [ ] **New language/runtime primitive** (e.g. `str_split`/`str_join`, `tcp_connect_timeout`, `packages/micro_mind/`): identify downstream repos that can adopt it to simplify code or remove workarounds, and queue follow-up PRs in parallel.
- [ ] **Regression guard**: never squash-merge overlapping PRs without rebasing cleanly on `main` first (check EOF of `tests/integration.rs`).
