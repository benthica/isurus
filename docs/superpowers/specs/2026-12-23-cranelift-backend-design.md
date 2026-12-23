# Cranelift Fast Dev Backend (`tools/yant-cranelift/`) — Design Spec

Date: 2026-12-23
Status: Proposed
Related: `ROADMAP.md`, `Cargo.toml`, `src/cc.rs`, `src/codegen_c.rs`, `src/main.rs`, `src/tester.rs`

## Outcome

A developer running `yant run`, `yant test`, or `yant build` without `--release`, `--hardened`, or `--target` gets fast local compilation via an optional companion binary `tools/yant-cranelift/` with no external C99 compiler required. Core `yant` (`Cargo.toml` package `yant-lang`) remains strictly zero-dependency Pure Rust (`[dependencies]` stays empty, no `[workspace]` added). Any program or mode requiring `--hardened`, `FFI` (`extern fn` / `uses [FFI]`), or `secret[T]` automatically falls back to the C99 backend (`src/codegen_c.rs` + `src/cc.rs`) with an explicit notice.

## Architecture & Zero-Dependency Boundary

- Place the companion crate at `tools/yant-cranelift/` with its own `Cargo.toml` and `Cargo.lock` (do not add `[workspace]` to root `Cargo.toml` or `cranelift-*` deps to root).
- Core `yant` invokes `yant-cranelift` out-of-process (`YANT_CRANELIFT` env var, sibling of `current_exe()`, or `PATH`).
- Define a small versioned **Yant Dev IR (YDIR v1)** emitted by pure-Rust `src/codegen_ydir.rs` after parsing, type-checking, and monomorphization.
- Anything outside v1 lowering coverage exits with status `75` (`unsupported`), triggering automatic C99 fallback.

## Backend Selection & Fallback Matrix

CLI flag: `--backend <auto|cranelift|c99>` (or `YANT_BACKEND`; default `auto`).

| Condition | `auto` (default) | `--backend cranelift` | `--backend c99` |
| --- | --- | --- | --- |
| `--hardened` | C99 (with notice) | Error | C99 |
| `--release` | C99 | C99 (with notice) | C99 |
| `--target <triple>` (non-host) | C99 | Error | C99 |
| `FFI` (`is_extern` / `uses [FFI]`) | C99 (with notice) | Error | C99 |
| `secret[T]` or `canary[T]` | C99 (with notice) | Error | C99 |
| `yant-cranelift` absent or YDIR mismatch | C99 (with notice) | Error | C99 |
| Unsupported IR op (exit `75`) | C99 (with notice) | Error | C99 |
| Plain dev/test build on host | **Cranelift** | **Cranelift** | C99 |

## Runtime Shim & Rollout

- `tools/yant-cranelift/src/rt.rs` registers minimal `extern "C"` helpers (RC alloc/dec, I/O, strings, math, contract trap `exit(101)`) with `cranelift-jit` for no-`cc` `yant run` / `yant test`.
- Include backend identity (`cranelift` vs `c99`), `ydir_version`, and `yant-cranelift` version in build/test cache fingerprints.
- Rollout: (1) YDIR v1 + Cranelift JIT skeleton, (2) core `--backend` dispatch & static fallback scan for `FFI`/`secret[T]`, (3) differential parity tests comparing stdout/stderr/exit codes against C99.
