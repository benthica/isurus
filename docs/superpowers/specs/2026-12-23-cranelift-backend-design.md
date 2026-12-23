# Cranelift Fast Dev Backend (`tools/isurus-cranelift/`) — Design Spec

Date: 2026-12-23
Status: Proposed
Related: `ROADMAP.md`, `Cargo.toml`, `src/cc.rs`, `src/codegen_c.rs`, `src/main.rs`, `src/tester.rs`

## Outcome

A developer running `isurus run`, `isurus test`, or `isurus build` without `--release`, `--hardened`, or `--target` gets fast local compilation via an optional companion binary `tools/isurus-cranelift/` with no external C99 compiler required. Core `isurus` (`Cargo.toml` package `isurus`) remains strictly zero-dependency Pure Rust (`[dependencies]` stays empty, no `[workspace]` added). Any program or mode requiring `--hardened`, `FFI` (`extern fn` / `uses [FFI]`), or `secret[T]` automatically falls back to the C99 backend (`src/codegen_c.rs` + `src/cc.rs`) with an explicit notice.

## Architecture & Zero-Dependency Boundary

- Place the companion crate at `tools/isurus-cranelift/` with its own `Cargo.toml` and `Cargo.lock` (do not add `[workspace]` to root `Cargo.toml` or `cranelift-*` deps to root).
- Core `isurus` invokes `isurus-cranelift` out-of-process (`ISURUS_CRANELIFT` env var, sibling of `current_exe()`, or `PATH`).
- Define a small versioned **Isurus Dev IR (YDIR v1)** emitted by pure-Rust `src/codegen_ydir.rs` after parsing, type-checking, and monomorphization.
- Anything outside v1 lowering coverage exits with status `75` (`unsupported`), triggering automatic C99 fallback.

## Backend Selection & Fallback Matrix

CLI flag: `--backend <auto|cranelift|c99>` (or `ISURUS_BACKEND`; default `auto`).

| Condition | `auto` (default) | `--backend cranelift` | `--backend c99` |
| --- | --- | --- | --- |
| `--hardened` | C99 (with notice) | Error | C99 |
| `--release` | C99 | C99 (with notice) | C99 |
| `--target <triple>` (non-host) | C99 | Error | C99 |
| `FFI` (`is_extern` / `uses [FFI]`) | C99 (with notice) | Error | C99 |
| `secret[T]` or `canary[T]` | C99 (with notice) | Error | C99 |
| `isurus-cranelift` absent or YDIR mismatch | C99 (with notice) | Error | C99 |
| Unsupported IR op (exit `75`) | C99 (with notice) | Error | C99 |
| Plain dev/test build on host | **Cranelift** | **Cranelift** | C99 |

## Runtime Shim & Rollout

- `tools/isurus-cranelift/src/rt.rs` registers minimal `extern "C"` helpers (RC alloc/dec, I/O, strings, math, contract trap `exit(101)`) with `cranelift-jit` for no-`cc` `isurus run` / `isurus test`.
- Include backend identity (`cranelift` vs `c99`), `ydir_version`, and `isurus-cranelift` version in build/test cache fingerprints.
- Rollout: (1) YDIR v1 + Cranelift JIT skeleton, (2) core `--backend` dispatch & static fallback scan for `FFI`/`secret[T]`, (3) differential parity tests comparing stdout/stderr/exit codes against C99.
