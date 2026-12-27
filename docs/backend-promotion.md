# Cranelift / YDIR Backend Promotion Gates

> **Status:** Experimental (Tier 3) — C99 remains the authoritative reference backend.
> This document defines the six gates required before considering Cranelift/YDIR
> as the default `main` backend. It complements [`STABILITY.md`](STABILITY.md) §1.

## Gate 1 — Live JIT lowering (`tools/isurus-cranelift/src/jit.rs`)

**Status: implemented in companion crate.**
`--run` lowers YDIR v1 to native code through `cranelift-jit` /
`cranelift-frontend`, importing runtime helpers from `src/rt.rs` for
`vec`/`map`/`str` and I/O. Unsupported constructs fall back to the YDIR
evaluator or exit `75` so core `isurus` routes to C99.

## Gate 2 — Zero root-crate dependencies

**Status: enforced.**
Root `Cargo.toml` `[dependencies]` is empty. All `cranelift-*` dependencies
live only in `tools/isurus-cranelift/Cargo.toml` (standalone companion, no
`[workspace]` added to root). `ci.yml` / build scripts must never add them to
the root crate.

## Gate 3 — Full language parity (including negative diagnostics)

**Status: in progress.**
`tests/backend_parity.rs` compares C99 vs Cranelift stdout and exit codes,
including arithmetic traps (`106`), `vec`, `map` (value-semantics snapshot),
dynamic `str`, and clean `--backend auto` fallback for closures / `spawn` /
`secret[T]`. The parity matrix must cover:

- scalar arithmetic, loops, recursion, `match`/`enum`,
- `vec[T]`, `map[K, V]`, dynamic `str` (`str_concat`/`str_len`/`str_eq`),
- closures (scalar + RC capture), `spawn` (`Send` args),
- `secret[T]` / `untrusted[T]` / contracts and `--ai` JSON diagnostics
  documented in `SPEC.md`.

Any unsupported construct MUST exit `75` (clean fallback to C99), never produce
wrong output.

## Gate 4 — Cross-OS CI (Linux, macOS, Windows)

**Status: in progress.**
The companion crate must be built on the same matrix as core `isurus`
(`ubuntu-latest`, `macos-15-intel`, `windows-latest`), and `backend_parity`
must pass on every OS with `ISURUS_CRANELIFT` set. C99 remains authoritative
until all three OSes are green with the companion binary present.

## Gate 5 — Diagnostics & Spec alignment

**Status: in progress.**
Rejected constructs must produce the same `E2xx_*` code and `--ai` JSON schema
on both backends, documented in `SPEC.md`; no silent divergence or repurposed
code. `--backend auto` reports `falling back to C99` on unsupported constructs,
while explicit `--backend cranelift` exits `1` with `cranelift backend
unavailable` rather than producing divergent output.

## Gate 6 — Sanitizer + fuzz parity and performance evidence

**Status: harness provided; CI wiring pending.**
`bench/compiler_fuzz.py` compares `--debug` vs `--release`, runs emitted C under
ASan/UBSan/TSan (`--sanitizers auto`), and checks `isurus run --backend auto`
against `--backend c99` on every generated program when `ISURUS_CRANELIFT` is
set. `bench/backend_compare.py` records C99-vs-auto wall-clock and stdout
parity. Both require a GCC/Clang host (e.g. `ubuntu-latest` with `gcc`) for
sanitizers to be active.

## Promotion decision

Promotion to the default backend requires **all six gates green** on Linux,
macOS, and Windows, plus an explicit release-note entry. Until then `--backend
auto` keeps C99 as the authoritative path for production builds, and
`--hardened`, `--target`, `--record` remain C99-only.
