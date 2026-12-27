# Cranelift / YDIR Backend Promotion Gates

> **Status:** Experimental (Tier 3) — C99 remains the authoritative reference backend.
> This document tracks the six gates required before considering Cranelift/YDIR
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

**Status: core matrix green (14/14 on Windows); remaining: wider negative/taint corpus.**
`tests/backend_parity.rs` compares C99 vs Cranelift stdout and exit codes,
including arithmetic traps (`106`), `vec`, `map` (value-semantics snapshot),
dynamic `str`, `--ai` JSON diagnostics, and clean `--backend auto` fallback for
closures / `spawn` / `secret[T]`. The parity matrix must still cover:
- scalar arithmetic, loops, recursion, `match`/`enum` (present),
- `vec[T]`, `map[K, V]`, dynamic `str` (`str_concat`/`str_len`/`str_eq`),
- closures (scalar + RC capture), `spawn` (`Send` args),
- `secret[T]` / `untrusted[T]` / contracts and `--ai` JSON diagnostics
  documented in `SPEC.md`.

Any unsupported construct MUST exit `75` (clean fallback to C99), never produce
wrong output.

## Gate 4 — Cross-OS CI (Linux, macOS, Windows)

**Status: wired in CI; awaiting full 3-OS matrix run.**
The companion crate is built in CI on the same matrix as core `isurus`
(`ubuntu-latest`, `macos-15-intel`, `windows-latest`) and `backend_parity`
runs on every OS with `ISURUS_CRANELIFT` set. C99 remains authoritative until
all three OSes are green with the companion binary present.

## Gate 5 — Diagnostics & Spec alignment

**Status: documented + tested.**
`SPEC.md` defines backend selection and `--ai` diagnostic parity: front-end
checks emit identical `E2xx_*` / `--ai` JSON regardless of backend,
`--backend auto` reports `falling back to C99` on unsupported constructs, and
explicit `--backend cranelift` exits `1` with `cranelift backend unavailable`.
`tests/backend_parity.rs::parity_ai_diagnostic_schema_matches` verifies `E202_TYPE_MISMATCH` and the `code` field.

## Gate 6 — Sanitizer + fuzz parity and performance evidence

**Status: wired; ASan/UBSan/TSan requires GCC host (ubuntu-latest CI).**
`bench/compiler_fuzz.py` compares `--debug` vs `--release`, runs emitted C under
ASan/UBSan/TSan (`--sanitizers auto`), and now runs `isurus run --backend auto`
vs `--backend c99` on every generated program (`ISURUS_CRANELIFT`).
`bench/backend_compare.py` records C99-vs-auto wall-clock and stdout parity
(Windows local: 5/5 match, auto 3–35× faster end-to-end including C compile
time; JSON in `bench/out/backend_compare.json`). CI executes both on
`ubuntu-latest` with `gcc` so sanitizers are active.

## Promotion decision

Gates 1, 2, 5 are satisfied; gates 3, 4, 6 are implemented and green locally on
Windows but await the full Linux/macOS/Windows CI matrix (including GCC
ASan/UBSan/TSan) plus a wider taint/contract corpus. **C99 remains the
authoritative reference backend** — do not promote to default yet. `--backend
auto` currently uses the Cranelift companion for supported YDIR programs and
falls back to C99 otherwise; `--hardened`, `--target`, `--record` remain
C99-only (`src/main.rs:3631-3637`).
