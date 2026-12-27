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
and dynamic `str`. The native checks require a marker emitted immediately
before entering generated machine code. Snapshot tests cover assignment,
function arguments and returns. A container write currently clones the receiver;
efficient ownership and allocation lifetime management remain promotion gates.

The full-runtime cases check C99 fallback for closures, `spawn`, pre/post
contracts, and `secret[T]`, and verify that an untrusted sink is rejected before
execution. These fallback cases are not evidence of native lowering. The parity
matrix must cover:

- scalar arithmetic, loops, recursion, `match`/`enum`,
- `vec[T]`, `map[K, V]`, dynamic `str` (`str_concat`/`str_len`/`str_eq`),
- closures (scalar + RC capture), `spawn` (`Send` args),
- `secret[T]` / `untrusted[T]` / contracts and `--ai` JSON diagnostics
  documented in `SPEC.md`.

The companion returns `75` for unsupported constructs in strict verification
mode. The CLI falls back only in `--backend auto`; explicit Cranelift reports
unavailability. The C99 toolchain remains required for hardened native builds,
native cross-compilation, and record/replay.

## Gate 4 — Cross-OS CI (Linux, macOS, Windows)

**Status: CI configured; all three runner results required.**
The `backend-parity` job requires the companion binary on Linux for PRs and
adds macOS and Windows on manual runs with `include_cross_os: true`.

## Gate 5 — Diagnostics & Spec alignment

**Status: in progress.**
Rejected constructs must produce the same `E2xx_*` code and `--ai` JSON schema
on both backends, documented in `SPEC.md`; no silent divergence or repurposed
code. `--backend auto` reports `falling back to C99` on unsupported constructs,
while explicit `--backend cranelift` exits `1` with `cranelift backend
unavailable` rather than producing divergent output.

## Gate 6 — Sanitizer + fuzz parity and performance evidence

**Status: separate C99 and JIT host-runtime jobs configured; results required.**
`bench/compiler_fuzz.py` compares `--debug` vs `--release`; Linux CI requires
ASan/UBSan and TSan on the C99 output with `--sanitizers all`. With `--cranelift`
it also compares the automatic route against C99, counting native JIT, evaluator
and C99 fallback separately. `--native-only` rejects any fallback.
`bench/backend_compare.py` records end-to-end timings and the engine used for
each sample.

The separate Rust nightly job instruments the companion and its host runtime
with ASan or TSan, then runs the native-only corpus. This does not instrument
the instructions emitted by Cranelift. JIT leak detection is disabled in that
job while the experimental runtime retains allocations until process exit;
it is not evidence of production-grade memory management.

## Promotion decision

Promotion to the default backend requires **all six gates green** on Linux,
macOS, and Windows, plus an explicit release-note entry. Until then `--backend
auto` keeps C99 as the authoritative path for production builds, and
`--hardened`, `--target`, `--record` remain C99-only.
