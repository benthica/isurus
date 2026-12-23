# Cranelift vs C99 Parity & Latency Benchmark

This document records the measured parity and end-to-end compile+run latency
between the default C99 backend (`--backend c99`) and the standalone
`isurus-cranelift` dev companion (`--backend cranelift` / `--jit`).

> **Implementation note:** `tools/isurus-cranelift` now compiles YDIR v1/v2 JSON
> to **real native machine code** via `cranelift-jit` / `cranelift-frontend` /
> `cranelift-module` / `cranelift-native` (`0.116.1`) in
> `tools/isurus-cranelift/src/jit.rs`, with checked `i64` arithmetic/overflow
> traps, native `struct` field loads/stores, `enum`/`match`/`opt`/`res`/`?`
> tag+payload dispatch, and JIT-imported `extern "C"` helpers in `rt.rs` for
> `vec`/`map`/`str`/I/O/assertions. The bounded evaluator (`src/exec.rs`) is
> retained as a fallback for unsupported builtins (`--eval` forces it for
> head-to-head comparison).

## Environment

- **Date:** 2026-12-23
- **OS / Arch:** Linux 6.12.105+ (`x86_64`)
- **Binaries:**
  - `isurus`: `target/release/isurus` (`cargo build --release`)
  - `isurus-cranelift`: `tools/isurus-cranelift/target/release/isurus-cranelift` (`cargo build --release --manifest-path tools/isurus-cranelift/Cargo.toml --offline`)
- **Method:** 1 warmup run + 5 timed iterations per program via `bench/backend_parity_bench.py`; reported values are medians (ms). Output binaries are removed before each `isurus build --no-cache` timing call to measure uncached C99 compile latency.

## Parity & Latency Results (Real Cranelift Native JIT)

| Program | Exit | Parity | C99 Compile (ms) | C99 Run (ms) | C99 E2E (ms) | Cranelift JIT E2E (ms) | E2E Speedup (C99/CL) |
|---|---:|---|---:|---:|---:|---:|---:|
| `hello_print` | `0` | PASS | 120.52 | 0.82 | 91.85 | 5.04 | **18.23x** |
| `arith_prec` | `0` | PASS | 177.83 | 1.48 | 206.26 | 7.54 | **27.36x** |
| `loop_sum_1k` | `0` | PASS | 186.65 | 1.84 | 198.43 | 6.37 | **31.15x** |
| `fib_15` | `0` | PASS | 186.49 | 1.55 | 192.79 | 5.99 | **32.20x** |
| `fib_22` | `0` | PASS | 202.19 | 0.94 | 185.06 | 6.88 | **26.91x** |
| `trap_div0` | `106` | PASS | 179.09 | 0.93 | 179.71 | 4.69 | **38.29x** |
| `trap_overflow` | `106` | PASS | 172.15 | 0.93 | 166.67 | 6.43 | **25.90x** |

### Head-to-Head `fib_22`: Native JIT vs Direct Evaluator

Measured directly on `isurus-cranelift --run <fib22.ydir.json>` (1 warmup + 7 iterations, median):

| Mode | Compile + Run Median (ms) | Speedup vs Evaluator |
|---|---:|---:|
| Direct Evaluator (`--eval`) | 22.81 | 1.00x |
| **Cranelift Native JIT (default)** | **1.37** | **16.67x** |

### Takeaways

- **Exact parity:** 7/7 representative programs match stdout and exit codes identically between C99 and `isurus-cranelift`, including runtime division-by-zero (`106`) and signed `i64` overflow (`106`).
- **Compute-bound gap closed:** On recursive `fib(22)` (57,313 calls), native Cranelift JIT drops standalone compile+run time from **22.81 ms** (evaluator) to **1.37 ms** (**16.67x** faster), and improves full `isurus` E2E speedup vs uncached C99 from **4.51x** (evaluator era) to **26.91x**.
- **Expanded YDIR v2 coverage:** `struct_type` and `f64_to_i64` (previously fallback cases) now compile and execute directly in native Cranelift JIT with exit code `0`.

## Observed Fallback Cases

| Case | `--backend auto` Exit | `--backend cranelift` Exit | Fallback Reason |
|---|---:|---:|---|
| `struct_type` | `0` | `0` | *(compiled via native Cranelift JIT)* |
| `extern_ffi` | `1` | `1` | `isurus: error: cranelift backend unavailable: extern fn 'abs'` |
| `secret_type` | `0` | `1` | `isurus: error: cranelift backend unavailable: fn 'check' param 'k' uses secret[T]` |
| `unsupported_builtin` | `0` | `0` | *(compiled via native Cranelift JIT)* |

Notes:
- Static scanner (`src/codegen_ydir.rs::needs_c99_fallback`) rejects `extern fn`, `uses [FFI]`, `secret[T]`, and `canary[T]` before spawning `isurus-cranelift`.
- Unsupported calls/ops outside JIT lowering fall back cleanly to `exec.rs` or exit `75` (`UNSUPPORTED_EXIT_CODE`) signaling `--backend auto` to fall back to C99.
- On `extern_ffi`, `--backend auto` fell back from Cranelift as expected; C99 exited `1` independently because the minimal snippet declared `extern fn abs` without linking/matching a C99 header prototype.

## Reproducing

```sh
cargo build --release
cargo build --release --manifest-path tools/isurus-cranelift/Cargo.toml --offline
cargo test --test backend_parity --release
python3 bench/backend_parity_bench.py 5
```
