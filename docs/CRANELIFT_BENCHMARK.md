# Cranelift vs C99 Parity & Latency Benchmark

This document records the measured parity and end-to-end compile+run latency
between the default C99 backend (`--backend c99`) and the standalone
`yant-cranelift` dev companion (`--backend cranelift`).

> **Implementation note:** `tools/yant-cranelift` currently executes YDIR v1
> JSON via its bounded direct scalar evaluator (`tools/yant-cranelift/src/exec.rs`)
> so it stays buildable offline with zero `cranelift-*` dependencies enabled.
> The `cranelift-*` JIT crates remain commented out in
> `tools/yant-cranelift/Cargo.toml`.

## Environment

- **Date:** 2026-12-23
- **OS / Arch:** Linux 6.12.105+ (`x86_64`)
- **Binaries:**
  - `yant`: `target/release/yant` (`cargo build --release`)
  - `yant-cranelift`: `tools/yant-cranelift/target/release/yant-cranelift` (`cargo build --release --manifest-path tools/yant-cranelift/Cargo.toml --offline`)
- **Method:** 1 warmup run + 5 timed iterations per program via `bench/backend_parity_bench.py`; reported values are medians (ms). Output binaries are removed before each `yant build --no-cache` timing call to measure uncached C99 compile latency.

## Parity & Latency Results

| Program | Exit | Parity | C99 Compile (ms) | C99 Run (ms) | C99 E2E (ms) | Cranelift E2E (ms) | E2E Speedup (C99/CL) |
|---|---:|---|---:|---:|---:|---:|---:|
| `hello_print` | `0` | PASS | 80.84 | 0.89 | 80.08 | 2.36 | **33.87x** |
| `arith_prec` | `0` | PASS | 92.07 | 0.85 | 95.76 | 2.52 | **38.05x** |
| `loop_sum_1k` | `0` | PASS | 92.66 | 0.84 | 93.53 | 2.67 | **35.05x** |
| `fib_15` | `0` | PASS | 92.72 | 0.83 | 95.31 | 2.85 | **33.44x** |
| `fib_22` | `0` | PASS | 90.16 | 0.93 | 89.44 | 19.83 | **4.51x** |
| `trap_div0` | `106` | PASS | 85.11 | 0.77 | 88.02 | 2.29 | **38.39x** |
| `trap_overflow` | `106` | PASS | 83.89 | 0.78 | 85.86 | 2.29 | **37.47x** |

### Takeaways

- **Exact parity:** 7/7 representative programs match stdout and exit codes identically between C99 and `yant-cranelift`, including runtime division-by-zero (`106`) and signed `i64` overflow (`106`).
- **Dev-loop latency:** By skipping C99 codegen + external `cc` invocation (~81–93 ms), `yant-cranelift` delivers **33.44x–38.39x** faster end-to-end latency on small scalar programs, loops, and trap checks.
- **Compute-bound crossover:** On recursive `fib(22)` (57,313 calls), the current YDIR v1 direct evaluator spends ~19.83 ms executing vs ~0.93 ms native C99 runtime, reducing the end-to-end speedup to **4.51x**. Enabling live `cranelift-jit` lowering will close the steady-state execution gap while keeping low startup latency.

## Observed Fallback Cases

| Case | `--backend auto` Exit | `--backend cranelift` Exit | Fallback Reason |
|---|---:|---:|---|
| `struct_type` | `0` | `1` | `yant: error: cranelift backend unavailable: unsupported in YDIR v1: struct declarations` |
| `extern_ffi` | `1` | `1` | `yant: error: cranelift backend unavailable: extern fn 'abs'` |
| `secret_type` | `0` | `1` | `yant: error: cranelift backend unavailable: fn 'check' param 'k' uses secret[T]` |
| `unsupported_builtin` | `0` | `1` | `yant-cranelift: fallback to C99: unsupported call/builtin 'f64_to_i64' yant: error: cranelift backend unavailable: yant-cranelift returned exit 75 (unsupported construct)` |

Notes:
- Static scanner (`src/codegen_ydir.rs::needs_c99_fallback`) rejects `extern fn`, `uses [FFI]`, `secret[T]`, and `canary[T]` before spawning `yant-cranelift`.
- Unsupported YDIR v1 declarations (e.g., `struct`) are rejected by `emit_ydir_json` before spawning.
- Unsupported calls/builtins (e.g., `f64_to_i64`) cause `yant-cranelift` to exit `75` (`UNSUPPORTED_EXIT_CODE`), signaling `--backend auto` to fall back to C99.
- On `extern_ffi`, `--backend auto` fell back from Cranelift as expected; C99 exited `1` independently because the minimal snippet declared `extern fn abs` without linking/matching a C99 header prototype.

## Reproducing

```sh
cargo build --release
cargo build --release --manifest-path tools/yant-cranelift/Cargo.toml --offline
cargo test --test backend_parity --release
python3 bench/backend_parity_bench.py 5
```
