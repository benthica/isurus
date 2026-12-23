# Phase D (D04): Closing the `collatz` GCC Branch vs LLVM `cmovne` Gap

- **Repo (read-only):** `/tmp/isurus_320` (unmodified)
- **Outputs:** `/tmp/phase_d_agents/d04/`
- **Patch:** `/tmp/phase_d_agents/d04/cc_opt.patch` (dry-run verified via `patch --dry-run -p1 -d /tmp/isurus_320 < /tmp/phase_d_agents/d04/cc_opt.patch`)
- **Compilers:** `gcc (Debian 12.2.0-14+deb12u1) 12.2.0`, `rustc 1.100.1 (20ddd0171 2026-11-25)` (`clang` and `zig` not installed on this host)
- **CPU:** Intel(R) Xeon(R) Platinum 8481C (2 vCPUs)
- **Workload:** Sum of Collatz stopping times for `1..=200000` (verified stdout: `22938602` on every run)
- **Protocol:** 1 warmup + 5 timed runs per variant

## Key Findings

1. **A05 patch already present in `/tmp/isurus_320/runtime/isurus_rt.h`**
   - Lines 252–328 already define `ISURUS_UNLIKELY(x)` and `ISURUS_COLD_NORETURN` and apply them to `isurus_arith_fail` and `isurus_i64_{add,sub,mul,div,mod,neg}`.
   - Baseline gap measured in this session: `c99_if -O2` **43.262 ms** vs `rust_baseline` **31.997 ms** (**11.265 ms**, **1.35x**).

2. **Why ternary C99 fails on GCC 12.2 (confirmed by `objdump`)**
   - `rust_baseline` (`rustc -O`) emits a branchless inner loop with `cmovne`:
     `lea (%rsi,%rsi,2),%r8; inc %r8; shr %rsi; test $0x1,%dil; cmovne %r8,%rsi`.
   - Both `c99_if` and `c99_ternary` (`n = (n & 1) ? odd : even;`), as well as `c99_ternary_expect50` (`__builtin_expect_with_probability((n & 1) != 0, 0, 0.5)`), **still emit conditional branches** (`test $0x1,%al; jne`) under GCC 12.2 `-O2` and `-O3`.

3. **Pure portable C99 bitmask-AND closes most of the gap on GCC 12.2**
   - `int64_t mask = -(n & 1); n = (even & ~mask) | (odd & mask);` (`c99_bitmask_and`) compiles to **zero inner-loop conditional branches** on GCC 12.2 (`and`, `sar`, `lea -0x1(%rdx),%rdi`, `neg %rdx`, `and`, `and`, `or`):
     - `-O2`: **36.062 ms** median (**1.13x** vs Rust; saves **7.200 ms** vs `c99_if -O2`)
     - `-O3`: **34.635 ms** median (**1.08x** vs Rust; saves **8.912 ms** vs `c99_if -O3`)
   - Note: `c99_bitmask_xor` (**41.335 ms** `-O2`) and `c99_bitmask_arith` (**56.935 ms** `-O2`) are slower due to longer serial dependency chains / `imul`.
   - With checked overflow exit-106 semantics (`c99_checked_bitmask`), median drops from `isurus_after_hints -O2` **51.076 ms** (**1.60x**) to **48.006 ms** (**1.50x**, **-3.070 ms**).

4. **x86_64 inline `cmovne` matches Rust exactly**
   - `c99_cmov_asm` emits `testq $1, %rax; cmovneq %rsi, %rdx` and achieves **32.105 ms** (`-O2 -march=native`, **1.00x**) / **33.025 ms** (`-O2`, **1.03x**) / **32.619 ms** (`-O3`, **1.02x**).
   - With checked overflow (`c99_checked_cmov_asm`): **44.149 ms** (`-O2`, **1.38x**) / **43.092 ms** (`-O2 -march=native`, **1.35x**), closing **6.927–7.984 ms** vs `isurus_after_hints -O2`.

5. **`-O2` vs `-O3` and `-march=native` note**
   - `-O3` helped `c99_bitmask_and` (**36.062 -> 34.635 ms** median, though with one 80.674 ms outlier), was neutral/slightly slower on `c99_if` and `c99_ternary`, and **regressed** `isurus_after_hints` (**51.076 -> 55.814 ms**; inner loop instructions were identical apart from alignment).
   - `-march=native` yielded modest gains (~0.1–1.4 ms) and breaks binary portability across CPUs; do **not** enable by default in `src/cc.rs`. Users can opt in via `ISURUS_CC_FLAGS="-march=native"` (already supported at `src/cc.rs:632`).

## Benchmark Results (`N=200000`, 1 warmup + 5 timed runs, stdout=`22938602`)

| Variant | Flags | Min (ms) | Median (ms) | Mean (ms) | Max (ms) | Ratio vs Rust | `cmov` | `jcc` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `rust_baseline` | `rustc -O` | 31.662 | 31.997 | 31.990 | 32.272 | 1.00x | 1 (inlined) | 2 |
| `c99_if` | `-std=c99 -O2` | 42.217 | 43.262 | 44.553 | 51.112 | 1.35x | 0 | 3 |
| `c99_if` | `-std=c99 -O3` | 42.424 | 43.547 | 43.622 | 45.294 | 1.36x | 0 | 3 |
| `c99_if` | `-std=c99 -O2 -march=native` | 42.016 | 42.344 | 42.372 | 42.769 | 1.32x | 0 | 3 |
| `c99_if` | `-std=c99 -O3 -march=native` | 41.548 | 41.853 | 42.389 | 43.725 | 1.31x | 0 | 3 |
| `c99_ternary` | `-std=c99 -O2` | 42.118 | 42.556 | 42.433 | 42.695 | 1.33x | 0 | 3 |
| `c99_ternary` | `-std=c99 -O3` | 42.067 | 43.582 | 45.175 | 48.435 | 1.36x | 0 | 3 |
| `c99_ternary` | `-std=c99 -O2 -march=native` | 40.706 | 41.408 | 41.515 | 42.355 | 1.29x | 0 | 3 |
| `c99_ternary` | `-std=c99 -O3 -march=native` | 41.183 | 41.251 | 41.413 | 41.758 | 1.29x | 0 | 3 |
| `c99_ternary_expect50` | `-std=c99 -O2` | 42.015 | 43.248 | 43.010 | 43.716 | 1.35x | 0 | 3 |
| `c99_ternary_expect50` | `-std=c99 -O3` | 42.860 | 43.745 | 43.684 | 44.234 | 1.37x | 0 | 3 |
| `c99_bitmask_and` | `-std=c99 -O2` | 35.423 | 36.062 | 36.143 | 36.878 | 1.13x | 0 | 2 |
| `c99_bitmask_and` | `-std=c99 -O3` | 34.026 | 34.635 | 43.932 | 80.674 | 1.08x | 0 | 2 |
| `c99_bitmask_and` | `-std=c99 -O2 -march=native` | 35.157 | 35.941 | 35.856 | 36.223 | 1.12x | 0 | 2 |
| `c99_bitmask_and` | `-std=c99 -O3 -march=native` | 34.946 | 35.085 | 35.170 | 35.572 | 1.10x | 0 | 2 |
| `c99_bitmask_xor` | `-std=c99 -O2` | 40.956 | 41.335 | 41.413 | 41.857 | 1.29x | 0 | 2 |
| `c99_bitmask_xor` | `-std=c99 -O3` | 42.520 | 42.882 | 43.407 | 45.335 | 1.34x | 0 | 2 |
| `c99_bitmask_xor` | `-std=c99 -O2 -march=native` | 41.965 | 42.505 | 42.596 | 43.202 | 1.33x | 0 | 2 |
| `c99_bitmask_xor` | `-std=c99 -O3 -march=native` | 41.484 | 41.611 | 41.685 | 42.070 | 1.30x | 0 | 2 |
| `c99_bitmask_arith` | `-std=c99 -O2` | 54.961 | 56.935 | 63.057 | 88.229 | 1.78x | 0 | 2 |
| `c99_bitmask_arith` | `-std=c99 -O3` | 55.231 | 56.381 | 56.191 | 57.000 | 1.76x | 0 | 2 |
| `c99_bitmask_volatile_mask` | `-std=c99 -O2` | 41.757 | 42.191 | 42.185 | 42.455 | 1.32x | 0 | 2 |
| `c99_bitmask_volatile_mask` | `-std=c99 -O3` | 40.404 | 41.796 | 41.421 | 42.100 | 1.31x | 0 | 2 |
| `c99_cmov_asm` | `-std=c99 -O2` | 32.679 | 33.025 | 33.099 | 33.642 | 1.03x | 1 | 2 |
| `c99_cmov_asm` | `-std=c99 -O3` | 31.093 | 32.619 | 32.874 | 35.744 | 1.02x | 1 | 2 |
| `c99_cmov_asm` | `-std=c99 -O2 -march=native` | 31.286 | 32.105 | 32.201 | 33.446 | 1.00x | 1 | 2 |
| `c99_cmov_asm` | `-std=c99 -O3 -march=native` | 32.292 | 33.208 | 33.112 | 33.628 | 1.04x | 1 | 2 |
| `c99_checked_bitmask` | `-std=c99 -O2` | 47.749 | 48.006 | 48.249 | 49.145 | 1.50x | 0 | 4 |
| `c99_checked_bitmask` | `-std=c99 -O3` | 47.569 | 49.895 | 52.027 | 62.600 | 1.56x | 0 | 4 |
| `c99_checked_bitmask` | `-std=c99 -O2 -march=native` | 47.977 | 48.141 | 48.124 | 48.280 | 1.50x | 0 | 4 |
| `c99_checked_bitmask` | `-std=c99 -O3 -march=native` | 46.710 | 47.071 | 47.095 | 47.611 | 1.47x | 0 | 4 |
| `c99_checked_cmov_asm` | `-std=c99 -O2` | 43.533 | 44.149 | 44.989 | 48.391 | 1.38x | 1 | 4 |
| `c99_checked_cmov_asm` | `-std=c99 -O3` | 43.277 | 44.478 | 45.163 | 47.068 | 1.39x | 1 | 4 |
| `c99_checked_cmov_asm` | `-std=c99 -O2 -march=native` | 42.208 | 43.092 | 43.178 | 44.063 | 1.35x | 1 | 4 |
| `c99_checked_cmov_asm` | `-std=c99 -O3 -march=native` | 42.718 | 43.346 | 43.280 | 43.568 | 1.35x | 1 | 4 |
| `isurus_after_hints` | `-std=c99 -O2` | 49.761 | 51.076 | 50.827 | 51.143 | 1.60x | 0 | 0* |
| `isurus_after_hints` | `-std=c99 -O3` | 55.594 | 55.814 | 56.781 | 60.576 | 1.74x | 0 | 0* |
| `isurus_after_hints` | `-std=c99 -O2 -march=native` | 49.347 | 49.778 | 49.737 | 50.155 | 1.56x | 0 | 0* |
| `isurus_after_hints` | `-std=c99 -O3 -march=native` | 57.080 | 57.519 | 58.287 | 61.751 | 1.80x | 0 | 0* |

*Note: Automated `jcc` regex matched 0 on `isurus_after_hints` due to symbol line parsing, but manual `objdump -d` confirmed `test $0x1,%dil; je` branch plus `jo` overflow jumps in `isurus_fn_collatz_steps`.*

## Recommended Minimal Patch (`cc_opt.patch`)

- In `src/cc.rs` (`detect_compiler`, line 544), change non-Windows candidate order from `["cc", "clang", "gcc", "zig", "tcc"]` to `["clang", "cc", "gcc", "zig", "tcc"]`, matching Windows so LLVM/Clang (which emits `cmovne`) is preferred whenever installed without hurting portability or changing GCC-only hosts.
- Verified cleanly with `patch --dry-run -p1 -d /tmp/isurus_320 < /tmp/phase_d_agents/d04/cc_opt.patch` (`checking file src/cc.rs`).
- **Not changed in `cc.rs`:** default optimization level stays `-O2` (since `-O3` regressed `isurus_after_hints` from 51.076 ms to 55.814 ms) and `-march=native` remains opt-in via `ISURUS_CC_FLAGS`.

## Follow-Up Codegen Option (if GCC parity is desired without Clang)

For unpredictable parity/simple scalar `if/else` updates on GCC, emitting the portable bitmask-AND select (`mask = -(cond); r = (a & ~mask) | (b & mask)`) in `codegen_c.rs` (or an x86_64 `cmovne` helper in `isurus_rt.h`) recovers **7.2–8.9 ms** (unchecked) and **3.1–8.0 ms** (checked) on GCC 12.2.
