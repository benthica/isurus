# Phase E (E04): Portable Branchless `isurus_i64_select` Evaluation

- **Repo (read-only):** `/tmp/isurus_320` (unmodified)
- **Outputs:** `/tmp/phase_e_agents/e04/`
- **Patch:** `/tmp/phase_e_agents/e04/i64_select.patch` (dry-run verified: `patch --dry-run -p1 -d /tmp/isurus_320 < /tmp/phase_e_agents/e04/i64_select.patch` -> `checking file runtime/isurus_rt.h`)
- **Compiler:** `gcc (Debian 12.2.0-14+deb12u1) 12.2.0`, flags `-std=c99 -O2 -Wall -Wextra` (zero warnings; edge-case test also clean under `-Wpedantic`)
- **Workload:** Sum of Collatz stopping times for `1..=200000` (verified stdout: `22938602` on every run)
- **Protocol:** 1 warmup + 5 timed runs per variant (`checked_select_xor`: 1 warmup + 5 timed runs in follow-up script)

## Recommended Helper (`runtime/isurus_rt.h`)

```c
/* Portable branchless i64 select: returns `a` if `cond` is true, else `b`. */
static inline int64_t isurus_i64_select(bool cond, int64_t a, int64_t b) {
    uint64_t mask = (uint64_t)0 - (uint64_t)(cond != 0);
    return (int64_t)((uint64_t)b ^ (((uint64_t)a ^ (uint64_t)b) & mask));
}
```

Why the **XOR-mask** variant beats both the AND/OR-mask and inline-asm variants:
1. **GCC 12.2 `-O2` lowers it directly to `cmov` (`cmove` / `cmovne`)** with **zero** inline assembly or compiler extensions — unlike AND/OR-mask (`cmov=0`, 7 bitwise ops) and unlike C99 `if` / ternary (`cmov=0`, conditional jump `je`/`jne`).
2. **Matches/beats x86_64 inline `cmovne` asm** on both unchecked (`31.095 ms` vs `31.340 ms`) and checked (`45.714 ms` vs `46.168 ms`) benchmarks, while remaining 100% portable C99 (no arch `#ifdef`).
3. **Undefined-behavior-free unsigned masking**: uses `uint64_t` negation `(uint64_t)0 - (uint64_t)(cond != 0)`, matching the existing wrapping-arithmetic cast style in `runtime/isurus_rt.h:331-345`.

## Benchmark Results (`N=200000`, GCC 12.2 `-std=c99 -O2`, stdout=`22938602`)

| Variant | Min (ms) | Median (ms) | Mean (ms) | Max (ms) | `cmov` | `jcc` | Inner Select Instruction(s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `d04_rust_baseline` (`rustc -O`, ref) | 31.916 | 32.147 | 32.166 | 32.361 | 1* | 2* | `cmovne` (per D04 report) |
| `c99_if` (unchecked) | 40.212 | 40.506 | 41.031 | 43.028 | 0 | 4 | `test $0x1,%dil; je/jne` |
| `c99_select_portable` (AND/OR mask) | 37.559 | 37.814 | 38.132 | 39.758 | 0 | 2 | `sub/neg/and/and/or` (no branch) |
| `c99_select_xor` (XOR mask, **patched**) | 30.309 | **31.095** | 31.091 | 32.187 | **1** | **2** | `cmove %rcx,%rdx` |
| `c99_select_asm` (x86_64 inline asm) | 30.918 | 31.340 | 31.251 | 31.476 | 1 | 2 | `test %dl,%dl; cmovne %rcx,%rdi` |
| `d04_isurus_after_hints` (checked, ref) | 51.293 | 53.773 | 58.037 | 67.458 | 0* | — | `test $0x1,%dil; je` + `jo` (per D04) |
| `checked_if` (checked exit-106) | 59.375 | 59.640 | 60.359 | 63.489 | 0 | 5 | `test $0x1,%dil; jne` + `jo` |
| `checked_select_portable` (AND/OR mask) | 47.500 | 47.520 | 48.537 | 51.496 | 0 | 3 | `sub/neg/and/and/or` + `jne .cold` + `jo` |
| `checked_select_xor` (XOR mask, **patched**) | 45.329 | **45.714** | 45.894 | 46.530 | **1** | **3** | `test %r8,%r8; cmovne %rdx,%rsi` + `jne .cold` + `jo` |
| `checked_select_asm` (x86_64 inline asm) | 45.613 | 46.168 | 46.105 | 46.674 | 1 | 3 | `test %r8b,%r8b; cmovne %rcx,%rdx` + `jne .cold` + `jo` |

*`d04_rust_baseline` and `d04_isurus_after_hints` instruction counts cited from `/tmp/isurus_320/bench/COLLATZ_BRANCH_REPORT.md`; timings re-measured on the same host in this session.*

## Key Delta Summary

- **Unchecked `c99_select_xor` vs `c99_if`:** `40.506 -> 31.095 ms` (**-9.411 ms**, **-23.2%**); **-1.052 ms** vs `d04_rust_baseline` (`32.147 ms`).
- **Checked `checked_select_xor` vs `d04_isurus_after_hints`:** `53.773 -> 45.714 ms` (**-8.059 ms**, **-15.0%**). (Using D04's historical `51.076 ms` baseline: **-5.362 ms**, **-10.5%**.)
- **Checked `checked_select_xor` vs `checked_if`:** `59.640 -> 45.714 ms` (**-13.926 ms**, **-23.4%**).
- **Remaining gap vs Rust (`45.714 ms` vs `32.147 ms`, ~13.6 ms):** strictly from checked overflow traps (`seto`/`or`/`test`/`jne .cold` for `3*n+1` and `jo .cold` for `steps+1`), NOT from the parity branch.

## Integration Note for `src/codegen_c.rs`

The helper in `runtime/isurus_rt.h` is intentionally minimal and does not alter existing codegen until `src/codegen_c.rs` (`Stmt::If` at line 2041) emits it. When adopting a branchless select pattern in `codegen_c.rs` for simple `if/else` scalar `i64` assignments:
1. **Trap preservation:** Both branches are evaluated speculatively before `isurus_i64_select(cond, then_val, else_val)`. For checked arithmetic (`3*n+1`), accumulate overflow flags (`__builtin_mul_overflow` / `__builtin_add_overflow`) and gate the trap with `if (ISURUS_UNLIKELY(cond && ovf)) isurus_arith_fail(...)` so the untaken branch never spuriously traps with exit 106.
2. **Signed division precondition:** `n >> 1` equals `n / 2` only when `n >= 0` (guaranteed inside `while (n > 1)`).
3. **Side-effect purity:** Restrict the rewrite to pure `i64` expressions with no heap/RC allocations, I/O, or function calls.

## Artifacts

- `/tmp/phase_e_agents/e04/i64_select.patch` (dry-run verified against `/tmp/isurus_320`)
- `/tmp/phase_e_agents/e04/run_bench.py`
- `/tmp/phase_e_agents/e04/test_select.c` (`PASS`, zero warnings under `-std=c99 -O2 -Wall -Wextra -Wpedantic`)
- `/tmp/phase_e_agents/e04/*_O2.asm` (`objdump -d` disassembly of `collatz_steps` for every variant)
- `/tmp/phase_e_agents/e04/report.md`
