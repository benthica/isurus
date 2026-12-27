# Isurus Performance Milestone — Before vs After Results

- **Workload**: Deterministic 2D entity/physics simulation (`192` entities, `5` campaigns x `240` steps = `1200` steps) + offscreen software framebuffer (`160x120`, `1200` frames)
- **Verified Checksum (Isurus Before == Isurus After == Rust == C99)**: `1338917343`
- **Runs**: Median of `5` runs per metric (1 warmup run for runtime)
- **Host**: `Linux-6.12.105+-x86_64-with-glibc2.36` (`x86_64`, `2` CPUs)
- **Toolchains**: `isurus 3.5.0 (cb990fc 2026-12-28)` | `rustc 1.100.1 (20ddd0171 2026-11-25)` | `cc (Debian 12.2.0-14+deb12u1) 12.2.0`

## Isurus Before vs After

### Compilation Latency (ms, Median of 5 Runs)

| Build Scenario | Isurus Before (ms) | Isurus After (ms) | Speedup |
| --- | ---: | ---: | ---: |
| Fresh dev | 367.6 | 346.5 | 1.06x (-5.7%) |
| Incremental dev (1-line body edit) | 370.0 | 121.4 | 3.05x (-67.2%) |
| Fresh release | 555.6 | 407.1 | 1.36x (-26.7%) |
| Incremental release (1-line body edit) | 558.4 | 133.9 | 4.17x (-76.0%) |

### Runtime Performance (Release)

| Metric | Isurus Before | Isurus After | Delta |
| --- | ---: | ---: | ---: |
| Uncapped offscreen FPS | 5668.0 | 5656.9 | 1.00x (-0.2%) |
| Simulation steps/sec | 5668.0 | 5656.9 | 1.00x (-0.2%) |
| Five campaigns (ms) | 211.71 | 212.13 | 1.00x (+0.2%) |
| Average CPU (%) | 99.8% | 99.9% | +0.0 pp |
| Peak RAM (MiB) | 6.62 | 6.62 | +0.00 MiB |

## Side-by-Side Comparison: Isurus (After) vs Rust vs C99

### Runtime Performance (Release)

| Metric | Isurus (After) | Rust | C99 |
| --- | ---: | ---: | ---: |
| Uncapped offscreen FPS | 5656.9 | 10556.7 | 10036.7 |
| Simulation steps/sec | 5656.9 | 10556.7 | 10036.7 |
| Five campaigns (ms) | 212.13 | 113.67 | 119.56 |
| Average CPU (%) | 99.9% | 99.7% | 99.7% |
| Peak RAM (MiB) | 6.62 | 6.62 | 6.62 |

### Compilation Latency (ms, Median of 5 Runs)

| Build Scenario | Isurus (After) | Rust | C99 |
| --- | ---: | ---: | ---: |
| Fresh dev | 346.5 | 205.7 | 119.2 |
| Incremental dev (1-line body edit) | 121.4 | 112.9 | 40.9 |
| Fresh release | 407.1 | 282.6 | 194.1 |
| Incremental release (1-line body edit) | 133.9 | 246.1 | 52.0 |

## Engineering Notes

- **Per-module C99 incremental cache**: Multi-module builds now emit per-module `<module>.h` / `<module>.c` + `isurus_shared.h`, compute SHA-256 `sig_hash` and `body_hash`, cache `.o` files under `.isurus-cache/obj/<profile>/<module>-<hash>.o`, compile dirty units in parallel via `std::thread::scope`, and auto-detect fast linkers (`mold`, `lld`, fallback `cc`). On a 1-line body edit, incremental dev drops **3.05x** (`370.0 ms -> 121.4 ms`) and incremental release drops **4.17x** (`558.4 ms -> 133.9 ms`, **1.84x faster than Rust's 246.1 ms**).
- **Release C99 codegen hints**: Emitting `static inline` for small pure leaf helpers in module headers, `restrict` on provably non-aliasing pointer/read-only `vec` parameters, `ISURUS_COLD_NORETURN` / `ISURUS_COLD` on trap and COW clone slow paths, and `-O3 -fno-semantic-interposition` (plus optional Clang `-flto=thin`) preserves full unity-build runtime throughput across 5 separate translation units (`211.71 ms` before vs `212.13 ms` after) with strict `-std=c99 -Wall -Wextra -Werror` compliance.
- **Remaining runtime gap vs C99/Rust**: Profiling attributes ~59% of execution time to `step_physics` (`44.2M` inner iterations) and ~41% to `render_frame` (`23.04M` pixel updates). Unlike Rust release (wrapping arithmetic) and C99 (unchecked arithmetic/indexing), Isurus enforces checked `i64` overflow traps, runtime `vec` bounds checks, and Perceus COW uniqueness checks inside inner loops. Closing this gap without weakening safety requires loop-invariant range and uniqueness hoisting in a future pass.
