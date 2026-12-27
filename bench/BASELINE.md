# Isurus Performance Benchmark Baseline (Before)

- **Workload**: Deterministic 2D entity/physics simulation (`192` entities, `5` campaigns x `240` steps = `1200` steps) + offscreen software framebuffer (`160x120`, `1200` frames)
- **Verified Checksum (Isurus == Rust == C99)**: `1338917343`
- **Runs**: Median of `5` runs per metric (1 warmup run for runtime)
- **Host**: `Linux-6.12.105+-x86_64-with-glibc2.36` (`x86_64`, `2` CPUs)
- **Toolchains**: `isurus 3.5.0 (cb990fc 2026-12-28)` | `rustc 1.100.1 (20ddd0171 2026-11-25)` | `cc (Debian 12.2.0-14+deb12u1) 12.2.0`

## Runtime Performance (Release)

| Metric | Isurus | Rust | C99 |
| --- | ---: | ---: | ---: |
| Uncapped offscreen FPS | 5668.0 | 10531.8 | 10116.5 |
| Simulation steps/sec | 5668.0 | 10531.8 | 10116.5 |
| Five campaigns (ms) | 211.71 | 113.94 | 118.62 |
| Average CPU (%) | 99.8% | 99.8% | 99.8% |
| Peak RAM (MiB) | 6.62 | 6.62 | 6.62 |

## Compilation Latency (ms, Median of 5 Runs)

| Build Scenario | Isurus (ms) | Rust (ms) | C99 (ms) |
| --- | ---: | ---: | ---: |
| Fresh dev | 367.6 | 184.9 | 110.5 |
| Incremental dev (1-line body edit) | 370.0 | 93.4 | 38.7 |
| Fresh release | 555.6 | 246.3 | 184.7 |
| Incremental release (1-line body edit) | 558.4 | 228.9 | 48.0 |
