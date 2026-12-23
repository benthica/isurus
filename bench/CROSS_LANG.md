# Cross-Language Benchmark: Isurus 3.1.1 vs C99 vs Rust

- **Date (UTC):** 2026-12-23T08:57:49Z
- **Host:** Linux-6.12.105+-x86_64-with-glibc2.36 | CPU: Intel(R) Xeon(R) Platinum 8481C (2 logical cores)
- **Config:** 1 warmup + 5 timed runs per workload
- **Isurus:** `isurus 3.1.1 (ee4b7fa 2026-12-23)` (`/tmp/v31_base/isurus/target/release/isurus`)
- **C99:** `cc (Debian 12.2.0-14+deb12u1) 12.2.0` (`cc -std=c99 -O2 -Wall -Wextra`)
- **Rust:** `rustc 1.100.1 (20ddd0171 2026-11-25)` (`rustc -O`)
- **All Outputs Verified Identical:** PASS

## Runtime Comparison (Median Wall-Clock, ms)

| Workload | Output | Match | Isurus 3.1.1 (ms) | C99 `-O2` (ms) | Rust `-O` (ms) | Isurus / C99 | Isurus / Rust |
| --- | --- | :---: | ---: | ---: | ---: | ---: | ---: |
| `hello` | `hello battle bench` | PASS | 0.621 | 0.531 | 0.755 | 1.17x | 0.82x |
| `collatz` | `22938602` | PASS | 52.235 | 43.226 | 32.466 | 1.21x | 1.61x |
| `dot2d` | `8235424254` | PASS | 13.310 | 13.332 | 12.821 | 1.00x | 1.04x |
| `str_concat` | `60000` | PASS | 0.843 | 1.764 | 0.795 | 0.48x | 1.06x |
| `str_len` | `1536000000` | PASS | 4.794 | 11.728 | 0.888 | 0.41x | 5.40x |

## Compile Time & Binary Size

| Workload | Isurus compile (ms) | C99 compile (ms) | Rust compile (ms) | Isurus size | C99 size | Rust size |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `hello` | 70.865 | 39.424 | 81.795 | 15.8 KiB | 15.6 KiB | 4387.1 KiB |
| `collatz` | 88.083 | 47.666 | 93.319 | 16.1 KiB | 15.6 KiB | 4387.7 KiB |
| `dot2d` | 86.945 | 46.225 | 93.466 | 16.1 KiB | 15.6 KiB | 4388.0 KiB |
| `str_concat` | 141.027 | 51.131 | 109.765 | 16.7 KiB | 15.8 KiB | 4388.0 KiB |
| `str_len` | 159.058 | 51.697 | 122.228 | 16.8 KiB | 15.9 KiB | 4388.7 KiB |

## Spread (Min / Median / Max / Stdev, ms)

| Workload | Language | Min | Median | Mean | Max | Stdev |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `hello` | `isurus` | 0.569 | 0.621 | 0.624 | 0.674 | 0.045 |
| `hello` | `c99` | 0.482 | 0.531 | 0.530 | 0.559 | 0.031 |
| `hello` | `rust` | 0.694 | 0.755 | 0.749 | 0.816 | 0.050 |
| `collatz` | `isurus` | 51.116 | 52.235 | 53.260 | 55.996 | 2.102 |
| `collatz` | `c99` | 42.867 | 43.226 | 43.320 | 43.820 | 0.390 |
| `collatz` | `rust` | 31.949 | 32.466 | 32.402 | 32.660 | 0.267 |
| `dot2d` | `isurus` | 13.242 | 13.310 | 13.324 | 13.419 | 0.078 |
| `dot2d` | `c99` | 13.139 | 13.332 | 13.326 | 13.559 | 0.181 |
| `dot2d` | `rust` | 12.672 | 12.821 | 12.789 | 12.872 | 0.081 |
| `str_concat` | `isurus` | 0.774 | 0.843 | 0.826 | 0.858 | 0.039 |
| `str_concat` | `c99` | 0.933 | 1.764 | 1.630 | 2.404 | 0.642 |
| `str_concat` | `rust` | 0.731 | 0.795 | 0.783 | 0.826 | 0.036 |
| `str_len` | `isurus` | 4.737 | 4.794 | 4.851 | 5.167 | 0.179 |
| `str_len` | `c99` | 11.615 | 11.728 | 11.752 | 11.910 | 0.119 |
| `str_len` | `rust` | 0.885 | 0.888 | 0.920 | 0.970 | 0.045 |

## Notes

- `hello`, `collatz`, `dot2d`, and `str_concat` are reused verbatim from `/tmp/v32_agents/battle_bench/src/`.
- `str_len` constructs two heap strings (4096 bytes and 2048 bytes via repeated doubling) and sums `str_len`/`strlen`/`.len()` over 500,000 alternating iterations.
- Timings are end-to-end process wall-clock times (`perf_counter_ns`), which include process startup for tiny workloads (`hello`).
- Isurus compiles use `--no-manifest --no-cache` so compile times reflect clean builds.
