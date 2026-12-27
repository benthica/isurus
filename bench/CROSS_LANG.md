# Cross-Language Benchmark: Isurus 3.3.1 vs C99 vs Rust vs Go vs C++ (O2)

- **Date (UTC):** 2026-12-27T07:26:04Z
- **Host:** Windows-11-10.0.26300-SP0 | CPU: Intel64 Family 6 Model 186 Stepping 3, GenuineIntel (12 logical cores)
- **Config:** opt=`O2`, 1 warmup + 5 timed runs per workload
- **All Outputs Verified Identical:** PASS

- **Isurus:** `isurus 3.3.1 (2c671a8 2026-12-26)` (`isurus build --no-manifest --no-cache`)
- **C99:** `clang version 22.1.8` (`zig cc -std=c99 -O2 -Wall -Wextra -mcpu=baseline`)
- **Rust:** `rustc 1.96.1 (31fca3adb 2026-06-26)` (`rustc -C opt-level=2`)
- **Rust (overflow checks):** `rustc 1.96.1 (31fca3adb 2026-06-26)` (`rustc -C opt-level=2 -C overflow-checks=on`)
- **Go:** `go version go1.24.1 windows/amd64` (`go build`)
- **C++:** `clang version 22.1.8` (`zig c++ -std=c++17 -O2 -Wall -Wextra -mcpu=baseline`)
- **Isurus C backend:** `zig cc -mcpu=baseline`

## Runtime Comparison (Median Wall-Clock, ms)

| Workload | Output | Match | Isurus (ms) | C99 (ms) | Rust (ms) | Rust (overflow checks) (ms) | Go (ms) | C++ (ms) | Isurus / C99 | Isurus / Rust | Isurus / Rust (overflow checks) | Isurus / Go | Isurus / C++ |
| --- | --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `hello` | `hello battle bench` | PASS | 8.129 | 6.689 | 7.233 | 7.270 | 8.921 | 6.475 | 1.22x | 1.12x | 1.12x | 0.91x | 1.26x |
| `collatz` | `740438133` | PASS | 822.582 | 694.856 | 710.217 | 1200.155 | 1088.568 | 692.719 | 1.18x | 1.16x | 0.69x | 0.76x | 1.19x |
| `dot2d` | `684288148900` | PASS | 426.823 | 375.294 | 372.992 | 438.466 | 375.324 | 374.853 | 1.14x | 1.14x | 0.97x | 1.14x | 1.14x |
| `str_concat` | `1334513400` | PASS | 1482.040 | 363.535 | 405.601 | 422.573 | 1024.196 | 1652.715 | 4.08x | 3.65x | 3.51x | 1.45x | 0.90x |
| `str_search` | `160000` | PASS | 513.479 | 508.472 | 46.046 | 45.883 | 1558.002 | 842.878 | 1.01x | 11.15x | 11.19x | 0.33x | 0.61x |

## Peak Memory, Compile Time & Binary Size

| Workload | Isurus peak | C99 peak | Rust peak | Rust (overflow checks) peak | Go peak | C++ peak | Isurus compile (ms) | C99 compile (ms) | Rust compile (ms) | Rust (overflow checks) compile (ms) | Go compile (ms) | C++ compile (ms) | Isurus size | C99 size | Rust size | Rust (overflow checks) size | Go size | C++ size |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `hello` | 4708.0 KiB | 4160.0 KiB | 4296.0 KiB | 4292.0 KiB | 5496.0 KiB | 4320.0 KiB | 686.309 | 163.802 | 158.379 | 165.831 | 1236.780 | 329.975 | 215.5 KiB | 215.0 KiB | 122.5 KiB | 122.5 KiB | 2249.0 KiB | 864.5 KiB |
| `collatz` | 4920.0 KiB | 4384.0 KiB | 4356.0 KiB | 4304.0 KiB | 5592.0 KiB | 5060.0 KiB | 720.256 | 175.245 | 167.011 | 169.871 | 1243.723 | 313.806 | 217.5 KiB | 215.0 KiB | 123.0 KiB | 123.5 KiB | 2249.5 KiB | 864.5 KiB |
| `dot2d` | 4708.0 KiB | 4180.0 KiB | 4288.0 KiB | 4304.0 KiB | 5520.0 KiB | 4348.0 KiB | 14835.474 | 354.672 | 2847.763 | 184.046 | 23199.859 | 10354.771 | 217.5 KiB | 215.0 KiB | 123.0 KiB | 123.5 KiB | 2249.5 KiB | 865.0 KiB |
| `str_concat` | 5768.0 KiB | 5332.0 KiB | 5424.0 KiB | 5404.0 KiB | 83868.0 KiB | 5968.0 KiB | 745.577 | 363.932 | 231.987 | 195.173 | 1673.458 | 1182.543 | 219.0 KiB | 215.0 KiB | 124.0 KiB | 124.0 KiB | 2251.5 KiB | 865.0 KiB |
| `str_search` | 5180.0 KiB | 4356.0 KiB | 4444.0 KiB | 4436.0 KiB | 6360.0 KiB | 4348.0 KiB | 764.084 | 172.113 | 263.699 | 264.417 | 953.556 | 312.993 | 219.0 KiB | 215.0 KiB | 124.5 KiB | 124.5 KiB | 2258.5 KiB | 865.0 KiB |

## Spread (Min / Median / Max / Stdev, ms)

| Workload | Language | Min | Median | Mean | Max | Stdev |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `hello` | Isurus | 6.873 | 8.129 | 15.955 | 48.959 | 18.457 |
| `hello` | C99 | 5.771 | 6.689 | 14.629 | 47.028 | 18.119 |
| `hello` | Rust | 5.924 | 7.233 | 7.769 | 10.597 | 1.773 |
| `hello` | Rust (overflow checks) | 6.014 | 7.270 | 7.156 | 8.100 | 0.861 |
| `hello` | Go | 7.684 | 8.921 | 8.978 | 9.762 | 0.832 |
| `hello` | C++ | 5.883 | 6.475 | 20.647 | 77.106 | 31.568 |
| `collatz` | Isurus | 816.438 | 822.582 | 823.423 | 830.934 | 5.265 |
| `collatz` | C99 | 692.357 | 694.856 | 702.583 | 725.807 | 13.888 |
| `collatz` | Rust | 701.743 | 710.217 | 710.391 | 717.100 | 6.490 |
| `collatz` | Rust (overflow checks) | 1187.817 | 1200.155 | 1210.197 | 1261.545 | 29.679 |
| `collatz` | Go | 1074.102 | 1088.568 | 1166.271 | 1478.122 | 174.609 |
| `collatz` | C++ | 691.320 | 692.719 | 693.007 | 694.943 | 1.606 |
| `dot2d` | Isurus | 424.198 | 426.823 | 427.202 | 430.962 | 2.494 |
| `dot2d` | C99 | 369.398 | 375.294 | 374.677 | 378.314 | 3.293 |
| `dot2d` | Rust | 371.153 | 372.992 | 376.381 | 390.603 | 8.101 |
| `dot2d` | Rust (overflow checks) | 436.108 | 438.466 | 437.974 | 440.057 | 1.562 |
| `dot2d` | Go | 373.403 | 375.324 | 375.314 | 377.943 | 1.817 |
| `dot2d` | C++ | 374.723 | 374.853 | 378.028 | 390.115 | 6.769 |
| `str_concat` | Isurus | 1400.248 | 1482.040 | 1490.477 | 1578.386 | 85.949 |
| `str_concat` | C99 | 346.805 | 363.535 | 361.988 | 373.842 | 11.012 |
| `str_concat` | Rust | 396.026 | 405.601 | 437.129 | 497.257 | 50.554 |
| `str_concat` | Rust (overflow checks) | 408.117 | 422.573 | 431.143 | 468.929 | 23.033 |
| `str_concat` | Go | 991.905 | 1024.196 | 1027.028 | 1083.528 | 34.692 |
| `str_concat` | C++ | 1633.196 | 1652.715 | 1653.926 | 1670.687 | 13.813 |
| `str_search` | Isurus | 495.227 | 513.479 | 511.935 | 526.311 | 11.520 |
| `str_search` | C99 | 505.771 | 508.472 | 520.101 | 560.296 | 22.941 |
| `str_search` | Rust | 45.211 | 46.046 | 46.032 | 46.995 | 0.641 |
| `str_search` | Rust (overflow checks) | 43.907 | 45.883 | 45.792 | 48.911 | 2.029 |
| `str_search` | Go | 1554.482 | 1558.002 | 1559.512 | 1568.834 | 5.448 |
| `str_search` | C++ | 833.827 | 842.878 | 842.866 | 852.736 | 6.767 |

## Notes

- Below 1.00x means Isurus was faster. Differences smaller than the spread below are noise.
- Isurus traps on integer overflow. C, C++, Go and default Rust do not check it, so `Rust (overflow checks)` is the like-for-like Rust column for integer loops.
- Every language uses its own idiomatic growable string for `str_concat` (`strings.Builder` in Go, `std::string` in C++, a doubling buffer in C) and its standard substring search for `str_search`.
- `hello` measures process startup only. It is not a language speed result.
- Times are whole-process wall-clock. Languages run in rotation within each round, so machine drift affects all of them.
- Peak memory comes from a separate untimed run: `VmHWM` on Linux, `PeakWorkingSetSize` on Windows, `n/a` elsewhere.
- This is one machine under normal desktop or server conditions. Rerun it on yours before relying on small differences.
- Compile time is one sample per workload. Isurus uses `--no-manifest --no-cache`, but Go, Zig and the Isurus runtime object keep their own caches, so do not rank compilers by it.

## Reproduce

```sh
python3 bench/cross_lang_bench.py --cc 'zig cc' --cxx 'zig c++'
```
