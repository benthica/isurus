# Wave 15 Benchmark Report — Eager Multi-Pass vs Fused Zero-Allocation Iterator Pipeline

- **Generated (UTC)**: `2026-12-26T12:05:31Z`
- **Git Commit**: `c31337d`
- **CPU**: `Intel(R) Xeon(R) Platinum 8481C` (2 vCPUs)
- **Memory**: `7.8 GiB`
- **OS / Kernel**: `Linux 6.12.105+ (x86_64)`
- **C Compiler**: `cc (Debian 12.2.0-14+deb12u1) 12.2.0` (`-std=c99 -O2 -Wall -Wextra -Werror`, zero `-lm`)
- **Python**: `Python 3.11.2`
- **Node.js**: `v18.20.4`

> All numbers below are real measured results collected on this VM by running `python3 bench/wave15_iter_bench.py`.

## Pipeline Definition

4-stage pipeline over deterministic `int64_t` input `data[i] = i * 5 + 2`:

1. `skip(N / 10)`
2. `filter(x % 3 != 0)`
3. `map(x * 7 + 13)`
4. `take(N / 2) -> sum()`

Every implementation is verified to produce the exact same checksum for each `N`.

## Results — `N = 100,000` (checksum = `83125475000`)

| Runtime | Variant | Iters | Median (ms) | Min (ms) | Max (ms) | Throughput (M elems/s) | Malloc Calls | Bytes Allocated | vs C99 Fused |
|---------|---------|------:|------------:|---------:|---------:|-----------------------:|-------------:|----------------:|-------------:|
| `c99` | eager | 50 | 0.4694 | 0.4462 | 1.1405 | 213.02 | 4 | 2,320,000 B (2.21 MiB) | 7.18x |
| `c99` | fused | 50 | 0.0654 | 0.0531 | 0.1349 | 1528.78 | 0 | 0 B | 1.00x |
| `python3` | list-comp (eager) | 10 | 5.4896 | 5.3944 | 5.5241 | 18.22 | n/a (GC) | n/a (GC) | 83.94x |
| `python3` | gen-expr (lazy) | 10 | 5.1506 | 5.0935 | 5.2463 | 19.42 | n/a (GC) | n/a (GC) | 78.76x |
| `node` | chain .filter().map().reduce() | 15 | 4.0988 | 3.4184 | 10.7662 | 24.40 | n/a (GC) | n/a (GC) | 62.67x |
| `node` | fused loop | 15 | 0.1417 | 0.1358 | 1.1528 | 705.88 | n/a (GC) | n/a (GC) | 2.17x |

- **C99 Fused vs Eager speedup (`N = 100,000`)**: **7.18x** faster, eliminating **4** heap allocations (**2,320,000 B (2.21 MiB)** intermediate traffic → **0 B**).

## Results — `N = 1,000,000` (checksum = `8312504750000`)

| Runtime | Variant | Iters | Median (ms) | Min (ms) | Max (ms) | Throughput (M elems/s) | Malloc Calls | Bytes Allocated | vs C99 Fused |
|---------|---------|------:|------------:|---------:|---------:|-----------------------:|-------------:|----------------:|-------------:|
| `c99` | eager | 20 | 5.9413 | 5.7183 | 6.5935 | 168.31 | 4 | 23,200,000 B (22.13 MiB) | 10.12x |
| `c99` | fused | 20 | 0.5873 | 0.5691 | 0.6128 | 1702.65 | 0 | 0 B | 1.00x |
| `python3` | list-comp (eager) | 5 | 80.8688 | 79.0002 | 86.9431 | 12.37 | n/a (GC) | n/a (GC) | 137.70x |
| `python3` | gen-expr (lazy) | 5 | 73.1178 | 57.3815 | 84.8607 | 13.68 | n/a (GC) | n/a (GC) | 124.50x |
| `node` | chain .filter().map().reduce() | 7 | 62.6615 | 46.5944 | 110.2446 | 15.96 | n/a (GC) | n/a (GC) | 106.69x |
| `node` | fused loop | 7 | 2.0616 | 1.9900 | 3.6288 | 485.06 | n/a (GC) | n/a (GC) | 3.51x |

- **C99 Fused vs Eager speedup (`N = 1,000,000`)**: **10.12x** faster, eliminating **4** heap allocations (**23,200,000 B (22.13 MiB)** intermediate traffic → **0 B**).

## Reproducing

```bash
cc -std=c99 -O2 -Wall -Wextra -Werror bench/wave15_iter_bench.c -o /tmp/wave15_iter_bench
/tmp/wave15_iter_bench
python3 bench/wave15_iter_bench.py
```
