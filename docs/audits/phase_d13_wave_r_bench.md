# Isurus Compile Latency Verification — Wave R (`e59fa2f`) (Phase D #13)

- **Repo (read-only):** `/tmp/isurus_320` (HEAD `e59fa2f30ef9262f1bfb1e7e27fdb3d23f6be4a6`, Wave R merged)
- **Compiler:** `cc (Debian 12.2.0-14+deb12u1) 12.2.0`
- **Binary:** `/tmp/isurus_320/target/release/isurus` (6,312,048 bytes)
- **Baseline:** `docs/audits/phase_d13_wave_o_bench.md` (Wave O `628b1b5`)
- **Fixtures (copied read-only to `/tmp/phase_s_agents/s05/progs/`):**
  - `minimal_num.isr` (from `/tmp/phase_p_agents/p07/progs/minimal_num.isr`)
  - `str_heavy.isr` (from `/tmp/phase_p_agents/p07/progs/str_heavy.isr`)
  - `v32_rest_api.isr` (from `/tmp/isurus_320/examples/v32_rest_api.isr`)
- **Method:** 1 warmup + 5 timed runs per command (`time.perf_counter()`, wall-clock ms). Script & raw JSON saved under `/tmp/phase_s_agents/s05/bench.py` and `/tmp/phase_s_agents/s05/bench_results.json`.

---

## 1. Emitted C Size Delta (Wave O `628b1b5` → Wave R `e59fa2f`)

| Program | Wave O Lines | Wave R Lines | Line Delta | Wave O Bytes | Wave R Bytes | Byte Delta | `static inline` (O → R) | Enabled `ISURUS_RT_*` Sections |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `minimal_num` | 3,088 | 3,145 | +57 (+1.8%) | 102,643 | 105,070 | +2,427 (+2.4%) | 228 → 238 (+10, +4.4%) | `ISURUS_RT_SLIM` (0 optional) |
| `str_heavy` | 3,171 | 3,230 | +59 (+1.9%) | 105,739 | 108,277 | +2,538 (+2.4%) | 230 → 240 (+10, +4.3%) | `ISURUS_RT_SLIM` (0 optional) |
| **`v32_rest_api`** | **7,326** | **6,126** | **-1,200 (-16.4%)** | **255,218** | **210,834** | **-44,384 (-17.4%)** | **377 → 340 (-37, -9.8%)** | 4 optional (`HTTP_WS_T2`, `SIGNALS_V21`, `STDLIB_V26`, `TCP_V22`) + `ISURUS_RT_SLIM` (dropped `CRYPTO`, `DECEPTION`, `REGEX_TIME_V24`) |

---

## 2. Compile Latency: Wave O (`628b1b5`) vs. Wave R (`e59fa2f`)

*(All times in milliseconds: `median [min..max]`, 1 warmup + 5 timed runs. Dev builds use `--no-manifest --no-cache` default `-O1`; release builds add `--release` `-O3 -DNDEBUG`.)*

| Program | `check` (ms) | `emit-c` (ms) | `gcc -O1` (ms) | `gcc -O2` (ms) | `gcc -O3` (ms) | `isurus build` dev `-O1` (ms) | dev Delta vs Wave O | `isurus build --release` `-O3` (ms) | release Delta vs Wave O | Bin Bytes (dev / rel) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `minimal_num` | 1.09 [1.06..1.39] *(O: 1.07)* | 2.09 [2.06..2.22] *(O: 1.99)* | 71.60 [70.56..85.96] *(O: 68.42)* | 83.43 [81.35..85.01] *(O: 75.97)* | 86.88 [82.69..97.19] *(O: 77.62)* | **74.39 [71.63..75.44]** *(O: 70.60)* | **+3.79 ms (+5.4%)** | **85.16 [84.28..94.29]** *(O: 80.54)* | **+4.62 ms (+5.7%)** | 16,352 / 16,440 |
| `str_heavy` | 1.07 [1.04..1.12] *(O: 1.16)* | 2.22 [2.21..2.29] *(O: 2.10)* | 151.84 [150.28..154.98] *(O: 139.51)* | 224.12 [221.23..228.58] *(O: 202.27)* | 494.47 [485.28..512.31] *(O: 450.60)* | **158.20 [155.85..159.97]** *(O: 139.92)* | **+18.28 ms (+13.1%)** | **475.86 [468.22..494.66]** *(O: 447.36)* | **+28.50 ms (+6.4%)** | 21,488 / 29,640 |
| **`v32_rest_api`** | 1.66 [1.62..2.49] *(O: 1.49)* | 4.19 [3.62..4.84] *(O: 3.18)* | 297.45 [293.08..304.01] *(O: 281.91)* | 442.18 [425.08..474.49] *(O: 441.72)* | 999.83 [991.97..1,063.14] *(O: 1,008.73)* | **287.90 [286.20..305.01]** *(O: 288.05)* | **-0.15 ms (-0.1%)** | **1,024.77 [997.31..1,042.52]** *(O: 995.50)* | **+29.27 ms (+2.9%)** | 31,264 / 51,560 |

---

## 3. Raw Run Arrays (Wave R `e59fa2f`)

- **`minimal_num`**:
  - `check`: `[1.06, 1.09, 1.09, 1.39, 1.09]`
  - `emit-c`: `[2.16, 2.09, 2.22, 2.09, 2.06]`
  - `gcc -O1`: `[71.6, 85.96, 70.56, 71.73, 71.5]`
  - `gcc -O2`: `[83.43, 81.35, 83.24, 83.55, 85.01]`
  - `gcc -O3`: `[82.69, 86.25, 88.91, 97.19, 86.88]`
  - `dev`: `[75.23, 74.39, 71.63, 75.44, 72.18]`
  - `release`: `[84.28, 84.3, 85.16, 94.29, 85.39]`
- **`str_heavy`**:
  - `check`: `[1.07, 1.04, 1.12, 1.11, 1.06]`
  - `emit-c`: `[2.29, 2.21, 2.25, 2.22, 2.21]`
  - `gcc -O1`: `[150.28, 151.84, 152.14, 154.98, 150.68]`
  - `gcc -O2`: `[224.12, 224.91, 228.58, 222.58, 221.23]`
  - `gcc -O3`: `[494.47, 512.31, 495.59, 491.3, 485.28]`
  - `dev`: `[159.97, 159.94, 158.2, 157.86, 155.85]`
  - `release`: `[475.86, 471.09, 494.66, 468.22, 482.58]`
- **`v32_rest_api`**:
  - `check`: `[1.62, 1.66, 2.49, 1.66, 1.64]`
  - `emit-c`: `[4.19, 4.35, 3.62, 4.84, 3.92]`
  - `gcc -O1`: `[298.89, 297.45, 293.08, 304.01, 297.37]`
  - `gcc -O2`: `[442.18, 439.96, 474.49, 456.63, 425.08]`
  - `gcc -O3`: `[991.97, 999.83, 1063.14, 1037.82, 998.06]`
  - `dev`: `[287.9, 286.6, 287.55, 286.2, 305.01]`
  - `release`: `[1025.04, 1042.52, 997.31, 1024.77, 1007.47]`

---

## 4. `gcc -ftime-report` Breakdown & Key Takeaway

| Program & Flag | `phase parsing` (wall) | `phase opt and generate` (wall) | `callgraph functions expansion` (wall) | `TOTAL` (wall) | GGC Memory |
|---|---:|---:|---:|---:|---:|
| `minimal_num -O1` | 0.07s (78%) *(O: 0.06s)* | 0.02s (22%) *(O: 0.02s)* | 0.02s (22%) *(O: 0.01s)* | 0.09s *(O: 0.08s)* | 5,542k *(O: 5,354k)* |
| `str_heavy -O1` | 0.07s (39%) *(O: 0.06s)* | 0.11s (61%) *(O: 0.10s)* | 0.09s (50%) *(O: 0.08s)* | 0.18s *(O: 0.17s)* | 8,771k *(O: 8,576k)* |
| `str_heavy -O3` | 0.06s (12%) *(O: 0.07s)* | 0.44s (86%) *(O: 0.43s)* | 0.41s (80%) *(O: 0.40s)* | 0.51s *(O: 0.50s)* | 18M *(O: 18M)* |
| `v32_rest_api -O1` | **0.10s (29%)** *(O: 0.12s)* | **0.25s (71%)** *(O: 0.25s)* | **0.20s (57%)** *(O: 0.20s)* | 0.35s *(O: 0.37s)* | 15M *(O: 15M)* |
| `v32_rest_api -O3` | 0.10s (9%) | **1.00s (91%)** | **0.94s (85%)** | 1.10s | 37M |

### Findings
1. **R08 C bloat cut is verified exact on `v32_rest_api`:** `7,326 → 6,126` lines (`-16.4%`) / `255,218 → 210,834` bytes (`-17.4%`), dropping `CRYPTO`, `DECEPTION`, and `REGEX_TIME_V24` sections (`static inline`: `377 → 340`).
2. **End-to-end compile latency on `v32_rest_api` is flat vs Wave O:** dev `-O1` is `288.05 → 287.90 ms` (`-0.15 ms`, `-0.1%`), release `-O3` is `995.50 → 1,024.77 ms` (`+29.27 ms`, `+2.9%`, within run variance vs `gcc -O3` `1,008.73 → 999.83 ms`, `-0.9%`).
3. **Why `-17.4%` C size didn't cut wall-clock meaningfully:** `-ftime-report` shows `v32_rest_api -O1` parsing dropped `0.12s → 0.10s` (`-20 ms`), but `phase opt and generate` stayed `0.25s` (71% of `-O1`, 91% of `-O3`) because the 3 dropped optional sections were mostly uncalled `static inline` functions. The remaining bottleneck is still header-only `static inline` runtime helpers re-optimized on every build (precompiling core runtime to a cached `.o`/`.a` remains the lever for material wall-clock gains).
4. **Slight regression on `minimal_num` / `str_heavy`:** Both emit `+10` more `static inline` functions (`+57/+59` lines, `+2.4%` bytes) in `ISURUS_RT_SLIM` compared to Wave O, adding `+3.79..+4.62 ms` on `minimal_num` and `+18.28..+28.50 ms` on `str_heavy`.
5. **Note on `isurus_320`:** Read-only verified; no files under `/tmp/isurus_320` were modified.
