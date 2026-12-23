# Isurus Compile Latency Verification — Wave O (`628b1b5`) (Phase D #13)

- **Repo (read-only):** `/tmp/isurus_320` (HEAD `628b1b5`, Wave O merged: `M05` wrapper gating + `N06` default dev `-O1` + `M06` deduped `cc.rs` probe)
- **Compiler:** `gcc (Debian 12.2.0-14+deb12u1) 12.2.0` (`cc` -> `gcc`)
- **Binary:** `/tmp/isurus_320/target/release/isurus` (6,247,320 bytes)
- **Baseline:** `docs/audits/phase_d13_compile_latency.md` (raw JSON: `/tmp/phase_l_agents/l07/bench_results.json`)
- **Fixtures:** Exact 4 baseline programs copied from `/tmp/phase_l_agents/l07/progs/` to `/tmp/phase_p_agents/p07/progs/` (`minimal_num`, `str_basic`, `multi_mod_app`, `str_heavy`), plus 3 representative examples from `/tmp/isurus_320/examples/` (`v03_opt_res_vec`, `v08_str_json_test`, `v32_rest_api`).
- **Method:** 1 warmup + 5 timed runs per command (`time.perf_counter()`, wall-clock ms). Note: the initial batch run (`bench_results.json`) saw transient VM CPU contention during GCC invocations on `str_basic`/`multi_mod_app`/`str_heavy` (visible as wide min/max spreads such as `str_heavy` dev `150.77..336.89 ms`). A clean quiet re-run immediately followed with tight spreads; **both** are recorded transparently below, and the comparison table uses the clean quiet re-run medians.

---

## 1. Emitted C Size & `M05` Wrapper Gating Verification

| Program | Baseline Lines | Wave O Lines | Line Delta | Baseline Bytes | Wave O Bytes | Byte Delta | `static inline` (Base → Wave O) | Enabled Optional `ISURUS_RT_*` Sections |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `minimal_num` | 3,088 | 3,088 | 0 (0.0%) | 102,643 | 102,643 | 0 (0.0%) | 228 → 228 | 0 (`ISURUS_RT_SLIM` only) |
| `str_basic` | 3,100 | 3,100 | 0 (0.0%) | 103,032 | 103,032 | 0 (0.0%) | 228 → 228 | 0 (`ISURUS_RT_SLIM` only) |
| `multi_mod_app` | 3,124 | 3,124 | 0 (0.0%) | 104,116 | 104,116 | 0 (0.0%) | — → 234 | 0 (`ISURUS_RT_SLIM` only) |
| **`str_heavy`** | **6,852** | **3,171** | **-3,681 (-53.7%)** | **240,184** | **105,739** | **-134,445 (-56.0%)** | **395 → 230 (-41.8%)** | **7 → 0 (`ISURUS_RT_SLIM` only)** |
| `v03_opt_res_vec` | — | 3,245 | — | — | 108,842 | — | 228 | 0 (`ISURUS_RT_SLIM` only) |
| `v08_str_json_test` | — | 3,128 | — | — | 104,682 | — | 229 | 0 (`ISURUS_RT_SLIM` only) |
| `v32_rest_api` | — | 7,326 | — | — | 255,218 | — | 377 | 7 (`CRYPTO`, `DECEPTION`, `HTTP_WS_T2`, `REGEX_TIME_V24`, `SIGNALS_V21`, `STDLIB_V26`, `TCP_V22`) |

**Result:** `M05` is verified exact — `str_heavy.c` shrinks by **-56.0% in bytes (-134,445 B)**, **-53.7% in lines (-3,681)**, and drops all 7 falsely pulled-in optional runtime sections (`static inline`: 395 → 230).

---

## 2. Baseline vs. Wave O (`628b1b5`) Compile Latency (Clean Quiet Re-Run, 5 Runs)

*(All times in milliseconds: `median [min..max]`. Baseline `build` defaulted to `-O2`; Wave O `build` defaults to `-O1` per `src/main.rs:232` and `build --release` uses `-O3 -DNDEBUG` per `src/cc.rs:605-607`.)*

| Program | `check` (ms) | `emit-c` (ms) | Approx. `codegen_c` (ms) | `gcc -O0` (ms) | `gcc -O1` (ms) | `gcc -O2` (ms) | `gcc -O3` (ms) | `isurus build --no-cache` (Base `-O2` → Wave O `-O1`) | `build` Delta | `isurus build --release --no-cache` (`-O3`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `minimal_num` | 1.07 [1.04..1.09] *(base 1.06)* | 1.99 [1.94..2.03] *(base 1.91)* | 0.92 *(base 0.85)* | 61.31 [60.54..62.21] *(base 68.04)* | 68.42 [65.64..68.83] *(base 76.11)* | 75.97 [75.44..76.65] *(base 84.82, -10.4%)* | 77.62 [76.16..79.04] | 88.59 → **70.60 [69.20..71.58]** | **-17.99 ms (-20.3%)** | **80.54 [80.00..82.52]** |
| `str_basic` | 1.10 [1.09..1.16] *(base 1.12)* | 2.02 [2.00..2.14] *(base 1.97)* | 0.92 *(base 0.85)* | 77.22 [74.89..79.03] *(base 84.22)* | 109.17 [107.69..121.11] *(base 115.64)* | 147.87 [143.75..148.69] *(base 165.84, -10.8%)* | 189.96 [186.08..192.32] | 163.99 → **116.24 [113.74..118.74]** | **-47.75 ms (-29.1%)** | **205.87 [193.51..215.88]** |
| `multi_mod_app` | 1.15 [1.12..1.34] *(base 1.08)* | 2.05 [2.02..2.26] *(base 2.05)* | 0.90 *(base 0.97)* | 85.12 [78.81..87.55] *(base 86.50)* | 110.23 [109.21..111.22] *(base 120.65)* | 146.09 [142.16..147.93] *(base 159.25, -8.3%)* | 195.42 [193.10..198.96] | 161.98 → **111.80 [110.12..112.34]** | **-50.18 ms (-31.0%)** | **197.03 [195.93..203.34]** |
| `str_heavy` | 1.16 [1.12..1.20] *(base 1.04)* | 2.10 [2.08..2.15] *(base 2.03)* | 0.94 *(base 0.99)* | 88.59 [87.42..92.05] *(base 109.78, -19.3%)* | 139.51 [137.03..142.11] *(base 164.91, -15.4%)* | 202.27 [200.20..209.13] *(base 237.08, -14.7%)* | 450.60 [445.30..495.08] | 238.50 → **139.92 [137.05..142.94]** | **-98.58 ms (-41.3%)** | **447.36 [441.01..449.62]** |

### Representative Examples (`628b1b5`, Clean Quiet Re-Run, 5 Runs)

| Example | `check` (ms) | `emit-c` (ms) | `gcc -O1` (ms) | `gcc -O2` (ms) | `gcc -O3` (ms) | `build` dev `-O1` (ms) | `build --release` `-O3` (ms) | `--release` / dev | Bin Bytes (dev / rel) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `v03_opt_res_vec` | 1.12 [1.09..1.21] | 2.21 [2.18..2.27] | 111.91 [110.44..114.64] | 130.43 [128.33..133.81] | 132.33 [130.07..136.90] | **114.31 [112.19..116.30]** | **138.27 [135.28..139.97]** | 1.21× | 17,312 / 17,400 |
| `v08_str_json_test` | 0.96 [0.96..1.01] | 1.99 [1.97..2.06] | 155.55 [153.35..159.42] | 218.93 [216.71..220.43] | 338.56 [333.96..340.09] | **165.92 [165.15..167.89]** | **344.14 [341.31..350.48]** | 2.07× | 21,576 / 25,696 |
| `v32_rest_api` | 1.49 [1.44..1.52] | 3.18 [3.04..3.27] | 281.91 [279.19..283.05] | 441.72 [431.71..449.70] | 1,008.73 [998.08..1,011.14] | **288.05 [283.64..292.12]** | **995.50 [982.19..1,013.55]** | **3.46×** | 31,264 / 51,560 |

### `M06` Probe Deduplication
- `cc --version` probe standalone: **0.95 ms median** (baseline: 1.04 ms).
- Verified in `src/cc.rs:608-610`: `probe_compiler_info(&compiler)` is now called **only** inside `OptLevel::Hardened`, eliminating the duplicate `--version` spawn on default dev (`-O1`) and `--release` (`-O3`) builds.

---

## 3. Raw Run Arrays (Clean Quiet Re-Run)

- `minimal_num`: `O0=[62.21, 60.54, 61.69, 60.93, 61.31]`, `O1=[65.64, 68.83, 68.46, 67.81, 68.42]`, `O2=[75.64, 75.97, 75.44, 76.16, 76.65]`, `O3=[77.62, 76.16, 77.05, 79.04, 78.41]`, `dev=[70.63, 69.2, 70.6, 69.26, 71.58]`, `rel=[80.8, 80.54, 80.0, 80.29, 82.52]`
- `str_basic`: `O0=[79.03, 78.03, 74.89, 77.22, 77.18]`, `O1=[107.69, 108.19, 109.17, 121.11, 114.93]`, `O2=[148.19, 148.69, 147.87, 144.36, 143.75]`, `O3=[186.08, 190.52, 187.85, 189.96, 192.32]`, `dev=[116.76, 114.6, 118.74, 116.24, 113.74]`, `rel=[205.87, 196.52, 207.86, 193.51, 215.88]`
- `multi_mod_app`: `O0=[78.81, 82.75, 87.55, 85.12, 85.93]`, `O1=[110.72, 109.21, 111.22, 110.23, 109.6]`, `O2=[147.93, 146.72, 144.67, 142.16, 146.09]`, `O3=[196.03, 195.42, 193.53, 198.96, 193.1]`, `dev=[111.84, 111.8, 112.34, 110.12, 111.49]`, `rel=[196.18, 202.37, 195.93, 197.03, 203.34]`
- `str_heavy`: `O0=[88.3, 92.05, 88.59, 89.08, 87.42]`, `O1=[139.33, 142.11, 139.63, 139.51, 137.03]`, `O2=[200.2, 209.13, 202.14, 202.27, 204.13]`, `O3=[450.6, 449.83, 495.08, 445.3, 451.32]`, `dev=[138.56, 137.05, 142.94, 142.26, 139.92]`, `rel=[449.62, 447.36, 441.01, 443.93, 448.54]`

*(Full initial run including `check`, `emit_c`, binary sizes, and `v03`/`v08`/`v32` metadata is saved in `/tmp/phase_p_agents/p07/bench_results.json`.)*

---

## 4. Top Remaining Bottleneck (`gcc -ftime-report`)

| Program & Flag | `phase parsing` | `phase opt and generate` | `callgraph functions expansion` | `TOTAL` | GGC Memory |
|---|---:|---:|---:|---:|---:|
| `minimal_num -O1` | **0.06s (75%)** | 0.02s (25%) | 0.01s (12%) | 0.08s | 5,354k |
| `str_heavy -O1` | 0.06s (35%) | **0.10s (59%)** | **0.08s (47%)** | 0.17s | 8,576k |
| `str_heavy -O3` | 0.07s (14%) | **0.43s (86%)** | **0.40s (80%)** | 0.50s | 18M |
| `v32_rest_api -O1` | 0.12s (32%) | **0.25s (68%)** | **0.20s (54%)** | 0.37s | 15M |

**Top remaining bottleneck:** **Header-only `static inline` runtime (`runtime/isurus_rt.h`) re-parsed and re-optimized on every build.**
- Rust-side `check` + `codegen_c` remains **~2.0–3.2 ms** (< 3% of dev build, < 0.5% of release build). **96.9%–99.7% of wall-clock build time is still GCC.**
- Even after `M05` trims `str_heavy.c` by 56%, every compile still parses ~3,000 lines of unsectioned `CORE` header (0.06s floor on `minimal_num`), and any program calling string helpers forces GCC to optimize/inline the `static inline` string RC/hash-table runtime — taking **59% of `-O1` time on `str_heavy`**, **68% of `-O1` time on `v32_rest_api`**, and **86% of `-O3` (`--release`) time on `str_heavy`** (pushing `v32_rest_api --release` to **995.50 ms**).
- **Recommended next step:** Split `runtime/isurus_rt.h` declarations from definitions and precompile the runtime core into a cached `libisurus_rt.a` / `.o` object linked on build (Baseline Recommendation #2).
