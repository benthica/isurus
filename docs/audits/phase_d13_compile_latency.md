# Isurus Compile Latency Profile & Bottleneck Analysis (Phase D #13)

**Repo (read-only):** `/tmp/isurus_320` (v3.2.0)  
**Compiler:** `gcc (Debian 12.2.0-14+deb12u1) 12.2.0` (`cc` -> `gcc`)  
**Binary:** `/tmp/isurus_320/target/release/isurus`  
**Outputs:** `/tmp/phase_l_agents/l07/`  
**Method:** 1 warmup + 5 timed runs per command (wall-clock `perf_counter`, median reported) on 4 temp `.isr` programs under `/tmp/phase_l_agents/l07/progs/`.

---

## 1. End-to-End Compile Latency Breakdown

| Program | Emitted `.c` Lines | Emitted `.c` Bytes | `check` (ms) | `emit-c` (ms) | Approx. `codegen_c` (ms) | `gcc -O0` (ms) | `gcc -O1` (ms) | `gcc -O2` (ms) | `isurus build --no-cache` (ms) | `gcc -O2` Share of Build | Binary Bytes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `minimal_num` | 3,088 | 102,643 | 1.06 | 1.91 | 0.85 | 68.04 | 76.11 | 84.82 | 88.59 | 95.7% | 16,440 |
| `str_basic` | 3,100 | 103,032 | 1.12 | 1.97 | 0.85 | 84.22 | 115.64 | 165.84 | 163.99 | ~100% | 17,112 |
| `multi_mod_app` | 3,124 | 104,116 | 1.08 | 2.05 | 0.97 | 86.50 | 120.65 | 159.25 | 161.98 | 98.3% | 17,368 |
| `str_heavy` | 6,852 | 240,184 | 1.04 | 2.03 | 0.99 | 109.78 | 164.91 | 237.08 | 238.50 | 99.4% | 21,544 |

*(Note: `approx_codegen_ms = emit_c_median - check_median`. `isurus build` defaults to `OptLevel::O2` per `src/main.rs:229`. `cc --version` alone costs 1.04 ms median.)*

**Key takeaway:** Rust-side `check` + C99 `codegen_c` takes **~2.0 ms total** (< 2.5% of build time) across all 4 programs. **95.7%–99.4% of compile latency is `gcc -std=c99 -O2 -pthread`.**

### GCC Flag Sensitivity (median of 3 runs)

| Program | `-Og` (ms) | `-O0` (ms) | `-O1` (ms) | `-Os` (ms) | `-O2 -fno-inline` (ms) | `-O2 -fno-tree-pta` (ms) | `-O2` (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `minimal_num` | 62.96 | 68.04 | 76.11 | 71.46 | 76.35 | 81.83 | 84.82 |
| `str_basic` | 94.20 | 84.22 | 115.64 | 127.85 | 142.23 | 144.17 | 165.84 |
| `multi_mod_app` | 98.07 | 86.50 | 120.65 | 133.61 | 148.29 | 145.31 | 159.25 |
| `str_heavy` | 124.56 | 109.78 | 164.91 | 180.59 | 201.67 | 221.87 | 237.08 |

---

## 2. Why `str_*` Is Disproportionately Slow to Compile

Two distinct bottlenecks were identified via `gcc -ftime-report` and code inspection:

### Bottleneck A — `str_basic` Is 2× Slower Than `minimal_num` Despite Only +12 Lines
`gcc -ftime-report` (single run with `-O2`):
- **`minimal_num`** (3,088 lines, 228 `static inline`): `phase parsing` = **0.06s** (3,695k GGC), `phase opt and generate` = **0.04s** (720k GGC; `callgraph functions expansion` = 0.03s / 562k GGC). Total = **0.11s**, GGC = **5,630k**.
- **`str_basic`** (3,100 lines, 228 `static inline`): `phase parsing` = **0.07s** (3,699k GGC), `phase opt and generate` = **0.11s** (3,528k GGC; `callgraph functions expansion` = **0.09s / 2,374k GGC**). Total = **0.18s**, GGC = **8,442k**.

Calling `str_trim` / `str_concat` / `str_contains` / `str_len` prevents GCC from dead-code-eliminating the `static inline` string RC/hash-table runtime in `runtime/isurus_rt.h` (lines 571–1242). GCC optimizes and inlines `isurus_str_own_cap` (704 B), `isurus_str_dec.part.0` (436 B), `isurus_str_len_slow` (310 B), etc. into `isurus_fn_transform` (**1,192 B**). Opt+codegen time jumps **2.75×** and GGC memory jumps **4.9×**.

### Bottleneck B — False-Positive Section Inclusion Bloats `str_heavy.c` by 2.21× (+3,752 lines)
`runtime/isurus_rt.h` is **8,289 lines (288,792 bytes)** split into:

| Section | Lines | % of Header |
|---|---:|---:|
| `CORE (unsectioned)` | 2,917 | 35.2% |
| `STDLIB_V26` | 1,558 | 18.8% |
| `ASYNC_REACTOR_V24` | 904 | 10.9% |
| `REGEX_TIME_V24` | 518 | 6.2% |
| `CRYPTO` | 451 | 5.4% |
| `HTTP_WS_T2` | 432 | 5.2% |
| `TCP_V22` | 322 | 3.9% |
| `DECEPTION` | 307 | 3.7% |
| `DATA_V24` | 267 | 3.2% |
| `STRBUF` | 183 | 2.2% |
| `PQC_ENV` | 172 | 2.1% |
| `AI_ML` | 136 | 1.6% |
| `SIGNALS_V21` | 122 | 1.5% |

For `minimal_num`, `str_basic`, and `multi_mod_app`, `filter_runtime_header` enables **0 optional sections** (`#define ISURUS_RT_SLIM 1` only).  
For `str_heavy` (which only uses `str_trim`, `str_split`, `str_join`, `str_concat`, `str_contains`, `str_len`, `print`), it enables **7 of 12 optional sections**:
`DECEPTION`, `CRYPTO`, `SIGNALS_V21`, `REGEX_TIME_V24`, `DATA_V24`, `STDLIB_V26`, `HTTP_WS_T2`.

**Root cause in `src/codegen_c.rs`:**
1. `str_split` returns `Vec<str>`, so `emit_generic_def` (`src/codegen_c.rs:956-1029`) emits `isurus_vec_str` **and** its element option type `isurus_opt_str` (line 959).
2. `emit_generic_def` unconditionally emits unused `static inline isurus_stdlib_*` wrappers whenever `isurus_opt_str` (lines 901–918), `isurus_res_str_str` (lines 934–942), `isurus_res_i64_str` (lines 943–954), or `isurus_vec_str` (lines 969–1029) are emitted—covering `json_*`, `csv_*`, `toml_*`, `ws_*`, `http_*`, `hwkey_*`, and `fs_list_dir`.
3. `filter_runtime_header` (`src/codegen_c.rs:95, 99-302`) scans the entire emitted `&gen.out` with `body.contains(needle)`. The unused wrapper bodies match needles for `DATA_V24`, `STDLIB_V26`, and `HTTP_WS_T2`, whose transitive closure pulls in `DECEPTION`, `CRYPTO`, `SIGNALS_V21`, and `REGEX_TIME_V24`.
4. Result: `str_heavy.c` balloons from **3,100 → 6,852 lines** (`static inline` count: **228 → 395**), and `gcc -O2 -ftime-report` jumps to **0.30s / 12M GGC** (237.08 ms median standalone `gcc -O2`).

### Secondary Findings in `src/cc.rs`
- **Redundant compiler probe (`src/cc.rs:544-547, 587`):** `detect_compiler()` spawns `<cc> --version`, and `compile_c_target()` calls `probe_compiler_info(&compiler)` which spawns `<cc> --version` a second time even when `opt != OptLevel::Hardened` (~1.04 ms wasted per build).
- **Default dev/build optimization (`src/main.rs:229`, `src/cc.rs:603-608`):** `isurus build` defaults to `-O2` (even for iterative builds). `-O1` is 30% faster on `str_basic`/`str_heavy` and `-Og` is ~43–47% faster.

---

## 3. Top 3 Actionable Optimizations (Ranked by Effort vs. Impact)

1. **Emit only actually-called `isurus_stdlib_*` wrappers in `emit_generic_def` (`src/codegen_c.rs:901-1029`)**  
   - **Effort:** Low (1–2 hours — collect called stdlib names in `CGen` and gate each `isurus_stdlib_*` line).  
   - **Impact:** High for any program touching `Vec<str>`, `Option<str>`, or `Result<str, str>`. Eliminates all 7 falsely pulled-in optional runtime sections from `str_heavy`: drops emitted C from **6,852 → ~3,150 lines (-54%)**, `static inline` count from **395 → ~230**, and `gcc -O2` time from **~237 ms → ~165 ms (-30%)**.

2. **Precompile `isurus_rt` core (and/or move `static inline` string RC/hash functions out-of-line into a cached `libisurus_rt.a` / `.o`)**  
   - **Effort:** Medium (half-day to 1 day — split `runtime/isurus_rt.h` declarations from definitions and compile once into the build cache).  
   - **Impact:** Very High across **all** programs. Removes the 2,917-line unsectioned `CORE` header parse (~65–85 ms floor on `minimal_num`) **and** eliminates GCC's 2.75× `opt and generate` blowup on `str_basic` (**165.84 ms → expected sub-30 ms** per incremental build).

3. **Default `isurus build` / `run` to faster optimization flag (`-O1` or `-Og` for dev; keep `-O2`/`-O3` for `--release`) + cache `probe_compiler_info` in `src/cc.rs`**  
   - **Effort:** Very Low (< 1 hour — pass `CompilerInfo` from `detect_compiler()` / skip probe unless `OptLevel::Hardened`, add `--opt`/dev default flag).  
   - **Impact:** Moderate (~30–47% faster `gcc` compile on `str_*`: `str_basic` 165.84 ms → 115.64 ms at `-O1` or 94.20 ms at `-Og`; `str_heavy` 237.08 ms → 164.91 ms at `-O1` or 124.56 ms at `-Og`; saves ~1 ms per build from duplicate `--version` probe).

---

## Artifacts
- Programs: `/tmp/phase_l_agents/l07/progs/{minimal_num,str_basic,str_heavy,multi_mod_lib,multi_mod_app}.isr`
- Emitted C: `/tmp/phase_l_agents/l07/out/{minimal_num,str_basic,str_heavy,multi_mod_app}.c`
- Raw timings: `/tmp/phase_l_agents/l07/bench_results.json`
