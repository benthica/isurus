# Phase D #13 — `v32_rest_api` Emitted C Bloat Audit (Q06)

- **Repo (read-only):** `/tmp/isurus_320` (HEAD `cdd0c84`, Wave P merged)
- **Source:** `examples/v32_rest_api.isr` (209 lines, 6,029 bytes)
- **Emitted C:** `/tmp/phase_q_agents/q06/v32_rest_api.c` (`7,326` lines, `255,218` bytes)
- **Reference (`docs/audits/phase_d13_wave_o_bench.md`):** dev `-O1` `288.05 ms` (standalone `gcc -O1` `281.91 ms`), release `-O3` `995.50 ms` (standalone `gcc -O3` `1,008.73 ms`)
- **Fresh measured compile timings (this session, `gcc -c /tmp/phase_q_agents/q06/v32_rest_api.c`, 1 warmup + 3 runs):**
  - `gcc -O1`: median **`271.0 ms`** `[269.3..276.3]`
  - `gcc -O3`: median **`993.0 ms`** `[987.3..1003.4]`

---

## 1. GCC `-ftime-report` Bottleneck Summary (`v32_rest_api.c`)

Measured via `gcc {-O1,-O3} -ftime-report -c /tmp/phase_q_agents/q06/v32_rest_api.c`:

| Phase | `-O1` (wall / GGC) | `-O3` (wall / GGC) | Notes |
|---|---|---|---|
| `phase parsing` | `0.13s (31%)` / `6,422k (40%)` | `0.16s (13%)` / `6,422k (16%)` | Fixed cost of lexing/parsing 7,326 lines of header-only `static inline` C |
| `phase opt and generate` | `0.29s (69%)` / `8,434k (52%)` | **`1.08s (87%)` / `30M (80%)`** | Dominates release compile time |
| `callgraph functions expansion` | `0.25s (60%)` / `6,014k (37%)` | **`0.97s (78%)` / `27M (71%)`** | Single dominant pass (`3.88×` worse at `-O3` than `-O1`) |
| `callgraph ipa passes` | `0.04s (10%)` / `1,483k (9%)` | `0.10s (8%)` / `2,592k (7%)` | IPA inlining heuristics / summary / splitting |
| **TOTAL** | **`0.42s` (`0.29s` usr, `0.09s` sys) / `15M`** | **`1.24s` (`1.02s` usr, `0.14s` sys) / `38M`** | Single `-ftime-report` invocation (includes instrumentation overhead) |

*(Note: `parse` GGC is identical at `-O1` and `-O3` (`6,422k`); the extra `23M` GGC and `0.81s` wall at `-O3` come overwhelmingly from `callgraph functions expansion` + `ipa passes`.)*

---

## 2. Exact Line & Byte Breakdown per Section

Top `#define ISURUS_RT_*` emitted at lines 1–8:
- `ISURUS_RT_SLIM 1`
- `ISURUS_RT_NEED_DECEPTION 1`
- `ISURUS_RT_NEED_CRYPTO 1`
- `ISURUS_RT_NEED_SIGNALS_V21 1`
- `ISURUS_RT_NEED_TCP_V22 1`
- `ISURUS_RT_NEED_REGEX_TIME_V24 1`
- `ISURUS_RT_NEED_STDLIB_V26 1`
- `ISURUS_RT_NEED_HTTP_WS_T2 1`

Measured from exact `/* === ISURUS_RT_SEC:*_BEGIN === */` .. `_END` markers:

| Section | Line Range | Lines | % Lines | Bytes | % Bytes | `static inline` Defs (Reach / Total) | Unreachable `static inline` Lines / Bytes |
|---|---|---:|---:|---:|---:|---:|---:|
| `TOP_DEFINES` | `L1-L8` | 8 | 0.1% | 274 | 0.1% | — | — |
| `CORE` (unguarded inside `ISURUS_RT_H`) | `L9-L4643` | **2,915** | **39.8%** | **95,773** | **37.5%** | 29 / 198 | 2,103 L / 72,997 B |
| `DECEPTION` | `L2874-L3180` | 307 | 4.2% | 10,759 | 4.2% | **0 / 14** | 261 L / 9,784 B |
| `CRYPTO` | `L3181-L3631` | 451 | 6.2% | 17,815 | 7.0% | **0 / 20** | 414 L / 17,021 B |
| `SIGNALS_V21` | `L3680-L3801` | 122 | 1.7% | 4,198 | 1.6% | 4 / 8 | 33 L / 1,119 B |
| `TCP_V22` | `L3802-L4123` | 322 | 4.4% | 11,270 | 4.4% | 6 / 9 | 118 L / 4,526 B |
| `REGEX_TIME_V24` | `L4124-L4641` | 518 | 7.1% | 19,246 | 7.5% | **0 / 13** | 456 L / 17,942 B |
| **`STDLIB_V26`** | `L4644-L6213` | **1,570** | **21.4%** | **53,718** | **21.0%** | **7 / 61** | **1,320 L / 46,044 B** |
| `HTTP_WS_T2` | `L6214-L6666` | 453 | 6.2% | 15,995 | 6.3% | 7 / 23 | 290 L / 10,414 B |
| `GENERATED_TYPES_BOILERPLATE` | `L6667-L6811` | 145 | 2.0% | 6,463 | 2.5% | 1 / 29 | 84 L / 3,872 B |
| `USER_FUNCTIONS` (`isurus_fn_*` + `main`) | `L6812-L7326` | 515 | 7.0% | 19,707 | 7.7% | — | — |
| **TOTAL** | `L1-L7326` | **7,326** | **100.0%** | **255,218** | **100.0%** | **54 / 375** *(358 unique)* | **5,079 L / 183,719 B** |

*Key finding:*
- Actual user code (`USER_FUNCTIONS`) is only **515 lines (7.0%)**.
- Out of **375 `static inline` definitions** (358 unique names; 17 platform-variant duplicates from `#ifdef _WIN32`/`#else`), only **54 definitions (789 L, 30,009 B)** are transitively reachable from `USER_FUNCTIONS` (`25` direct call targets).
- **321 definitions (5,079 L, 183,719 B)** are **unreachable** from `v32_rest_api` user code.
- **3 entire optional sections** — `DECEPTION` (`307 L / 10,759 B`), `CRYPTO` (`451 L / 17,815 B`), and `REGEX_TIME_V24` (`518 L / 19,246 B`) — have **0 reachable functions** from `v32_rest_api`, totaling **`1,276 lines` (`17.4%` of the file) and `47,820 bytes` (`18.7%` of the file)** of pure dead code!

*(Note: `STDLIB_V26` is split internally by banner comments into: JSON helpers `L4650-L5263` (614 L, 0 used), CLI flag helpers `L5264-L5330` (67 L, 0 used), UTC datetime `L5331-L5501` (171 L, 0 used), and "Remaining Practical Stdlib Helpers" `L5502-L6213` (712 L: `fs_list_dir`, CSV/TOML, TZ, HTTP router, WebSocket).)*

---

## 3. Verified Cross-Section Coupling (Why Dead Sections Were Pulled In)

In `src/codegen_c.rs:287-293`, the transitive closure unconditionally couples sections:
```rust
("HTTP_WS_T2", &["DECEPTION", "STDLIB_V26"]),
("STDLIB_V26", &["CRYPTO", "SIGNALS_V21", "REGEX_TIME_V24"]),
("ASYNC_REACTOR_V24", &["CRYPTO", "TCP_V22"]),
("TCP_V22", &["SIGNALS_V21"]),
("PQC_ENV", &["CRYPTO"]),
```
Removing `DECEPTION`, `CRYPTO`, and `REGEX_TIME_V24` from `v32_rest_api.c` and running `gcc -O1 -c` proved the exact **unused** coupling edges (via GCC errors/warnings):
1. **`HTTP_WS_T2` → `DECEPTION`:** Solely `isurus_tarpit_new` / `isurus_tarpit_tick` / `isurus_tarpit_close` referencing `isurus_tarpit_state`, `isurus_tarpit_init`, `isurus_tarpit_step`, `ISURUS_TARPIT_DONE`, `ISURUS_TARPIT_DRIP`.
2. **`STDLIB_V26` → `CRYPTO`:** Solely `isurus_raw_ws_decode_frame` calling `isurus_hex_decode`.
3. **`STDLIB_V26` → `REGEX_TIME_V24`:** Solely `isurus_raw_time_format_utc` / `isurus_raw_time_parse_utc` calling `isurus_civil_from_days`, `isurus_days_from_civil`, `isurus_write_4d`, `isurus_write_2d`, `isurus_parse_nd`, plus `isurus_raw_ws_decode_frame` calling `isurus_utf8_decode_strict`.

---

## 4. Top 20 Largest `static inline` Functions (and Reachability)

| Rank | Function | Lines | Bytes | Reachable? | Section | Range |
|---:|---|---:|---:|:---:|---|---|
| 1 | `isurus_regex_match` | 252 | 9,965 | no | `REGEX_TIME_V24` | `L4285-L4536` |
| 2 | `isurus_raw_json_get` | 154 | 5,363 | no | `CORE` | `L1435-L1588` |
| 3 | `isurus_raw_https_curl` | 115 | 4,443 | no | `CORE` | `L2517-L2631` |
| 4 | `isurus_raw_http_request` | 105 | 4,040 | no | `CORE` | `L2633-L2737` |
| 5 | `isurus_str_replace` | 90 | 3,074 | no | `CORE` | `L1250-L1339` |
| 6 | `isurus_raw_ws_decode_frame` | 82 | 2,201 | no | `STDLIB_V26` | `L6129-L6210` |
| 7 | `isurus_poly1305_mac` | 80 | 3,683 | no | `CRYPTO` | `L3435-L3514` |
| 8 | `isurus_sha256_transform` | 77 | 2,913 | no | `DECEPTION` | `L2901-L2977` |
| 9 | `isurus_raw_fs_list_dir` | 75 | 2,496 | no | `STDLIB_V26` | `L5510-L5584` |
| 10 | **`isurus_http_route_match_impl`** | **66** | **2,585** | **YES** | `STDLIB_V26` | `L5912-L5977` |
| 11 | `isurus_raw_http_serve_once` | 65 | 2,323 | no | `CORE` | `L1591-L1655` |
| 12 | `isurus_tcp_connect_timeout` | 63 | 2,814 | no | `TCP_V22` | `L3896-L3958` |
| 13 | `isurus_str_concat_take` | 63 | 2,787 | no | `CORE` | `L1121-L1183` |
| 14 | `isurus_blake2b_compress` | 61 | 2,530 | no | `CRYPTO` | `L3217-L3277` |
| 15 | `isurus_raw_time_parse_utc` | 60 | 2,786 | no | `STDLIB_V26` | `L5399-L5458` |
| 16 | `isurus_raw_time_format_utc` | 59 | 2,111 | no | `STDLIB_V26` | `L5339-L5397` |
| 17 | `isurus_trace_replay_next` | 54 | 1,688 | no | `CORE` | `L906-L959` |
| 18 | `isurus_raw_proc_run` | 54 | 1,173 | no | `CORE` | `L2422-L2475` |
| 19 | `isurus_raw_fs_write_atomic` | 52 | 1,943 | no | `CORE` | `L2363-L2414` |
| 20 | `isurus_raw_toml_encode_kv` | 51 | 2,054 | no | `STDLIB_V26` | `L5755-L5805` |

*Notable observation:* **19 of the top 20 largest `static inline` functions are completely unreachable** from `v32_rest_api`! Only #10 `isurus_http_route_match_impl` (66 L) is called — alongside medium reachable helpers such as `isurus_tcp_listen_addr` (43 L), `isurus_str_own_cap` (42 L), `isurus_str_own` (39 L), `isurus_raw_tcp_write_all_timeout` (38 L), and `isurus_str_dec` (35 L).

---

## 5. Top 3 Actionable Follow-Up Cuts

### Cut 1: Split `STDLIB_V26` and `HTTP_WS_T2` into Fine-Grained Sections (Break False Transitive Closure)
- **What:**
  1. Split `STDLIB_V26` (`1,570 L / 53,718 B`) along its existing internal sub-sections into `STDLIB_JSON`, `STDLIB_CLI`, `STDLIB_TIME`, `STDLIB_FS_CSV_TOML`, `HTTP_ROUTER`, and `WS_CODEC`.
  2. Split `isurus_tarpit_{new,tick,close}` out of `HTTP_WS_T2` into `DECEPTION` (or a new `TARPIT_T2` section).
  3. Update `deps` in `src/codegen_c.rs:287-293` so:
     - `WS_CODEC` (not `HTTP_ROUTER` or `HTTP_WS_T2`) depends on `CRYPTO` and `REGEX_TIME_V24`.
     - `STDLIB_TIME` (not `STDLIB_V26`) depends on `REGEX_TIME_V24`.
     - `TARPIT_T2` (not `HTTP_WS_T2`) depends on `DECEPTION`.
- **Expected emitted-C reduction on `v32_rest_api.c` (measured byte/line footprint):**
  - Drops `DECEPTION` (307 L), `CRYPTO` (451 L), `REGEX_TIME_V24` (518 L), unused `STDLIB_V26` sub-sections (~1,320 L of `static inline` fns), and unused `WS_CODEC`/tarpit parts of `HTTP_WS_T2` (~290 L) — eliminating **~2,886 lines (~39% of the entire emitted file)** cleanly at codegen time with zero runtime behavior change.

### Cut 2: Move Heavy Unguarded `CORE` Functions Out of `CORE` into Optional `ISURUS_RT_SEC:*` Sections
- **What:** Gate the large non-essential `static inline` helpers currently sitting unguarded inside `CORE` (`L9-L4643`, `2,915 L / 95,773 B`), where **169 of 198 defs (2,103 L, 72,997 B)** are unreachable by `v32_rest_api`:
  - `NET_HTTP_CLIENT`: `isurus_raw_https_curl` (115 L), `isurus_raw_http_request` (105 L)
  - `HTTP_SERVE_CORE`: `isurus_raw_http_serve_once` (65 L), `isurus_raw_http_serve_n` (49 L)
  - `JSON_CORE`: `isurus_raw_json_get` (154 L)
  - `FS_PROC_CORE`: `isurus_raw_proc_run` (54 L), `isurus_raw_fs_write_atomic` (52 L), `isurus_raw_fs_append` (32 L)
  - `TRACE_CORE`: `isurus_trace_replay_next` (54 L)
  - `STR_EXTRA`: `isurus_str_replace` (90 L), `isurus_str_concat_take` (63 L)
- **Why:** Cuts parse/GGC baseline for **every** Isurus program (not just `v32_rest_api`).

### Cut 3: Precompile Cold/Large Runtime Helpers into a Static Object (`libisurus_rt.a`) or Drop `inline` on Big Helpers
- **Why (from `-ftime-report`):** Even after Cuts 1 & 2 remove dead code, **78% of `-O3` wall time (`0.97s / 1.24s`) is `callgraph functions expansion`** on the **reachable** functions (not just parsing).
- **What:**
  1. Quick low-risk step: Change large reachable helpers (`isurus_http_route_match_impl` 66 L, `isurus_tcp_listen_addr` 43 L, `isurus_str_own_cap` 42 L, `isurus_str_own` 39 L, `isurus_raw_tcp_write_all_timeout` 38 L) from `static inline` to out-of-line (or `__attribute__((noinline))` / cold TU), keeping only tiny hot primitives (`isurus_str_eq`, `isurus_str_dec` fast-path, `isurus_frame_push/pop`) `static inline`.
  2. Structural step (matches Wave O recommendation): Split `runtime/isurus_rt.h` declarations from definitions and link a cached precompiled `libisurus_rt.a` / `.o` built once per compiler/flag set.

---

## 6. Verification & Scope Check
- `/tmp/isurus_320` remained strictly read-only (no files modified).
- Outputs written solely to `/tmp/phase_q_agents/q06/`: `v32_rest_api.c`, `analyze_v32.py`, `analyze_v32_exact.py`, `gcc_o3_ftime.txt`, `gcc_o1_ftime.txt`, `phase_d13_v32_bloat_audit.md`.
- Note on unverified/skipped ablation: Stripping `DECEPTION`/`CRYPTO`/`REGEX_TIME_V24` without splitting `STDLIB_V26`/`HTTP_WS_T2` failed compilation (expected — proved the exact 3 coupling edges listed in Section 3), so no fabricated post-cut timing is claimed.
