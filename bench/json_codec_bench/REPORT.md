# JSON Object Serialization & Escaping Micro-Benchmark Report (c04)

## Environment
- Host / OS: `Linux ace 6.12.105+ #1 SMP Sat Sep 19 19:37:41 UTC 2026 x86_64 GNU/Linux` (2 vCPU)
- Isurus: `v3.2.0` (`/tmp/isurus_320/target/release/isurus`, read-only repo untouched)
- C compiler: `gcc (Debian 12.2.0-14+deb12u1) 12.2.0` (`-O2 -std=c99`)
- Rust compiler: `rustc 1.100.1 (20ddd0171 2026-11-25)` (`-O`)
- Harness: `Python 3.11.2` using `os.fork()` + `os.execv()` + `os.wait4()` (`time.perf_counter_ns()` wall time, `ru_utime`, `ru_stime`, `ru_maxrss` peak RSS in KiB)

## Workload
Each benchmark serializes `N = 50,000` JSON objects with string escaping, integer formatting, and boolean encoding:
- Input message: `"hello \"world\"\\line1\nline2\t\r\n"`
- Fields: `msg` (escaped string), `count` (`i = 0..49999`), `active` (`(i % 2) == 0`)
- Sample output (`i = 0`): `{"msg":"hello \"world\"\\line1\nline2\t\r\n","count":0,"active":true}`
- Verification checksum: sum of byte lengths across all 50,000 serialized objects. Every binary and every run produced the identical checksum **`3663890`**.
- Protocol: **1 warmup + 5 timed runs** per binary.

## Implementations Compared
| Variant | Source | Build Command | Binary Size | Allocation Strategy |
|---|---|---|---|---|
| `isurus_emit_c` | `bench_isurus.isr` + verbatim copy `json_codec.isr` | `isurus emit-c bench_isurus.isr > bench_isurus.c && gcc -O2 -std=c99 bench_isurus.c -o bench_isurus -lpthread -lm` | 51 KiB (`bench_isurus.c`: 232 KiB) | Isurus `json_codec` (`json_object_3`, `json_field_str`, `json_field_i64`, `json_field_bool`) |
| `c99_alloc` | `bench_c99_alloc.c` | `gcc -O2 -std=c99 -Wall -Wextra bench_c99_alloc.c -o bench_c99_alloc` | 16 KiB | Hand-written C99; 1 `malloc` + `free` per object |
| `c99_buf` | `bench_c99_buf.c` | `gcc -O2 -std=c99 -Wall -Wextra bench_c99_buf.c -o bench_c99_buf` | 16 KiB | Hand-written C99; caller-provided 256-byte stack buffer (zero alloc) |
| `rust_alloc` | `bench_rust_alloc.rs` | `rustc -O bench_rust_alloc.rs -o bench_rust_alloc` | 4.3 MiB | Hand-written Rust; `String::with_capacity` per object |
| `rust_buf` | `bench_rust_buf.rs` | `rustc -O bench_rust_buf.rs -o bench_rust_buf` | 4.3 MiB | Hand-written Rust; single reused `String::with_capacity(256)` |

## Measured Results (`N = 50,000` objects, 1 warmup + 5 timed runs)

| Variant | Median Wall (ms) | Mean Wall (ms) | Stdev (ms) | Min / Max (ms) | Median Ops/sec | Speedup vs Isurus | User (ms) | Sys (ms) | Peak RSS Median / Max (KiB) | Checksum |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `isurus_emit_c` | 152.480 | 154.453 | 5.901 | 148.770 / 164.052 | 327,911 | 1.00x | 111.953 | 40.506 | 33,848 / 33,852 | `3663890` |
| `c99_alloc` | 6.239 | 6.234 | 0.066 | 6.151 / 6.329 | 8,014,313 | 24.44x | 5.024 | 0.989 | 4,656 / 4,660 | `3663890` |
| `c99_buf` | 4.365 | 4.392 | 0.155 | 4.221 / 4.635 | 11,453,468 | 34.93x | 3.174 | 1.058 | 4,660 / 4,660 | `3663890` |
| `rust_alloc` | 5.451 | 5.443 | 0.077 | 5.329 / 5.535 | 9,172,634 | 27.97x | 4.272 | 1.048 | 4,660 / 4,660 | `3663890` |
| `rust_buf` | 4.950 | 4.999 | 0.167 | 4.861 / 5.287 | 10,100,914 | 30.80x | 3.853 | 0.948 | 4,672 / 4,672 | `3663890` |

### Raw Per-Run Wall Times (ms)
- `isurus_emit_c`: `[164.052, 155.608, 148.770, 151.354, 152.480]`
- `c99_alloc`: `[6.239, 6.151, 6.201, 6.252, 6.329]`
- `c99_buf`: `[4.422, 4.635, 4.365, 4.314, 4.221]`
- `rust_alloc`: `[5.451, 5.535, 5.329, 5.482, 5.418]`
- `rust_buf`: `[4.917, 4.980, 5.287, 4.950, 4.861]`

Raw structured output is saved in `/tmp/phase_a_agents/c04/results_n50k.json`.

## Root-Cause Analysis (from emitted C in `/tmp/phase_a_agents/c04/json_codec_lib.c` and `bench_isurus.c`)
1. **Per-concatenation heap allocation + mutex-locked RC hash table**: `isurus_str_concat()` allocates via `malloc(la + lb + 1)` and calls `isurus_str_own(out)`, which acquires `isurus_str_rc_lock()` and probes/inserts into the global `isurus_str_rc_tab` hash table. Building a single 3-field object via `json_codec` (`json_object_3` -> `json_field_*` -> `json_str` -> `str_concat`) chains many intermediate `str_concat` calls per iteration.
2. **Arena-tracked escaping allocations**: `isurus_json_escape()` calls `isurus_arena_track(malloc(cap))` for every escaped string (both keys and values), which keeps allocations tracked in memory and explains both the **40.506 ms kernel/sys time** and the **33,852 KiB peak RSS** (~7.3x higher than C99/Rust's ~4,660 KiB).
3. **Methodology caveat**: Because `wait4` measures end-to-end process lifetime (including `fork`/`exec` startup overhead of ~1 ms), the 4.365 ms–6.239 ms C99/Rust totals include process launch overhead; their pure in-loop serialization throughput is higher than the reported end-to-end ops/sec. `isurus_emit_c` at 152.480 ms is overwhelmingly dominated by JSON serialization and runtime allocator/RC overhead.
