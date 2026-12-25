# HTTP Load Benchmark Methodology (`bench/http_load_bench.py`)

> **Status:** Methodology & reporting contract, plus one archived run (Windows/MSVC host) stored in
> [`http_baselines/windows_msvc_results.json`](./http_baselines/windows_msvc_results.json).
> Every unrun, missing, or failed target cell is reported as `N/A` with a reason.

This document defines the standardized methodology, equivalent target matrix, metrics schema, and honesty policy for comparing HTTP server performance across **Isurus**, **C99 (POSIX sockets)**, **Rust (`std::net`, plus optional Axum)**, and **Go (`net/http`)**, complementing the compute-focused harness in [`CROSS_LANG.md`](./CROSS_LANG.md) and [`cross_lang_bench.py`](./cross_lang_bench.py).

---

## 1. Methodology

### 1.1 Warmup
- Execute an unrecorded warmup phase before **every** `(target, connection_mode, concurrency)` cell.
- Recommended default: **`200` requests** (or **`1–2 s`** in duration mode) at the target concurrency level.
- Purpose: prime socket accept queues, loopback TCP buffers, CPU branch predictors, instruction caches, and runtime/allocator warm pools.
- Warmup errors are fatal for that cell (abort timing and mark the cell `N/A` with the error recorded).

### 1.2 Duration vs. Fixed Request Count
- Prefer **fixed request count** (default **`N = 2,000`–`10,000` requests per cell**) for deterministic denominators and reproducible CI runtimes.
- **Fixed duration** (e.g., **`10 s` per cell**) is supported for saturation/sustained-load runs.
- Whichever mode is used MUST be recorded explicitly in the JSON `meta` block (`mode`, `requests`, `duration_s`, `timeout_s`) and never mixed across columns in a single comparison table.
- Apply a strict per-request timeout (e.g., `5 s`) and server startup readiness probe timeout (e.g., `5 s`) so stalled servers cannot hang the harness.

### 1.3 Concurrency Matrix
Run every target across the same concurrency levels:

| Level | Concurrency (`c`) | What It Measures |
| --- | ---: | --- |
| Baseline | `1` | Single-client loopback round-trip latency and per-request overhead |
| Moderate | `16` | Concurrent connection handling, queueing, and moderate memory growth |
| High | `64` | Accept-queue pressure, scheduler/thread/goroutine contention, tail latency |
| Extended *(optional)* | `128` | Optional multi-core stress test (only on hosts with `>= 4` logical cores) |

### 1.4 Connection Mode: Keep-Alive vs. Connection-per-Request
Test and report **both modes separately** — never blend them into one row or ratio:

- **`keep-alive` (`Connection: keep-alive`)**: Measures steady-state HTTP/1.1 request framing, routing, and write throughput over reused TCP connections.
- **`close` (`Connection: close`)**: Measures full TCP lifecycle cost (`accept` → request/response → `close`), socket/fd churn, and allocator behavior under ephemeral connections.

**Loopback hygiene for `close` mode:**
- On Linux, high-rate connection-per-request benchmarks can exhaust ephemeral ports (`TIME_WAIT`). Check `sysctl net.ipv4.ip_local_port_range` and `sysctl net.ipv4.tcp_tw_reuse`, and bind servers with `SO_REUSEADDR`.
- Record any OS socket limit or kernel parameter anomalies in the report's `Notes` section.

### 1.5 Correctness Verification
Before and during every timed cell, verify:
- HTTP status code matches the expected status (e.g., `200 OK`).
- Response body matches the exact expected payload bytes across all targets (no truncated reads or empty responses).
- Track `ok_requests`, `error_requests`, and `non_2xx_requests`. A cell with non-zero errors is **invalid** for comparative speedup ratios.

### 1.6 Throughput & Latency Metrics
For each valid `(target, connection_mode, concurrency)` cell, record:
- **Throughput:** `req_per_s` (`ok_requests / elapsed_wall_s`).
- **Latency (ms):** `p50_ms`, `p95_ms`, `p99_ms`, and `max_ms` (measured with monotonic `time.perf_counter_ns()`).
- **Binary / Build:** clean compile time (`compile_ms`) and binary size (`binary_bytes`, displayed in KiB).

### 1.7 Memory (RSS) Measurement
Measure server Resident Set Size **externally** from the OS (never self-reported by the server):
- On Linux, read `/proc/<pid>/status`:
  - `VmRSS` (current resident set size, kB / KiB)
  - `VmHWM` (peak resident set size high-water mark, kB / KiB)
- Fallback on non-`/proc` systems: `ps -o rss= -p <pid>`.
- Capture three snapshots per target:
  1. **`rss_idle_kib`**: Immediately after startup readiness probe, before warmup.
  2. **`rss_peak_kib`**: Maximum observed `VmRSS` / `VmHWM` across all concurrency cells.
  3. **`rss_post_kib`**: After load completion and a brief quiescent pause (e.g., `0.5 s`) to highlight retained memory / leaks.

### 1.8 CPU Affinity & Frequency Governor Notes
- **CPU Affinity (`taskset`):**
  - When `nproc >= 2`, pin the **server** and **load generator** to disjoint logical CPUs (e.g., `taskset -c 0 <server>` and `taskset -c 1 <client>`) so client polling does not contend with the server event loop or worker thread.
  - Record logical core count and exact pinning flags in JSON metadata.
  - On single-core hosts, skip disjoint pinning and explicitly note `pinning: unavailable (1 logical core)`.
- **CPU Governor:**
  - Read `/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor` if present.
  - On dedicated bare-metal machines, set `performance` before benchmarking to avoid turbo/powersave jitter.
  - On shared CI runners (e.g., GitHub Actions `ubuntu-latest`), governor control is unavailable; record `governor: unavailable` and note that absolute numbers are runner-dependent and best compared **within the same run**.

### 1.9 Host & Toolchain Metadata
Match `cross_lang_bench.py` conventions by recording in both JSON and Markdown:
- `timestamp_utc` (ISO 8601 UTC)
- `platform` (`platform.platform()`)
- `cpu_model` (`/proc/cpuinfo` `model name`)
- `cpu_count` (`os.cpu_count()`)
- `cpu_governor` (value or `unavailable`)
- `cpu_affinity` (e.g., `server=0, client=1` or `none`)
- Exact compiler/runtime version strings (`--version` / `go version`) and exact compile commands.

---

## 2. Equivalent Target Matrix

All targets MUST implement the same HTTP/1.1 route(s), status code, `Content-Type`, `Content-Length`, and response body on `127.0.0.1:<port>`.

| Target ID | Language / Stack | Reference Build Command | Concurrency Model | Notes |
| --- | --- | --- | --- | --- |
| `isurus` | Isurus (stdlib / runtime HTTP server) | `isurus build --no-manifest --no-cache <src>.isr -o <bin>` | As implemented by Isurus runtime | Clean build flags match `CROSS_LANG.md`. |
| `c99` | C99 (POSIX sockets: `socket`/`bind`/`listen`/`accept`) | `cc -std=c99 -O2 -Wall -Wextra <src>.c -o <bin>` | Minimal POSIX baseline (note single-threaded vs pool/threads explicitly) | Zero third-party deps; matches `CROSS_LANG.md` C99 flags. |
| `rust-std` | Rust (`std::net::TcpListener`) | `rustc -O <src>.rs -o <bin>` | Minimal stdlib baseline (note thread-per-conn vs single-threaded explicitly) | Zero-dependency baseline; matches `CROSS_LANG.md` Rust flags. |
| `go-nethttp` | Go (`net/http`) | `go build -o <bin> <src>.go` | Goroutine-per-connection (`net/http` default); record `GOMAXPROCS` | Standard library HTTP server. |
| `rust-axum` *(optional)* | Rust (Axum + Tokio async runtime) | `cargo build --release --manifest-path <dir>/Cargo.toml` | Multi-threaded/single-threaded Tokio async runtime | **Optional template target only.** Not enabled by default; see note below. |

### Optional Axum Template Note
- `rust-std` (`rustc -O`) is the **primary** Rust comparison point because it requires no external crates and mirrors `cross_lang_bench.py`.
- If an async framework comparison is desired, add a standalone Cargo project template (e.g., `bench/http/rust_axum/`) using `axum` + `tokio` and opt in explicitly (e.g., `--include-axum` / workflow input `include_axum: true`).
- **Always label it `rust-axum`** and report it as its own row — never merge or substitute `rust-axum` results under `rust-std`.

---

## 3. Archived Run: Windows / MSVC Host

Source artifact: [`http_baselines/windows_msvc_results.json`](./http_baselines/windows_msvc_results.json), generated by `bench/http_load_bench.py --bin-dir ... --json ... --md ...` (timestamp `2026-12-23T16:16:34Z`).

- Host: `Windows-11-10.0.26300-SP0`, 12 logical CPUs, governor `unavailable`, affinity `none`
- Modes: `keep-alive` + `close`; concurrency: 1, 16, 64; requests/warmup: `1000`/`100`; timeout `5.0s`
- Servers: `isurus_server_reactor_v2.isr` (single-threaded reactor), `rust_server.rs` (`std::net`), `go_server.go` (`net/http`)
- All measured cells returned `200` only with `0` errors.

| Target | Mode | `c` | Req/s | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Errors | RSS Peak (KiB) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `isurus` | `keep-alive` | 1 | 7333.2 | 0.10 | 0.27 | 0.35 | 0.77 | 0 | 4932 |
| `isurus` | `keep-alive` | 16 | 6402.8 | 1.91 | 5.91 | 7.87 | 26.32 | 0 | 5012 |
| `isurus` | `keep-alive` | 64 | 4281.6 | 5.46 | 20.99 | 32.20 | 57.74 | 0 | 5028 |
| `isurus` | `close` | 1 | 74.0 | 15.35 | 16.40 | 24.92 | 27.64 | 0 | 5028 |
| `isurus` | `close` | 16 | 2725.2 | 5.37 | 9.48 | 13.61 | 21.21 | 0 | 5028 |
| `isurus` | `close` | 64 | 1443.3 | 34.32 | 73.96 | 100.50 | 146.27 | 0 | 5028 |
| `c99` | `keep-alive` | 1 | N/A | N/A | N/A | N/A | N/A | N/A | N/A |
| `c99` | `keep-alive` | 16 | N/A | N/A | N/A | N/A | N/A | N/A | N/A |
| `c99` | `keep-alive` | 64 | N/A | N/A | N/A | N/A | N/A | N/A | N/A |
| `c99` | `close` | 1 | N/A | N/A | N/A | N/A | N/A | N/A | N/A |
| `c99` | `close` | 16 | N/A | N/A | N/A | N/A | N/A | N/A | N/A |
| `c99` | `close` | 64 | N/A | N/A | N/A | N/A | N/A | N/A | N/A |
| `rust-std` | `keep-alive` | 1 | 75.6 | 15.31 | 16.37 | 23.45 | 27.04 | 0 | 4988 |
| `rust-std` | `keep-alive` | 16 | 2734.4 | 5.05 | 10.85 | 20.18 | 21.98 | 0 | 4988 |
| `rust-std` | `keep-alive` | 64 | 1600.5 | 35.27 | 54.81 | 63.64 | 77.46 | 0 | 4988 |
| `rust-std` | `close` | 1 | 75.4 | 15.30 | 16.46 | 25.15 | 26.83 | 0 | 4988 |
| `rust-std` | `close` | 16 | 2138.5 | 6.96 | 11.55 | 14.35 | 20.75 | 0 | 4948 |
| `rust-std` | `close` | 64 | 1146.7 | 47.43 | 73.83 | 86.03 | 102.09 | 0 | 4948 |
| `go-nethttp` | `keep-alive` | 1 | 88.4 | 14.51 | 25.77 | 27.80 | 33.62 | 0 | 18868 |
| `go-nethttp` | `keep-alive` | 16 | 1640.3 | 8.81 | 16.85 | 26.17 | 37.10 | 0 | 20808 |
| `go-nethttp` | `keep-alive` | 64 | 889.0 | 52.95 | 113.28 | 151.90 | 218.43 | 0 | 22116 |
| `go-nethttp` | `close` | 1 | 72.4 | 15.35 | 16.59 | 23.39 | 26.81 | 0 | 22456 |
| `go-nethttp` | `close` | 16 | 2188.6 | 6.88 | 12.19 | 14.05 | 18.38 | 0 | 22280 |
| `go-nethttp` | `close` | 64 | 1081.9 | 44.64 | 89.15 | 110.96 | 138.88 | 0 | 22960 |

Unrun cells are `N/A` in the artifact with a machine-readable `reason` (targets: `c99`). On this host the `c99` baseline is unavailable because `c99_server.c` uses POSIX sockets.

Caveats (per section 4.7): single host, no CPU governor control, Python-thread load generator; absolute numbers are host-dependent and only comparable within this table. `rust-std` and `go-nethttp` always send `Connection: close`, so their `keep-alive` rows do not benefit from connection reuse.
## 4. Exact Honesty Policy

1. **Zero fabricated numbers:** Never invent, estimate, interpolate, extrapolate, or copy forward benchmark numbers from prior versions or other machines.
2. **Explicit `N/A` for unrun targets:** Any target or cell that was not executed, lacked a toolchain (e.g., `go` or `rustc` missing), failed to compile, crashed, or exceeded timeout MUST be rendered as `N/A` with a short machine-readable reason (`not_run`, `missing_toolchain`, `compile_error`, `runtime_error`, `timeout`).
3. **No mixed-mode comparisons:** Never compute ratios across different connection modes (`keep-alive` vs. `close`), different payload sizes, different concurrency levels, or different run hosts/timestamps.
4. **No error-tainted ratios:** Comparative throughput/latency ratios (e.g., `Isurus / C99`, `Isurus / Rust`, `Isurus / Go`) may be computed **only** when both targets completed the cell with `0` errors and `100%` expected status/body match.
5. **No hidden framework conflation:** Keep bare standard-library baselines (`c99`, `rust-std`) distinct from async/framework templates (`rust-axum`) and GC/goroutine runtimes (`go-nethttp`).
6. **Artifact traceability:** Every published Markdown report MUST be generated directly from an archived JSON results artifact emitted by `bench/http_load_bench.py`, preserving the exact UTC timestamp, host info, compiler versions, and compile flags.
7. **Report shared-runner variance:** On virtualized CI runners where CPU governor and noisy-neighbor isolation cannot be guaranteed, state that caveat prominently and avoid claiming statistically significant micro-differences from a single run.

---

## 5. Multi-Worker Isurus vs. Go (`net/http`) & Rust (`std::net` / `axum`) Run (2026-12-25)

Source artifact: [`http_baselines/backend_stack_results.json`](./http_baselines/backend_stack_results.json), generated by `bench/http_load_bench.py --bin-dir target/http_bench_bins --isurus target/release/isurus.exe --rustc rustc --go go --mode both --concurrency 1,16,64 --requests 2000 --warmup 200 --include-axum --json bench/http_baselines/backend_stack_results.json` (timestamp `2026-12-25T11:26:02Z`).

- Host: `Windows-11-10.0.26300-SP0`, `Intel64 Family 6 Model 186 Stepping 3, GenuineIntel`, 12 logical CPUs, governor `unavailable`, affinity `none`
- Versions:
  - `isurus`: `isurus 3.2.0 (e9a8140 2026-12-25)` (`isurus build --no-manifest --no-cache`)
  - `go`: `go version go1.24.1 windows/amd64` (`go build`)
  - `rustc`: `rustc 1.96.1 (31fca3adb 2026-06-26)` (`rustc -O` for `rust-std`; `cargo build --release` for `rust-axum`)
  - `cc`: `unavailable` (`c99_server.c` uses POSIX sockets; marked `N/A`)
- Modes: `keep-alive` + `close`; concurrency: `1`, `16`, `64`; requests/warmup: `2000` / `200`; timeout `5.0s`
- Servers:
  - `isurus`: `bench/http_baselines/isurus_server_workers.isr` (8 worker threads via `scope { spawn ... }`, each running its own `reactor_*` loop over the shared non-blocking listener fd, supporting both `keep-alive` and `close`)
  - `go-nethttp`: `bench/http_baselines/go_server.go` (goroutine-per-connection `net/http` with standard HTTP/1.1 `keep-alive` and `close` support)
  - `rust-std`: `bench/http_baselines/rust_server.rs` (single-threaded `std::net::TcpListener`, always sends `Connection: close`)
  - `rust-axum`: `bench/http_baselines/rust_axum/` (`axum 0.7` + `tokio 1` `rt-multi-thread`, supporting both `keep-alive` and `close`)
- All measured cells returned `200` only with `0` errors.

| Target | Mode | `c` | Req/s | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Errors | RSS Peak (KiB) | Note |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `isurus` | `keep-alive` | 1 | 2475.6 | 0.34 | 0.67 | 0.81 | 1.96 | 0 | 5084 | |
| `isurus` | `keep-alive` | 16 | 4129.8 | 3.24 | 8.20 | 10.53 | 17.45 | 0 | 5116 | |
| `isurus` | `keep-alive` | 64 | 3834.2 | 9.92 | 28.89 | 38.13 | 61.96 | 0 | 5336 | |
| `isurus` | `close` | 1 | 299.4 | 2.29 | 6.11 | 22.95 | 32.19 | 0 | 5372 | |
| `isurus` | `close` | 16 | 1814.7 | 8.21 | 12.92 | 16.21 | 19.44 | 0 | 5376 | |
| `isurus` | `close` | 64 | 1659.0 | 31.18 | 55.12 | 65.35 | 77.98 | 0 | 5412 | |
| `c99` | `keep-alive` | 1 | N/A | N/A | N/A | N/A | N/A | N/A | N/A | not_run (binary missing) |
| `c99` | `keep-alive` | 16 | N/A | N/A | N/A | N/A | N/A | N/A | N/A | not_run (binary missing) |
| `c99` | `keep-alive` | 64 | N/A | N/A | N/A | N/A | N/A | N/A | N/A | not_run (binary missing) |
| `c99` | `close` | 1 | N/A | N/A | N/A | N/A | N/A | N/A | N/A | not_run (binary missing) |
| `c99` | `close` | 16 | N/A | N/A | N/A | N/A | N/A | N/A | N/A | not_run (binary missing) |
| `c99` | `close` | 64 | N/A | N/A | N/A | N/A | N/A | N/A | N/A | not_run (binary missing) |
| `rust-std` | `keep-alive` | 1 | 213.8 | 2.08 | 20.87 | 26.29 | 51.72 | 0 | 4976 | |
| `rust-std` | `keep-alive` | 16 | 1946.8 | 7.16 | 15.97 | 23.89 | 30.59 | 0 | 4976 | |
| `rust-std` | `keep-alive` | 64 | 1499.1 | 30.33 | 46.84 | 53.29 | 71.89 | 0 | 4976 | |
| `rust-std` | `close` | 1 | 155.6 | 2.10 | 21.46 | 27.26 | 38.85 | 0 | 4976 | |
| `rust-std` | `close` | 16 | 2520.9 | 5.70 | 9.02 | 25.26 | 28.96 | 0 | 4976 | |
| `rust-std` | `close` | 64 | 2067.4 | 28.01 | 42.33 | 48.56 | 59.20 | 0 | 4976 | |
| `go-nethttp` | `keep-alive` | 1 | 2081.2 | 0.39 | 0.93 | 2.17 | 5.15 | 0 | 18816 | |
| `go-nethttp` | `keep-alive` | 16 | 3232.3 | 4.34 | 9.39 | 14.84 | 40.84 | 0 | 21728 | |
| `go-nethttp` | `keep-alive` | 64 | 2952.7 | 13.72 | 35.80 | 50.36 | 87.18 | 0 | 22736 | |
| `go-nethttp` | `close` | 1 | 172.6 | 1.73 | 19.89 | 26.06 | 28.38 | 0 | 22896 | |
| `go-nethttp` | `close` | 16 | 2029.9 | 7.58 | 11.51 | 13.60 | 17.68 | 0 | 22048 | |
| `go-nethttp` | `close` | 64 | 1996.2 | 28.46 | 47.96 | 60.27 | 78.81 | 0 | 22956 | |
| `rust-axum` | `keep-alive` | 1 | 3301.4 | 0.28 | 0.45 | 0.61 | 2.30 | 0 | 6448 | |
| `rust-axum` | `keep-alive` | 16 | 4969.4 | 2.77 | 6.62 | 8.50 | 11.47 | 0 | 7120 | |
| `rust-axum` | `keep-alive` | 64 | 3944.4 | 9.84 | 28.98 | 43.23 | 68.13 | 0 | 8524 | |
| `rust-axum` | `close` | 1 | 124.6 | 2.27 | 21.00 | 26.47 | 28.51 | 0 | 7540 | |
| `rust-axum` | `close` | 16 | 3379.9 | 4.52 | 7.18 | 8.56 | 10.63 | 0 | 7484 | |
| `rust-axum` | `close` | 64 | 3149.9 | 17.76 | 30.67 | 36.65 | 45.93 | 0 | 7856 | |

Fairness & Caveats (per section 4):
- `go-nethttp` (`bench/http_baselines/go_server.go`) was updated to omit forcing `Connection: close`, so Go's `net/http` handles HTTP/1.1 `keep-alive` and `close` fairly according to the client request.
- `rust-std` (`bench/http_baselines/rust_server.rs`) is a minimal single-threaded `std::net` baseline that always sends `Connection: close`, so its `keep-alive` rows do not reuse connections.
- `c99` (`bench/http_baselines/c99_server.c`) uses POSIX sockets and no C99 POSIX toolchain is available on this Windows host, so all `c99` cells are `N/A` (`not_run (binary missing)`).
- Single Windows host, no CPU governor control, and Python-thread load generator (`http.client`); absolute numbers are host-dependent and only comparable within this run.
