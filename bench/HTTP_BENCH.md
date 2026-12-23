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

Source artifact: [`http_baselines/windows_msvc_results.json`](./http_baselines/windows_msvc_results.json).
Host: Windows, MSVC 2022 BuildTools, `rustc`/`go` on PATH, no POSIX C toolchain.
`isurus` target = `bench/http_baselines/isurus_server_reactor_v2.isr` (single-threaded reactor, port `18380`).
Requests: `1000` (`close`) / `2000` (`keep-alive`); warmup `100` / `200`. All measured cells had `0` errors and `200` status only.

| Target | Mode | `c` | Req/s | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Errors | RSS Idle (KiB) | RSS Peak (KiB) | Compile (ms) | Binary (KiB) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `isurus` | `keep-alive` | 1 | 5606.3 | 0.14 | 0.29 | 0.37 | 12.51 | 0 | N/A¹ | N/A¹ | N/A² | N/A² |
| `isurus` | `keep-alive` | 16 | 7314.8 | 1.89 | 4.70 | 6.50 | 11.17 | 0 | N/A¹ | N/A¹ | N/A² | N/A² |
| `isurus` | `keep-alive` | 64 | 6438.3 | 5.49 | 17.09 | 24.01 | 37.61 | 0 | N/A¹ | N/A¹ | N/A² | N/A² |
| `isurus` | `close` | 1 | 75.0 | 15.34 | 16.42 | 21.04 | 27.09 | 0 | N/A¹ | N/A¹ | N/A² | N/A² |
| `isurus` | `close` | 16 | 4239.6 | 3.57 | 5.62 | 6.54 | 8.13 | 0 | N/A¹ | N/A¹ | N/A² | N/A² |
| `isurus` | `close` | 64 | 3150.4 | 15.12 | 30.05 | 36.14 | 44.15 | 0 | N/A¹ | N/A¹ | N/A² | N/A² |
| `rust-std` | `close` | 1 | 78.1 | 15.28 | 16.42 | 24.34 | 26.51 | 0 | N/A¹ | N/A¹ | N/A² | N/A² |
| `rust-std` | `close` | 16 | 3498.4 | 4.37 | 6.41 | 7.97 | 10.21 | 0 | N/A¹ | N/A¹ | N/A² | N/A² |
| `rust-std` | `close` | 64 | 3154.3 | 16.71 | 26.56 | 30.47 | 35.66 | 0 | N/A¹ | N/A¹ | N/A² | N/A² |
| `go-nethttp` | `close` | 1 | 84.0 | 15.16 | 16.59 | 25.21 | 26.82 | 0 | N/A¹ | N/A¹ | N/A² | N/A² |
| `go-nethttp` | `close` | 16 | 3077.7 | 4.93 | 7.97 | 9.33 | 15.07 | 0 | N/A¹ | N/A¹ | N/A² | N/A² |
| `go-nethttp` | `close` | 64 | 2789.8 | 18.32 | 33.04 | 39.82 | 47.48 | 0 | N/A¹ | N/A¹ | N/A² | N/A² |
| `c99` | `keep-alive` | 1 / 16 / 64 | N/A³ | N/A³ | N/A³ | N/A³ | N/A³ | N/A³ | N/A³ | N/A³ | N/A³ | N/A³ |
| `c99` | `close` | 1 / 16 / 64 | N/A³ | N/A³ | N/A³ | N/A³ | N/A³ | N/A³ | N/A³ | N/A³ | N/A³ | N/A³ |
| `rust-std` | `keep-alive` | 1 / 16 / 64 | N/A⁴ | N/A⁴ | N/A⁴ | N/A⁴ | N/A⁴ | N/A⁴ | N/A⁴ | N/A⁴ | N/A⁴ | N/A⁴ |
| `go-nethttp` | `keep-alive` | 1 / 16 / 64 | N/A⁴ | N/A⁴ | N/A⁴ | N/A⁴ | N/A⁴ | N/A⁴ | N/A⁴ | N/A⁴ | N/A⁴ | N/A⁴ |
| `rust-axum` *(opt)* | `keep-alive` / `close` | 1 / 16 / 64 | N/A⁵ | N/A⁵ | N/A⁵ | N/A⁵ | N/A⁵ | N/A⁵ | N/A⁵ | N/A⁵ | N/A⁵ | N/A⁵ |

Reasons: ¹ `rss_unavailable` — the harness samples `/proc/<pid>/status` (Linux only). ² `not_captured` in this run.
³ `missing_toolchain` / `compile_error` — `c99_server.c` uses POSIX sockets, not available on Windows/MSVC.
⁴ `server_close_only` — the `rust-std` and `go-nethttp` baselines always send `Connection: close`, so keep-alive mode is not meaningful for them.
⁵ `not_run` — optional Axum target was not built.

Caveats (per §4.7): single virtualized host, no CPU governor control, Python-thread load generator; absolute numbers are host-dependent and only comparable **within this table**. The `close`-mode `c=1` cells (~75–84 req/s) are dominated by client-side connection setup, not server throughput.

---

## 4. Exact Honesty Policy

1. **Zero fabricated numbers:** Never invent, estimate, interpolate, extrapolate, or copy forward benchmark numbers from prior versions or other machines.
2. **Explicit `N/A` for unrun targets:** Any target or cell that was not executed, lacked a toolchain (e.g., `go` or `rustc` missing), failed to compile, crashed, or exceeded timeout MUST be rendered as `N/A` with a short machine-readable reason (`not_run`, `missing_toolchain`, `compile_error`, `runtime_error`, `timeout`).
3. **No mixed-mode comparisons:** Never compute ratios across different connection modes (`keep-alive` vs. `close`), different payload sizes, different concurrency levels, or different run hosts/timestamps.
4. **No error-tainted ratios:** Comparative throughput/latency ratios (e.g., `Isurus / C99`, `Isurus / Rust`, `Isurus / Go`) may be computed **only** when both targets completed the cell with `0` errors and `100%` expected status/body match.
5. **No hidden framework conflation:** Keep bare standard-library baselines (`c99`, `rust-std`) distinct from async/framework templates (`rust-axum`) and GC/goroutine runtimes (`go-nethttp`).
6. **Artifact traceability:** Every published Markdown report MUST be generated directly from an archived JSON results artifact emitted by `bench/http_load_bench.py`, preserving the exact UTC timestamp, host info, compiler versions, and compile flags.
7. **Report shared-runner variance:** On virtualized CI runners where CPU governor and noisy-neighbor isolation cannot be guaranteed, state that caveat prominently and avoid claiming statistically significant micro-differences from a single run.
