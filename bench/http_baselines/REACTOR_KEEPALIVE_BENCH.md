# Isurus Reactor HTTP/1.1 Keep-Alive Benchmark (`e03`)

## Summary

`isurus_server_reactor_ka.isr` (built with the new `http_format_response_ka(status, status_text, content_type, body, keep_alive)` helper and persistent epoll connection handling) was benchmarked side-by-side against `isurus_server_reactor.isr` (close-per-request), `c99_server`, and `rust_server` using `/tmp/isurus_320/bench/http_load_bench.py`.

All outputs were written under `/tmp/phase_e_agents/e03/`. `/tmp/isurus_320` was kept strictly read-only.

## Environment & Parameters

- **Kernel / Arch**: Linux `6.12.105+` (`x86_64`)
- **Compilers**: `/tmp/isurus_320/target/release/isurus build --no-manifest`, `gcc -O2 -std=c99 -D_POSIX_C_SOURCE=200809L`, `rustc -O` (1.100.1)
- **Load generator**: `/tmp/isurus_320/bench/http_load_bench.py` (Python `3.11.2`)
- **Endpoint**: `GET /json` (29-byte JSON payload `{"status":"ok","msg":"hello"}`)
- **Workload**: `c=8`, `n=500`, `warmup=50`, loopback `127.0.0.1`
- **Ports**: `18280` (`isurus_server_reactor_ka`), `18281` (`isurus_server_reactor_close`), `18282` (`c99_server`), `18283` (`rust_server`)
- **Modes**: `--keep-alive` (client requests `Connection: keep-alive` and reuses sockets when server permits) vs default (`Connection: close`)

## Results — `--keep-alive` Mode

| Server | Binary (bytes) | Req/s | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | VmRSS Peak (KiB) | Errors | 3-Req Socket Reuse |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `isurus_server_reactor_ka` | 31,440 | **9,178.26** | **0.664** | **1.883** | **2.656** | 3.625 | 136 | 0 | Yes (`Connection: keep-alive`) |
| `isurus_server_reactor_close` | 27,192 | 5,541.77 | 1.324 | 2.851 | 3.560 | 4.435 | 136 | 0 | No (`Connection: close`) |
| `c99_server` | 17,168 | 5,753.48 | 1.292 | 2.232 | 2.903 | 3.456 | **112** | 0 | No (`Connection: close`) |
| `rust_server` | 4,513,272 | 5,472.30 | 1.350 | 2.240 | 2.681 | 4.193 | 440 | 0 | No (`Connection: close`) |

## Results — `Connection: close` Mode

| Server | Req/s | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | VmRSS Peak (KiB) | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|
| `isurus_server_reactor_ka` | 5,527.90 | 1.259 | 2.803 | 4.923 | 5.843 | 136 | 0 |
| `isurus_server_reactor_close` | 5,576.51 | 1.331 | 2.914 | 3.476 | 4.795 | 136 | 0 |
| `c99_server` | **5,745.47** | 1.310 | 2.301 | 3.461 | 4.709 | **112** | 0 |
| `rust_server` | 5,325.48 | 1.349 | 2.605 | 3.659 | 5.456 | 440 | 0 |

## Key Findings

1. **Keep-Alive Gain (`isurus_server_reactor_ka`)**: Enabling `http_format_response_ka(..., true)` and keeping client fds registered in the epoll reactor increased throughput from **5,527.90 req/s** (`Connection: close`) to **9,178.26 req/s** (`--keep-alive`) — a **1.66x (+66.0%)** speedup — and cut median (p50) latency nearly in half (**1.259 ms → 0.664 ms**, **-47.3%**).
2. **Baseline Comparison**: Against the unmodified baselines (`c99_server`, `rust_server`, `isurus_server_reactor.isr`), `isurus_server_reactor_ka` delivers **1.60x** the throughput of `c99_server` (5,753.48 req/s) and **1.68x** the throughput of `rust_server` (5,472.30 req/s) under `--keep-alive`, with zero errors and **136 KiB** peak VmRSS (vs **112 KiB** C99, **440 KiB** Rust).
3. **Methodology Note**: Unmodified `c99_server.c`, `rust_server.rs`, and `isurus_server_reactor.isr` all hardcode `Connection: close` and close sockets after one request; therefore `--keep-alive` only reuses TCP connections on `isurus_server_reactor_ka`.
4. **Correctness Check**: Direct socket verification confirmed `isurus_server_reactor_ka` serves 3 consecutive `GET /json` requests on a single TCP connection returning `Connection: keep-alive`, and honors `Connection: close` on the 4th request.
5. **Artifacts**:
   - `/tmp/phase_e_agents/e03/isurus_server_reactor_ka.isr` (and compiled binary `isurus_server_reactor_ka`)
   - `/tmp/phase_e_agents/e03/isurus_server_reactor_close.isr` (port-adjusted copy of baseline, binary `isurus_server_reactor_close`)
   - `/tmp/phase_e_agents/e03/c99_server`, `/tmp/phase_e_agents/e03/rust_server`
   - `/tmp/phase_e_agents/e03/run_bench.py`
   - `/tmp/phase_e_agents/e03/results.json`
   - `/tmp/phase_e_agents/e03/report.md`
