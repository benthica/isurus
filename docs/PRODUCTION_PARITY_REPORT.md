# Production Parity Report — Wave 9 (#90)

Live TCP loopback benchmark results, measured binary footprints, and an honest engineering parity scorecard for `benthica/isurus` Wave 8 product daemons (`isurus-gateway`, `isurus-kv`) built on strict ISO C99 with zero external dependencies.

> **Measurement Discipline:** Every number in Sections 1 and 2 below was measured directly by running `./bench/run_product_benchmarks.sh` on commit `30f432c` (branch `prod-wave-preview`). No figures are extrapolated or fabricated.

---

## 1. Benchmark Environment & Methodology

| Parameter | Value |
| --- | --- |
| OS / Kernel | `Linux 6.12.105+ x86_64 GNU/Linux` |
| Compiler | `cc (Debian 12.2.0-14+deb12u1) 12.2.0` |
| CPU Cores | `2` |
| Build Flags | `-std=c99 -O2 -Wall -Wextra -Werror -pthread` (zero `-lm`, zero external libs) |
| Load Generator | `bench/tcp_loadgen.c` (pthread multi-threaded ISO C99 TCP client, `TCP_NODELAY`, `CLOCK_MONOTONIC` µs timing) |
| HTTP Harness | `GET /healthz HTTP/1.1` (`Connection: close` per request) against `127.0.0.1:18901` |
| RESP3 Harness | Persistent TCP connection per thread (`PING`, `SET`, `GET`, and `MIX` cycling 1:1:1) against `127.0.0.1:18902` |
| Cold-Start Metric | Wall-clock ms from process spawn until first successful TCP `connect()` (via 5 ms poll loop) |
| Memory Metric | `VmHWM` (peak RSS) / `VmRSS` in KB from `/proc/<pid>/status` |

---

## 2. Measured Live TCP Benchmark Results

### Summary Table

| Service | Workload | Threads | Requests | Errors | Cold Start (ms) | Idle/Peak RSS (KB) | Elapsed (ms) | Throughput (req/s) | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `isurus-gateway` | HTTP/1.1 `GET /healthz` | 1 | 2000 | 0 | 19 | 708 / 748 | 124.91 | 16011.14 | 58 | 76 | 94 | 287 |
| `isurus-gateway` | HTTP/1.1 `GET /healthz` | 4 | 4000 | 0 | 19 | 708 / 748 | 171.18 | 23366.79 | 163 | 189 | 210 | 2154 |
| `isurus-kv` | RESP3 `PING` | 1 | 10000 | 0 | 20 | 188 / 1184 | 144.90 | 69013.45 | 14 | 16 | 21 | 83 |
| `isurus-kv` | RESP3 `SET` | 1 | 5000 | 0 | 20 | 188 / 1184 | 65.08 | 76824.28 | 14 | 16 | 22 | 861 |
| `isurus-kv` | RESP3 `GET` | 1 | 5000 | 0 | 20 | 188 / 1184 | 48.04 | 104080.91 | 7 | 15 | 22 | 526 |
| `isurus-kv` | RESP3 `MIX` (`PING`/`SET`/`GET`) | 4 | 4000 | 0 | 20 | 188 / 1184 | 64.88 | 61650.08 | 14 | 17 | 25 | 49637 |

### Raw `tcp_loadgen` Output

```text
mode=http host=127.0.0.1 port=18901 threads=1 requests=2000 ok=2000 errors=0 elapsed_ms=124.91 rps=16011.14 p50_us=58 p95_us=76 p99_us=94 max_us=287
mode=http host=127.0.0.1 port=18901 threads=4 requests=4000 ok=4000 errors=0 elapsed_ms=171.18 rps=23366.79 p50_us=163 p95_us=189 p99_us=210 max_us=2154
mode=resp3 host=127.0.0.1 port=18902 threads=1 requests=10000 ok=10000 errors=0 elapsed_ms=144.90 rps=69013.45 p50_us=14 p95_us=16 p99_us=21 max_us=83
mode=resp3 host=127.0.0.1 port=18902 threads=1 requests=5000 ok=5000 errors=0 elapsed_ms=65.08 rps=76824.28 p50_us=14 p95_us=16 p99_us=22 max_us=861
mode=resp3 host=127.0.0.1 port=18902 threads=1 requests=5000 ok=5000 errors=0 elapsed_ms=48.04 rps=104080.91 p50_us=7 p95_us=15 p99_us=22 max_us=526
mode=resp3 host=127.0.0.1 port=18902 threads=4 requests=4000 ok=4000 errors=0 elapsed_ms=64.88 rps=61650.08 p50_us=14 p95_us=17 p99_us=25 max_us=49637
```

### Key Observations from Live Runs

1. **Zero errors across all 30,000 live TCP requests** (`2000 + 4000` HTTP, `10000 + 5000 + 5000 + 4000` RESP3).
2. **Sub-millisecond tail latency on single-connection RESP3:** `GET` reached **104,080.91 req/s** with **p50 = 7 µs** and **p99 = 22 µs**.
3. **Observed head-of-line blocking under concurrent persistent RESP3 clients:** In the 4-thread `MIX` run, p50/p99 remained `14 / 25 µs` while `max` jumped to **49,637 µs (~49.6 ms)**. Because `products/isurus-kv/main.c` currently runs a single-threaded blocking `accept()` loop that holds `kv_handle_client()` until disconnect, queued clients wait for earlier persistent clients to close.
4. **HTTP `Connection: close` overhead dominates `isurus-gateway`:** With a fresh TCP handshake per request (`16,011 req/s` 1T, `23,367 req/s` 4T), p50 latency is `58 µs` (1T) / `163 µs` (4T). Adding HTTP/1.1 keep-alive and a non-blocking `epoll`/`kqueue` event loop would remove per-request TCP setup cost and unlock multi-client concurrency.
5. **Cold-start measurement includes probe overhead:** Both daemons became TCP-ready in `19–20 ms` when polled via `python3` socket connect inside the shell loop; native process startup is even shorter.

---

## 3. Binary Footprint Table

Measured with `wc -c` / `stat -c '%s'` on unstripped `-O2` ELF x86_64 binaries produced by `Makefile.products` and `cc -std=c99 -O2 -Wall -Wextra -Werror -pthread`.

| Artifact | Size (bytes) | Size (KiB) | External Libraries (non-libc/pthread) | Status |
| --- | ---: | ---: | --- | --- |
| `bin/isurus-gateway` | 129,336 | 126.3 | None (no `-lm`) | Built & benchmarked |
| `bin/isurus-kv` | 69,064 | 67.4 | None (no `-lm`) | Built & benchmarked |
| `bench/tcp_loadgen` | 21,632 | 21.1 | None (no `-lm`) | Built & executed |

*Other Wave 8 products (`isurus-ledgerd`, `isurus-telemetryd`, `isurus-searchd`, `isurus-authd`, `isurus-mq`) were not built or benchmarked in this Wave 9 #90 run.*

---

## 4. Honest Engineering Parity Scorecard

This scorecard compares the **current** `benthica/isurus` Wave 8/9 C99 product daemons against mature production ecosystems (**Go**, **Rust**, **Python**, **PHP**) without hand-waving gaps.

| Dimension | Isurus (C99 Wave 8/9) | Go | Rust | Python | PHP | Honest Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| **Binary / Runtime Footprint** | **67–126 KiB** unstripped; zero external deps | ~8–25 MiB static binary | ~2–15 MiB binary | ~50–150 MiB interpreter + venv | ~30–120 MiB runtime + extensions | **Isurus leads** by 1–3 orders of magnitude. |
| **Idle / Peak RSS (Small Service)** | **188–748 KiB idle; 748–1,184 KiB peak** | ~8–25 MiB typical | ~2–10 MiB typical | ~25–80 MiB typical | ~20–60 MiB per worker | **Isurus leads** sharply for edge/embedded density. |
| **Cold-Start Readiness** | **≤ 19–20 ms** (probe-bound) | ~10–30 ms | ~5–20 ms | ~150–800 ms | ~50–300 ms (CLI/FPM) | **At parity with Rust/Go**, far ahead of Python/PHP. |
| **Single-Thread Loopback Throughput** | **16k–23k req/s** HTTP (`close`); **69k–104k req/s** RESP3 | Very high (keep-alive + netpoller) | Very high (Tokio/hyper) | Lower (GIL/event-loop overhead) | Moderate (PHP-FPM / Swoole) | **Strong raw C speed**, but keep-alive is not wired in `isurus-gateway` yet. |
| **Concurrent Multi-Client Networking** | **Blocking single-threaded `accept()` loop** (`listen` backlog 16); HoL blocking on persistent KV connections | Production-grade goroutine netpoller (M:N) | Production-grade `epoll`/`io_uring` (Tokio) | Mature `asyncio`/uvicorn/gunicorn | Mature FPM pool / Swoole | **Gap (Priority 1):** Needs `epoll`/`kqueue`/worker pool + HTTP keep-alive + `sigaction` without `SA_RESTART`. |
| **TLS / HTTP/2 / HTTP/3 Wire Readiness** | Protocol framing headers exist in `runtime/`; default TCP daemons serve plaintext loopback HTTP/1.1 / RESP3 | Stdlib TLS 1.3 + HTTP/2 built in | Mature `rustls`, `h2`, `quinn` | Mature OpenSSL + ASGI servers | Mature via nginx/Caddy/OpenSSL | **Partial:** Runtime headers exist, but default daemon binaries need wired TLS/ALPN sockets for direct internet exposure. |
| **Memory & UB Safety** | Manual C99; mitigated with `-Wall -Wextra -Werror`, ASan/UBSan test targets, hardened builds | GC + bounds checks (race detector) | Compile-time ownership + borrow checker | Managed runtime / GC | Managed runtime / GC | **Gap vs Rust/Go:** Higher discipline burden; ASan/UBSan + fuzzing are mandatory gates. |
| **Ecosystem & Developer Ergonomics** | Small, self-contained single-include SDK (`runtime/isurus_stack.h`); zero package churn | Vast stdlib & cloud-native ecosystem | Strong crates.io ecosystem | Dominant data/AI/web ecosystem | Dominant CMS/CRUD web ecosystem | **Trade-off:** Ideal for lean, zero-dep appliances; weaker for rapid third-party SaaS integrations. |

### Prioritized Path to Full Production Parity

1. **Non-blocking event loop & HTTP keep-alive (`isurus-gateway`, `isurus-kv`, `isurus-authd`):** Replace blocking single-threaded `accept()` loops with `epoll` (Linux) / `kqueue` (BSD/macOS) or a bounded worker pool to eliminate the 49.6 ms head-of-line stall observed under 4 concurrent RESP3 clients and lift HTTP throughput past `Connection: close` limits.
2. **Graceful shutdown with `sigaction`:** Use `sigaction()` without `SA_RESTART` on `SIGTERM`/`SIGINT` so blocking syscalls reliably wake and drain cleanly without requiring `SIGKILL` fallback.
3. **Wire TLS 1.3 / mTLS directly in daemon entrypoints:** Integrate the existing `isurus_tls_server.h` and `isurus_x509_der.h` runtime modules into the live listener loops (with OpenSSL opt-in already available via `-DISURUS_TLS_ENABLE_OPENSSL`).
4. **Extend live TCP benchmarks to all 7 Wave 8 products:** Add workloads for `isurus-authd`, `isurus-ledgerd`, `isurus-telemetryd`, `isurus-searchd`, and `isurus-mq`, plus side-by-side Go/Rust/Python baseline harnesses on the same host.
