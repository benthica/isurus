# Phase D Agent d03 — Isurus Reactor HTTP Server Benchmark Report

## Benchmark Configuration
- Harness: `/tmp/isurus_320/bench/http_load_bench.py` (Python 3 stdlib `http.client`, `Connection: close`)
- Endpoint: `GET /json` on `127.0.0.1`
- Parameters: `concurrency=8`, `requests=500`, `warmup=50`, `keep_alive=false`
- Repo (read-only): `/tmp/isurus_320` (unmodified)
- Compiler commands:
  - Isurus reactor: `/tmp/isurus_320/target/release/isurus build --no-manifest /tmp/phase_d_agents/d03/isurus_server_reactor.isr -o /tmp/phase_d_agents/d03/isurus_server_reactor`
  - Isurus baseline (port-adjusted copy): `/tmp/isurus_320/target/release/isurus build --no-manifest /tmp/phase_d_agents/d03/isurus_server_baseline.isr -o /tmp/phase_d_agents/d03/isurus_server_baseline`
  - C99 baseline: `gcc -O3 -std=c99 -D_POSIX_C_SOURCE=200809L -Wall -Wextra /tmp/isurus_320/bench/http_baselines/c99_server.c -o /tmp/phase_d_agents/d03/c99_server`
  - Rust baseline: `rustc -O /tmp/isurus_320/bench/http_baselines/rust_server.rs -o /tmp/phase_d_agents/d03/rust_server`
- Port note: Port `18080` was already in use in this environment (`Errno 98`), so dedicated free loopback ports `18180`–`18183` were used and each server PID was asserted alive before and after the benchmark (`proc.poll() is None`).

## Measured Results (`GET /json`, `c=8, n=500, warmup=50`)

| Server | Port | Binary | OK | Errors | req/s | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | VmRSS before/peak/after (KiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `isurus_server_reactor` | 18180 | 35K | 500/500 | 0 | 6050.558 | 1.2056 | 2.6137 | 3.4215 | 6.0516 | 140 / 140 / 140 |
| `isurus_server_baseline` | 18181 | 35K | 500/500 | 0 | 4809.048 | 1.5062 | 2.9173 | 3.8213 | 5.2154 | 140 / 140 / 140 |
| `c99_server` | 18182 | 17K | 500/500 | 0 | 6016.660 | 1.2575 | 2.0633 | 2.8235 | 3.5214 | 112 / 112 / 112 |
| `rust_server` | 18183 | 4.4M | 500/500 | 0 | 5921.693 | 1.2572 | 2.1195 | 2.5057 | 3.2777 | 440 / 440 / 440 |

## Key Technical Findings & Runtime Caveats

1. **All required reactor builtins exist and work on Linux (`epoll`)**:
   - `reactor_new()`, `reactor_add(rx, fd, events)`, `reactor_del(rx, fd)`, `reactor_poll(rx, timeout_ms)`, `reactor_close(rx)` (`src/checker.rs:396-435`, `runtime/isurus_rt.h:5112-5139`).
   - `reactor_set_nonblock(fd)`, `reactor_accept_nb(listen_fd)`, `reactor_recv_nb(fd, max_bytes)`, `reactor_send_nb(fd, data)` (`src/checker.rs:676-707`, `runtime/isurus_rt.h:7280-7355`).
   - `isurus_server_reactor.isr` sets `listen_fd` non-blocking, registers it with `reactor_add(rx, listen_fd, 1)` (`ISURUS_IO_READ = 1`), drains pending connections in a `while` loop via `reactor_accept_nb`, registers each accepted `cli_fd` in the epoll set, and dispatches ready client fds via `reactor_recv_nb` + `reactor_send_nb` + `reactor_del` + `tcp_close`.

2. **Real runtime bug discovered: stale `isurus_str_len_tls` cache across `arena_reset()`**:
   - `isurus_arena_reset()` (`runtime/isurus_rt.h:3811-3816`) frees arena-tracked heap pointers via `free(n->ptr)` without bumping `isurus_str_rc_len_gen` or invalidating `isurus_str_len_tls`.
   - When an empty probe connection (e.g., `wait_port()` TCP connect+close with no bytes sent) caused `reactor_recv_nb(ready_fd, 4096)` to return `""`, calling `str_len(raw_req)` cached `(ptr -> 0)` in `isurus_str_len_tls`. Subsequent `reactor_recv_nb(ready_fd, 4096)` calls received the same 4097-byte buffer address from glibc tcache, so `str_len(raw_req)` returned `0` for every following request (`0/500 OK`).
   - Workaround used in `isurus_server_reactor.isr`: replaced `str_len(raw_req) > 0` with `!str_eq(raw_req, "")`. After the fix, `isurus_server_reactor` achieved `500/500 OK` (`0` errors, `served 550 requests`).

3. **Reactor API limitations (for future improvement)**:
   - `reactor_poll(rx, timeout_ms)` calls `epoll_wait(rx, &ev, 1, timeout_ms)` and returns only a single `fd` with no event bitmask (`EPOLLIN`/`EPOLLOUT`/`EPOLLERR`/`EPOLLHUP`).
   - `reactor_recv_nb(fd, max_bytes)` returns `""` for both `EAGAIN`/`EWOULDBLOCK` and EOF/error, so callers cannot distinguish a partial/not-ready read from a closed socket.
   - `reactor_send_nb(fd, data)` takes no byte offset parameter, so resuming partial non-blocking writes requires slicing/copying the remaining string.
   - `c99_server.c` requires `-D_POSIX_C_SOURCE=200809L` with `gcc -std=c99` for `struct sigaction` / `sigemptyset`.

4. **Note on benchmark ceiling**:
   - With `Connection: close` and Python `http.client` (`c=8`), throughput across `isurus_server_reactor` (6050.558 req/s), `c99_server` (6016.660 req/s), and `rust_server` (5921.693 req/s) converges around ~6,000 req/s, largely bounded by per-request TCP handshake + Python client overhead. `isurus_server_reactor` beat `isurus_server_baseline` (4809.048 req/s in this run) while keeping identical `140 KiB` peak `VmRSS` (vs `112 KiB` C99, `440 KiB` Rust).

## Raw JSON Outputs

```json
{
  "isurus_server_reactor": {
    "url": "http://127.0.0.1:18180/json",
    "concurrency": 8,
    "warmup": 50,
    "keep_alive": false,
    "total_requests": 500,
    "ok_requests": 500,
    "error_count": 0,
    "status_counts": {
      "200": 500
    },
    "duration_sec": 0.082637,
    "req_per_sec": 6050.558,
    "bytes_total": 14500,
    "bytes_per_sec": 175466.196,
    "latency_ms": {
      "min": 0.0848,
      "mean": 1.29,
      "p50": 1.2056,
      "p95": 2.6137,
      "p99": 3.4215,
      "max": 6.0516
    },
    "rss_kib": {
      "pid": 22479,
      "before": 140,
      "peak": 140,
      "after": 140
    },
    "sample_errors": []
  },
  "isurus_server_baseline": {
    "url": "http://127.0.0.1:18181/json",
    "concurrency": 8,
    "warmup": 50,
    "keep_alive": false,
    "total_requests": 500,
    "ok_requests": 500,
    "error_count": 0,
    "status_counts": {
      "200": 500
    },
    "duration_sec": 0.103971,
    "req_per_sec": 4809.048,
    "bytes_total": 14500,
    "bytes_per_sec": 139462.404,
    "latency_ms": {
      "min": 0.0898,
      "mean": 1.6258,
      "p50": 1.5062,
      "p95": 2.9173,
      "p99": 3.8213,
      "max": 5.2154
    },
    "rss_kib": {
      "pid": 22498,
      "before": 140,
      "peak": 140,
      "after": 140
    },
    "sample_errors": []
  },
  "c99_server": {
    "url": "http://127.0.0.1:18182/json",
    "concurrency": 8,
    "warmup": 50,
    "keep_alive": false,
    "total_requests": 500,
    "ok_requests": 500,
    "error_count": 0,
    "status_counts": {
      "200": 500
    },
    "duration_sec": 0.083103,
    "req_per_sec": 6016.66,
    "bytes_total": 14500,
    "bytes_per_sec": 174483.151,
    "latency_ms": {
      "min": 0.0943,
      "mean": 1.2912,
      "p50": 1.2575,
      "p95": 2.0633,
      "p99": 2.8235,
      "max": 3.5214
    },
    "rss_kib": {
      "pid": 22517,
      "before": 112,
      "peak": 112,
      "after": 112
    },
    "sample_errors": []
  },
  "rust_server": {
    "url": "http://127.0.0.1:18183/json",
    "concurrency": 8,
    "warmup": 50,
    "keep_alive": false,
    "total_requests": 500,
    "ok_requests": 500,
    "error_count": 0,
    "status_counts": {
      "200": 500
    },
    "duration_sec": 0.084435,
    "req_per_sec": 5921.693,
    "bytes_total": 14500,
    "bytes_per_sec": 171729.09,
    "latency_ms": {
      "min": 0.2847,
      "mean": 1.3198,
      "p50": 1.2572,
      "p95": 2.1195,
      "p99": 2.5057,
      "max": 3.2777
    },
    "rss_kib": {
      "pid": 22536,
      "before": 440,
      "peak": 440,
      "after": 440
    },
    "sample_errors": []
  }
}
```
