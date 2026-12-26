# Wave 14 Benchmark Report — Isurus Async Runtime & Live HTTP/1.1 Loopback

- **Generated (UTC)**: `2026-12-26T11:24:24Z`
- **Git Commit**: `43cbfb3`
- **CPU**: `Intel(R) Xeon(R) Platinum 8481C` (2 vCPUs)
- **Memory**: `7.8 GiB`
- **OS / Kernel**: `Linux 6.12.105+ (x86_64)`
- **C Compiler**: `cc (Debian 12.2.0-14+deb12u1) 12.2.0` (`-std=c99 -O2 -Wall -Wextra -Werror -pthread`, zero `-lm`)
- **Python**: `Python 3.11.2`
- **Node.js**: `v18.20.4`
- **Go**: `not installed`

> All numbers below are real measured results collected on this VM by running `python3 bench/wave14_server_bench.py`.

## 1. Isurus C99 Work-Stealing Async Runtime (`runtime/isurus_async_runtime.h`)

| Backend | Workers | Tasks | Completed | Steals | Elapsed (ms) | Throughput (tasks/s) | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |
|---------|--------:|------:|----------:|-------:|-------------:|---------------------:|---------:|---------:|---------:|---------:|
| `epoll` | 1 | 20000 | 20000 | 0 | 13.604 | 1,470,151.2 | 11 | 22 | 951 | 2671 |
| `epoll` | 2 | 20000 | 20000 | 247 | 11.368 | 1,759,318.4 | 3 | 6 | 14 | 1998 |
| `epoll` | 4 | 20000 | 20000 | 14998 | 14.000 | 1,428,611.5 | 4 | 4 | 8 | 1493 |

## 2. Isurus C99 Live HTTP/1.1 Loopback (`isurus_http_client_live.h` → `isurus_async_runtime.h`)

Connection-per-request loopback (`Connection: close`, zero keep-alive pooling):

| Requests | OK | Fail | Elapsed (ms) | Req/sec | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |
|---------:|---:|-----:|-------------:|--------:|---------:|---------:|---------:|---------:|
| 1000 | 1000 | 0 | 55.85 | 17,905.8 | 44 | 65 | 135 | 2015 |

## 3. Head-to-Head HTTP/1.1 Loopback Server Comparison

All servers benchmarked against the **exact same Python loopback client** on `127.0.0.1` (`GET /health`).

### Keep-Alive (1 concurrent client, 2,000 requests)

| Server | Req/sec | Elapsed (ms) | OK/Total | p50 (µs) | p95 (µs) | p99 (µs) |
|--------|--------:|-------------:|---------:|---------:|---------:|---------:|
| `isurus-c99-async (2w)` | 23,376.6 | 85.56 | 2000/2000 | 13.2 | 22.2 | 1089.6 |
| `node-http` | 4,794.4 | 417.15 | 2000/2000 | 51.6 | 1718.3 | 2836.5 |
| `python-asyncio` | 29,028.4 | 68.90 | 2000/2000 | 21.6 | 31.6 | 312.2 |
| `python-http.server` | 183.2 | 10916.36 | 2000/2000 | 5006.7 | 6992.2 | 8005.0 |

### Keep-Alive (4 concurrent clients, 2,000 requests)

| Server | Req/sec | Elapsed (ms) | OK/Total | p50 (µs) | p95 (µs) | p99 (µs) |
|--------|--------:|-------------:|---------:|---------:|---------:|---------:|
| `isurus-c99-async (2w)` | 54,511.1 | 36.69 | 2000/2000 | 25.6 | 39.1 | 165.1 |
| `node-http` | 9,479.7 | 210.98 | 2000/2000 | 86.5 | 2480.6 | 5333.5 |
| `python-asyncio` | 28,026.8 | 71.36 | 2000/2000 | 67.0 | 223.3 | 2344.2 |
| `python-http.server` | 784.5 | 2549.43 | 2000/2000 | 5001.3 | 5994.3 | 6973.1 |

### Connection-Close (1 concurrent client, 500 requests)

| Server | Req/sec | Elapsed (ms) | OK/Total | p50 (µs) | p95 (µs) | p99 (µs) |
|--------|--------:|-------------:|---------:|---------:|---------:|---------:|
| `isurus-c99-async (2w)` | 5,866.1 | 85.24 | 500/500 | 59.4 | 820.6 | 2338.6 |
| `node-http` | 1,057.4 | 472.85 | 500/500 | 340.7 | 3390.6 | 4658.7 |
| `python-asyncio` | 2,220.7 | 225.15 | 500/500 | 161.8 | 2171.7 | 3461.4 |
| `python-http.server` | 2,676.5 | 186.81 | 500/500 | 253.1 | 1143.3 | 2390.0 |

## Reproducing

```bash
python3 bench/wave14_server_bench.py
```
