# TLS 1.3 & Persistent Connection Pooling Guide

This guide documents `runtime/isurus_conn_pool.h` and `runtime/isurus_https_client.h` introduced in Wave 13 Track 2.

Both headers are strict ISO C99, header-only (all functions `static inline`), require zero `-lm`, and carry cross-OS POSIX/Win32 guards.

## 1. Persistent Connection Pool (`runtime/isurus_conn_pool.h`)

`isurus_conn_pool_t` provides a thread-safe, bounded TCP/TLS connection pool reusable across HTTP/HTTPS, PostgreSQL, and Redis clients without colliding with `runtime/isurus_db_pool.h`.

### Configuration (`isurus_conn_pool_config_t`)

| Field | Default | Purpose |
|---|---|---|
| `max_conns` | `16` (if `0`) | Hard upper bound on concurrent live + connecting sockets. |
| `min_idle` | `0` | Best-effort pre-warm count on init and floor protected from `idle_timeout_ms` reaping. |
| `idle_timeout_ms` | `0` (disabled) | Idle eviction threshold for connections above `min_idle`. |
| `acquire_timeout_ms` | `0` (fail immediately when full) | Bounded wait time on `pthread_cond_timedwait` / `SleepConditionVariableCS` before returning `ISURUS_CP_ERR_TIMEOUT`. |
| `max_lifetime_ms` | `0` (disabled) | Hard age limit regardless of `min_idle`; forces periodic connection rotation. |
| `connect_fn` | required | Callback creating a new connection handle and optional socket `fd` (`-1` if not applicable). |
| `close_fn` | required | Callback closing and freeing a connection handle (always invoked outside the pool mutex). |
| `health_check_fn` | `isurus_cp_default_health_check` | Optional liveness probe run outside the mutex on borrow. Returns `1` if healthy, `0` to evict. |

### Dead-Socket Detection & Backpressure

- **Default health check**: When `fd >= 0`, performs a non-blocking `recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT)` (POSIX) or `ioctlsocket` + `MSG_PEEK` (Win32). Peer FIN (`n == 0`) or fatal socket errors immediately mark the slot dead so it is evicted and transparently replaced.
- **Reaping**: Call `isurus_conn_pool_reap(&pool)` periodically to proactively close expired idle sockets. Expired entries are also evicted lazily during `acquire` and `release`.
- **Bounded backpressure**: When `active_conns + idle_conns + creating == max_conns`, callers wait up to `acquire_timeout_ms` and receive `ISURUS_CP_ERR_TIMEOUT` (incrementing `wait_timeouts`) instead of deadlocking.

### Telemetry Counters (`isurus_conn_pool_stats_t`)

Retrieve a consistent snapshot with `isurus_conn_pool_get_stats(&pool, &stats)`:

- `total_created`: Cumulative connections opened via `connect_fn`.
- `total_reused`: Cumulative healthy idle connections handed out.
- `total_evicted`: Cumulative connections closed due to health failure, idle timeout, max lifetime, discard flag, or pool destroy.
- `active_conns`: Currently borrowed connections.
- `idle_conns`: Currently parked idle connections.
- `wait_timeouts`: Number of `acquire` calls that hit `acquire_timeout_ms`.

## 2. Persistent Keep-Alive HTTP/1.1 & TLS 1.3 Client (`runtime/isurus_https_client.h`)

`isurus_https_client_t` layers an HTTP/1.1 `Connection: keep-alive` client (supporting `Content-Length` and incremental `Transfer-Encoding: chunked`) over `isurus_conn_pool_t`.

### Build Modes

1. **Zero-dependency mode (default)**:
   ```sh
   cc -std=c99 -O2 -Wall -Wextra -Werror -pthread -Iruntime your_app.c
   ```
   Supports pooled keep-alive HTTP/1.1 over TCP. Initializing with `is_tls = 1` returns `ISURUS_HTTPS_ERR_TLS_DISABLED`.

2. **OpenSSL TLS 1.3 mode (`-DISURUS_TLS_OPENSSL`)**:
   ```sh
   cc -std=c99 -O2 -Wall -Wextra -Werror -pthread -DISURUS_TLS_OPENSSL -Iruntime your_app.c -lssl -lcrypto
   ```
   Uses OpenSSL 3.x with:
   - `SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION)` (TLS 1.3 minimum enforced).
   - SNI via `SSL_set_tlsext_host_name` (DNS hostnames only, skipped for IP literals per RFC 6066).
   - ALPN negotiation advertising `http/1.1`.
   - Strict certificate chain and hostname/IP verification enabled by default (`SSL_VERIFY_PEER` + `X509_VERIFY_PARAM_set1_host` / `set1_ip_asc`).

### Security Defaults

| Control | Default | Override |
|---|---|---|
| SSRF private-IP guard | Enabled (`block_private_ips = 1`, `allow_loopback = 0`) | Set `allow_loopback = 1` for local loopback tests (`127.0.0.1`, `::1`, `localhost`). RFC1918 (`10/8`, `172.16/12`, `192.168/16`), link-local (`169.254/16`, `fe80::/10`), ULA (`fc00::/7`), unspecified (`0.0.0.0`, `::`), and IPv4-mapped private addresses remain blocked. |
| CRLF header-injection guard | Always on | Rejects `\r` or `\n` in URL, host, method, path, header names, and header values with `ISURUS_HTTPS_ERR_CRLF`. |
| TLS certificate verification | Always on (`disable_verify_peer = 0`) | Set `ca_bundle_path` for self-signed/private CA bundles. `verify_hostname` overrides the SNI/SAN verification name when connecting by IP literal. |

### Keep-Alive Reuse & Recovery

- Every request sends `Connection: keep-alive` and reads the response line-by-line (headers + exact `Content-Length` or incremental chunked transfer-encoding) so the socket is left aligned for the next request.
- If the server replies with `Connection: close`, `HTTP/1.0`, or omits both `Content-Length` and `Transfer-Encoding: chunked`, the connection is released with `discard = 1` and closed.
- On an unexpected I/O error (e.g., server closed an idle socket mid-borrow), the client evicts the broken connection and transparently retries once on a fresh connection.

## 3. Verification

Run the standalone C99 test suite in all three modes:

```sh
# (a) Zero-dep mode
cc -std=c99 -O2 -Wall -Wextra -Werror -pthread -Iruntime \
   tests/test_conn_pool_and_https_c99.c -o /tmp/test_w13_t2_nodep && /tmp/test_w13_t2_nodep

# (b) ASan + UBSan
cc -std=c99 -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror -pthread -Iruntime \
   tests/test_conn_pool_and_https_c99.c -o /tmp/test_w13_t2_asan && /tmp/test_w13_t2_asan

# (c) OpenSSL TLS 1.3 mode
cc -std=c99 -O2 -Wall -Wextra -Werror -pthread -DISURUS_TLS_OPENSSL -Iruntime \
   tests/test_conn_pool_and_https_c99.c -lssl -lcrypto -o /tmp/test_w13_t2_tls && /tmp/test_w13_t2_tls
```
