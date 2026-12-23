# Phase B #8: HTTP/1.1, Reactor, TLS & HTTP/2 Hardening and Readiness Plan

- **Repo**: `/tmp/isurus_320` at HEAD `cdd0c84` (Wave P merged; read-only audit)
- **Scope**: `runtime/isurus_rt.h` (8,417 lines), `bench/http_baselines/isurus_server_reactor_v2.isr` (370 lines), `examples/v08_http_server.isr` (17 lines), `packages/ffi_tls/lib.isr` (80 lines), `packages/http_guard/lib.isr` (164 lines), `tests/test_http_parse_fuzz.c` (407 lines)
- **Status**: No TLS library (OpenSSL/BoringSSL/mbedTLS/rustls/wolfSSL) and no HTTP/2 library (`nghttp2` or native framing) are linked or implemented in `runtime/`, `src/`, or `Cargo.toml`.

---

## 1. Current State Inventory (What Exists Today)

### 1.1 `runtime/isurus_rt.h`
| Component | Lines | Current Behavior | Notable Gaps |
| --- | --- | --- | --- |
| `isurus_raw_http_serve_once` | `1583–1647` | Binds `127.0.0.1:port`, `listen(4)`, single `recv` into `req[1024]`, responds `HTTP/1.0 200 OK` + `Connection: close`. | No `SO_RCVTIMEO`, no header/method/version validation, demo-only. |
| `isurus_raw_http_serve_n` | `1649–1697` | Binds `127.0.0.1:port`, `listen(16)`, accepts `max_reqs`, reads up to 1023 bytes, ignores request, responds `HTTP/1.1 200 OK`. | No timeouts, no parsing, blocking single-threaded. |
| `isurus_raw_https_curl` | `2509–2623` | Outbound client shells out to `curl` / `curl.exe -fsSL` with `isurus_policy_host_allowed(host)`. | Unbounded response buffer (`cap *= 2`), no `--max-time` / connect timeout. |
| `isurus_raw_http_request` | `2625–2729` | Outbound plaintext `HTTP/1.0` with `Connection: close`. | No timeouts, unbounded response buffer, no chunked decoding, no CRLF validation on `method`/`path`/`host`. |
| `isurus_tcp_listen` / `_addr` | `4108–4194` | IPv4-only (`AF_INET`), `listen(..., 64)`, `SO_REUSEADDR`. | No IPv6/dual-stack, no configurable backlog. |
| `isurus_http_set_sock_timeouts` | `4309–4336` | Sets `SO_RCVTIMEO` / `SO_SNDTIMEO` (capped at `300000` ms) and `SO_NOSIGPIPE` (BSD/Darwin). | Not called by reactor v2 or `http_serve_*`. |
| `isurus_raw_tcp_read_timeout` / `_write_all_timeout` | `4338–4420` | `select()`-based timeout I/O, 16 MiB read cap, `MSG_NOSIGNAL` on Linux send. | `select()` fails for `fd >= FD_SETSIZE` (typically 1024 on Linux). |
| Reactor (`epoll`/`kqueue`/`WSAPoll`) | `5308–5541` | `epoll_wait(..., 1, timeout_ms)`, `kevent(..., 1, tsp)`, `WSAPoll` (`ISURUS_REACTOR_MAX_FDS=1024`). Maps `EPOLLRDHUP` to `ISURUS_IO_HUP`. | Batch size `1` per syscall; no `epoll_ctl(EPOLL_CTL_MOD)` API (`EPOLL_CTL_ADD` fails with `EEXIST` when updating interest flags); no timer wheel. |
| `isurus_http_path_has_traversal` | `7439–7475` | Rejects `\`, `%2e`, `%2f`, `%5c`, `%00`, double-encoded `%25XX`, `.`, `..` before `?`/`#`. | Hardened in Wave M. |
| `isurus_reactor_recv_nb_status` | `7893–7934` | Non-blocking `recv`, caps `max_bytes` to `1048576` (1 MiB), returns TLS status (`OK=1`, `EAGAIN=0`, `EOF=-1`, `ERR=-2`). | Allocates `malloc(max_bytes + 1)` per call; NUL-terminates (binary unsafe for HTTP/2). |
| `isurus_reactor_send_nb` / `_off` | `7854–7873`, `7936–7957` | Non-blocking `send` with offset. | **Missing `MSG_NOSIGNAL`** on Linux (risk of `SIGPIPE` process termination); uses `strlen(data)` (binary unsafe for HTTP/2). |
| `isurus_http_parse_method` | `7967–7976` | Scans to first `' '`; rejects bytes `< 0x20` or `0x7F`. | Does not enforce RFC 9110 `tchar`, length cap, or allowlist. |
| `isurus_http_parse_path` | `7978–7990` | Scans from `' '` to `' '`/`'?'`/`'\r'`/`'\n'`; rejects bytes `< 0x20` or `0x7F`. | Does not validate HTTP version (`HTTP/1.x`), request-line length, or trailing `\r\n`. |
| `isurus_raw_http_parse_header` | `7996–8030` | Case-insensitive lookup; rejects leading CR/LF and bare CR/LF inside a header line (Wave M fix). | **Missing**: `\r\n\r\n` terminator check, header count/size caps, duplicate header detection, CL/TE conflict check, RFC 9110 field-value ctrl-byte rejection, NUL-safe length parameter. |
| `isurus_http_format_response` / `_ka` | `8053–8129` | Rejects CR/LF in `reason` and `content_type`; emits `Content-Length` from `strlen(body)`. | Text/C-string only; no custom header list; no `Date` header; no binary payload length. |

### 1.2 `bench/http_baselines/isurus_server_reactor_v2.isr`
- Current reactor server (smoke bench in `bench/http_baselines/REACTOR_V2_REPORT.md`: `8784.6 req/s`, `c=8`, `n=500`, `140 KiB` RSS on localhost loopback).
- Uses `reactor_poll_events`, `reactor_last_events`, `reactor_recv_nb_status(ready_fd, 4096)`, `arena_reset(mark)`, and `send_all_nb` with up to 64 `EAGAIN` retries.
- **No per-connection state machine**: no read buffer accumulation across partial `recv` calls, no write queue driven by `ISURUS_IO_WRITE`.
- **`wants_close` (`88–100`)**: checks literal substrings `"close"`, `"CLOSE"`, `"Close"` (misses mixed case like `"cLoSe"`), and defaults to `keep-alive` even for `HTTP/1.0` requests without `Connection: keep-alive`.
- **No `Content-Length` / `Transfer-Encoding` handling**, no body reading, no idle/header timeouts, no max-connection cap.

### 1.3 TLS & Guard Packages
- `packages/ffi_tls/lib.isr`: **Client-side only** curated wrapper skeleton gated by `FFI("tls")` (`isurus_tls_connect`, `_close`, `_send`, `_recv`, `_verify_status`, `_set_psk_len`). Defaults to `verify_peer: true` and `min_version: 772` (TLS 1.3). No C backing implementation exists in `runtime/`, and no server-side TLS/ALPN API exists.
- `packages/http_guard/lib.isr`: App-level helpers (`extract_bearer_token`, constant-time `token_matches`, fixed-window `rate_window_allow`, `is_valid_content_type_json`), not wired into `isurus_server_reactor_v2.isr`.
- `examples/v08_http_server.isr`: 17-line wrapper around `http_serve_once`.

---

## 2. Threat Model & Remaining DoS / Smuggling Risks

| Severity | Category | Root Cause (Verified in Code) | Impact |
| --- | --- | --- | --- |
| **Critical** | **HTTP Request Smuggling (CL/TE, TE/CL, Duplicate CL)** | `isurus_raw_http_parse_header` (`7996–8030`) returns only the *first* matching header and never detects duplicate `Content-Length`, duplicate `Host`, or co-present `Transfer-Encoding` + `Content-Length`. No chunked decoder exists. | Behind a reverse proxy, attackers can desynchronize request boundaries (queue poisoning, cache poisoning, auth bypass). |
| **High** | **Slowloris / Slow-Read / FD Exhaustion** | `isurus_server_reactor_v2.isr` has no max-connection limit, no per-connection header/idle deadline, and no `SO_RCVTIMEO`. `listen()` backlog is hardcoded to 64. | Attackers hold sockets open indefinitely at minimal bandwidth or exhaust process FDs (`EMFILE`). |
| **High** | **Single-Threaded Event Loop Stall & `SIGPIPE` Crash** | `send_all_nb` (`126–154`) spin-retries `EAGAIN` 64 times synchronously instead of waiting on `ISURUS_IO_WRITE`. `isurus_reactor_send_nb_off` (`7936–7957`) omits `MSG_NOSIGNAL` on Linux. | Slow readers stall all other clients; reset connections can terminate the server process via `SIGPIPE`. |
| **High** | **Unbounded Header Count / Line Size / Missing `\r\n\r\n`** | `isurus_raw_http_parse_header` has no cap on header count, individual header line length, or total header block size, and accepts unterminated header blocks lacking `\r\n\r\n`. | CPU exhaustion (`O(N * H)` repeated linear scans per header lookup) and memory pressure; partial/truncated requests accepted. |
| **Medium** | **Partial / Fragmented Request Mishandling** | `reactor_v2` calls `reactor_recv_nb_status(ready_fd, 4096)` once per readiness event with no per-connection accumulation buffer. | Legitimate requests fragmented across TCP segments fail or are misrouted; pipelined requests after the first are dropped/corrupted. |
| **Medium** | **NUL-Truncation & Control Bytes in Header Values** | C-string APIs (`strlen`/`strstr`) silently truncate at embedded `\0`. `test_http_parse_fuzz.c` confirms control bytes (`0x01`, `0x7F`) pass through raw in header values. | Parser differential vs. length-framed proxies/backends; header injection downstream. |
| **Medium** | **Keep-Alive / HTTP Version Mismatch** | `wants_close` (`88–100`) misses mixed-case `Connection` values and ignores `HTTP/1.0` default-close semantics. | Dangling connections with HTTP/1.0 clients or proxies. |
| **Medium** | **Blocking Outbound Client Unbounded Growth & Timeouts** | `isurus_raw_http_request` (`2625–2729`) and `isurus_raw_https_curl` (`2509–2623`) grow buffers with `cap *= 2` without a ceiling and lack connect/read timeouts. | OOM or indefinite hang when calling slow/malicious upstreams. |

---

## 3. Concrete Phased Hardening & HTTP/2 Readiness Plan

### Phase 1: HTTP/1.1 Parser & Reactor Safety Hardening (Pure C99, No New Deps)
1. **Length-explicit, fail-closed HTTP/1.1 parser (`isurus_http_parse_req_strict`)** in `runtime/isurus_rt.h`:
   - Accept `(const char* buf, size_t len)` instead of NUL-terminated `const char*`; reject any embedded `'\0'` with `400`.
   - Require complete `\r\n\r\n` header terminator before dispatching; return `NEED_MORE` when incomplete, `400` on syntax error.
   - Enforce hard caps (configurable defaults):
     - `ISURUS_HTTP_MAX_REQ_LINE = 8192` bytes
     - `ISURUS_HTTP_MAX_HEADER_BYTES = 16384` bytes (or `32768`)
     - `ISURUS_HTTP_MAX_HEADER_LINE = 4096` bytes
     - `ISURUS_HTTP_MAX_HEADERS = 64`
     - `ISURUS_HTTP_MAX_BODY_BYTES = 1048576` (1 MiB default, route-overridable)
   - Enforce RFC 9110 `tchar` on method and header names; reject `0x00–0x08`, `0x0A–0x1F`, `0x7F` in field values (allow SP/HTAB); reject `obs-fold`.
   - Validate request-target starts with `/` (origin-form) and HTTP version is strictly `HTTP/1.0` or `HTTP/1.1`.
   - **Smuggling defenses (single pass)**:
     - Reject any request with both `Transfer-Encoding` and `Content-Length` (`400 Bad Request`, close connection).
     - Reject duplicate `Content-Length` headers whose values differ (prefer rejecting *all* duplicate `Content-Length` headers with `400`).
     - Reject duplicate `Host` headers; require exactly one valid `Host` header for `HTTP/1.1`.
     - Reject unsupported `Transfer-Encoding` values (or reject all `Transfer-Encoding: chunked` until a bounded chunked decoder with trailer/chunk-size caps is added) with `501 Not Implemented` / `400`.
     - Parse `Connection` tokens case-insensitively; implement RFC 9112 persistence rule (`HTTP/1.1` keeps alive unless `close`; `HTTP/1.0` closes unless `keep-alive`).
2. **Reactor & Socket Fixes (`runtime/isurus_rt.h`)**:
   - Add `MSG_NOSIGNAL` to `isurus_reactor_send_nb` and `isurus_reactor_send_nb_off` on Linux (matching `isurus_raw_tcp_write_all_timeout`).
   - Add length-explicit binary send/recv primitives (`isurus_reactor_recv_bytes`, `isurus_reactor_send_bytes`) so TLS records and HTTP/2 frames are not truncated by `\0`.
   - Add `isurus_reactor_mod(rx, fd, events)` using `EPOLL_CTL_MOD` on Linux / `EV_ADD` on kqueue / array update on Windows.
   - Increase `epoll_wait` / `kevent` batch size (e.g., 64 events) with an internal ready queue for amortized syscall throughput.
3. **Per-Connection State Machine in Reactor v2**:
   - Track per-fd struct: `state` (`READING_HEADERS`, `READING_BODY`, `WRITING`, `CLOSING`), bounded `rx_buf`, `tx_buf`/`tx_off`, `created_ms`, `last_active_ms`, `reqs_on_conn`.
   - Enforce:
     - `max_conns` (e.g., 1024; shed load with `503` or immediate close above cap).
     - `header_timeout_ms` (e.g., 5000 ms) and `idle_keepalive_timeout_ms` (e.g., 15000 ms) via periodic sweep on `reactor_poll_events` timeout.
     - `max_reqs_per_conn` (e.g., 1000) to rotate long-lived connections.
   - Switch `send_all_nb` to register `ISURUS_IO_WRITE` on `EAGAIN` instead of spinning 64 times.
   - Wire `tests/test_http_parse_fuzz.c` (extend with CL/TE, duplicate CL, header-count cap, oversized line, embedded NUL, mixed-case `Connection`, and HTTP/1.0 keep-alive cases) into CI.
4. **Outbound Client Caps**:
   - Add `max_response_bytes` cap (e.g., 16 MiB) and connect/read timeouts to `isurus_raw_http_request` and `--connect-timeout`/`--max-time` to `isurus_raw_https_curl`.

### Phase 2: Server-Side TLS Termination & Load Testing
1. **TLS Backend Integration (behind `FFI("tls")` / optional compile flag)**:
   - Choose a single audited C-ABI library: **OpenSSL 3.x** (widely available in CI/Linux) or **rustls C ABI (`rustls-ffi`)** (memory-safe, aligns with Isurus's Rust toolchain).
   - Extend `runtime/` with a non-blocking memory-BIO / socket-BIO adapter driven by `isurus_reactor_*`:
     - Handle `SSL_ERROR_WANT_READ` / `SSL_ERROR_WANT_WRITE` via `isurus_reactor_mod`.
     - Enforce **TLS 1.2+ (default TLS 1.3)**, strong AEAD cipher suites only, disable compression and renegotiation.
     - Enforce `handshake_timeout_ms` (e.g., 5000 ms) to stop TLS handshake slowloris.
     - Configure **ALPN callback**: advertise `["h2", "http/1.1"]` (Phase 3) or `["http/1.1"]` (Phase 2).
   - Extend `packages/ffi_tls/lib.isr` with server-side linear handles (`TlsListener`, `TlsConn`) and `tls_negotiated_alpn(conn) -> str`.
2. **TLS Load Testing Harness**:
   - Extend `bench/http_load_bench.py` (or add `wrk`/`h2load` runner) for TLS 1.3 loopback tests:
     - Handshake-per-request (cold) vs. keep-alive (warm) RPS and p50/p95/p99 latency.
     - Slowloris & partial-handshake resilience test (ensure active legitimate traffic stays unaffected under slow clients).
     - Memory/RSS leak check across 100k TLS connections (confirm arena + `SSL_free` hygiene).

### Phase 3: HTTP/2 Framing, HPACK & ALPN Readiness
1. **Transport Prerequisite**:
   - Complete Phase 1 binary-safe `recv`/`send` and Phase 2 ALPN (`h2`) negotiation (plus optional `h2c` prior-knowledge preface detection for local benchmarks).
2. **HTTP/2 Connection Layer (Recommended: wrap `nghttp2` first; pure C99 only if zero-dep is mandatory)**:
   - Connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`) validation and initial `SETTINGS` exchange.
   - Frame parser/serializer with strict bounds:
     - `MAX_CONCURRENT_STREAMS` (e.g., 100)
     - `INITIAL_WINDOW_SIZE` (65535) and connection flow-control window enforcement
     - `MAX_FRAME_SIZE` (16384 default, capped)
     - `MAX_HEADER_LIST_SIZE` (16384)
   - HPACK dynamic table memory cap (4096 bytes) to mitigate HPACK bomb DoS.
   - **Rapid Reset (`CVE-2023-44487`) mitigation**: track `RST_STREAM` rate per connection and send `GOAWAY(ENHANCE_YOUR_CALM)` above threshold.
   - **Continuation flood mitigation**: cap `CONTINUATION` frames per header block and total header bytes before decoding.
   - Strict pseudo-header validation (`:method`, `:scheme`, `:authority`, `:path`), reject uppercase header names, reject connection-specific headers (`Connection`, `Transfer-Encoding`, `Keep-Alive`, `Upgrade`).
3. **Reactor Integration & Verification**:
   - Map each HTTP/2 stream to the same request/response struct produced by the Phase 1 HTTP/1.1 parser so `http_route_match` and `http_guard` middleware work identically across `HTTP/1.1` and `HTTP/2`.
   - Test suite: `h2spec` conformance suite + `h2load` multiplexing benchmark + Rapid Reset / CONTINUATION flood regression tests.

---

## 4. Recommended Verification Checklist

- [ ] No modifications made to `/tmp/isurus_320` (confirmed read-only).
- [ ] Phase 1: `test_http_parse_fuzz.c` covers CL/TE, duplicate CL, header count/size caps, missing `\r\n\r\n`, embedded NUL, mixed-case `Connection`, and HTTP/1.0 persistence.
- [ ] Phase 1: `SIGPIPE` verified safe on abrupt peer RST; reactor does not spin on slow readers.
- [ ] Phase 2: TLS 1.3 handshake + ALPN (`http/1.1`) verified under `h2load`/`wrk` and slow-handshake stress.
- [ ] Phase 3: `h2spec` passes and Rapid Reset / CONTINUATION flood limits trigger `GOAWAY`.

UNVERIFIED / GAPS:
- `isurus_tls_*` C implementations do not exist anywhere in `/tmp/isurus_320` (only `extern fn` declarations in `packages/ffi_tls/lib.isr`).
- `tests/test_http_parse_fuzz.c` lines 201–407 were not read in full; Wave N commit `ef4b624` notes `HTTP fuzz 101/101 + CI`.
