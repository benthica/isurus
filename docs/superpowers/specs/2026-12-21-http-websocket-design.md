# HTTP Routing & WebSocket — Design Spec

Date: 2026-12-21
Status: Proposed
Stream: 4 of 4 (Web)
Related: `2026-12-21-async-tcp-design.md`, `2026-12-21-filesystem-time-shutdown-design.md`

## Goal

Turn Isurus's single-response HTTP helpers into a real server surface for
backend work: exact method/path routing with correct status codes and
keep-alive, then RFC 6455 WebSocket support on the same connection machinery —
without breaking the existing `http_serve_once` / `http_serve_n` contracts and
without adding Rust dependencies.

## Current state (verified)

| Builtin | Signature | Behavior |
| --- | --- | --- |
| `http_serve_once` | `(i64, str) -> res[str, str]` | binds `127.0.0.1:port`, accepts one connection, one `recv` into a 1 KiB buffer, always replies `200` with `Connection: close`, returns the request target |
| `http_serve_n` | `(i64, i64, str) -> res[i64, str]` | same, loops `max_reqs` times, counts a request even when the write fails |

Both are `Net.Listen`-gated (`src/checker.rs:920,928`) and implemented inline
in `runtime/isurus_rt.h:873–988`. The listener backlog is `4`/`16`, the request
buffer is not incremental, there is no method handling, no status selection, no
header parsing, and no keep-alive. The TCP write path is `strlen`-based
(`isurus_raw_tcp_write_all_timeout`, `:3003`), so binary payloads cannot be sent
through it.

The runtime has no SHA-1 and no base64 helper (verified by search), which the
WebSocket handshake requires.

## Part A — HTTP routing (ships first, independent of async)

Routing is a self-contained feature and can land before the async loop is
ready. It is driven by the async loop once available; the legacy
single-connection behavior remains only in `http_serve_*`.

### A1 — API

```isurus
http_server_new(port: i64) -> res[i64, str]
http_server_free(server: i64) -> unit
http_route(server: i64, method: str, path: str, status: i64, body: str) -> res[unit, str]
http_serve(server: i64, max_requests: i64, timeout_ms: i64) -> res[i64, str]
```

- Capability: `Net.Listen` for all of the above.
- `http_server_new` binds `127.0.0.1:port` (`port = 0` allowed; add
  `http_server_port(server) -> res[i64, str]` for ephemeral ports).
- `http_route` registers a static response. `method` is one of
  `GET HEAD POST PUT PATCH DELETE OPTIONS` (case-sensitive, uppercase;
  other values → `Err`). `path` must start with `/`; it is matched
  byte-exactly and **excludes** the query string. `status` must be
  `100..=599`.
- Duplicate `(method, path)` registration → `Err`; first registration wins
  otherwise. Order independence is a deliberate goal: a route table, not a
  matcher chain.
- `http_serve` runs the server for `max_requests` requests (`< 0` = unbounded)
  and returns the number served.

### A2 — Request handling contract

- **Incremental parsing** with bounded reads. Never assume one `recv` holds a
  request (the current 1 KiB path does).
- Limits (configurable via `http_server_set_limits(server, header_bytes,
  body_bytes, request_line_bytes)`; defaults):
  - request line > 2 KiB → `414`
  - headers > 8 KiB → `431`
  - body > 1 MiB → `413`
  - whole-request deadline → `408`
- Only `Content-Length` request bodies are supported in v1. `Transfer-Encoding:
  chunked` → `501`; a missing length on a method with a body → `411`.
  This is explicit so nobody assumes chunked works.
- **Method routing:**
  - exact `(method, path)` match → registered status and body
  - path registered under another method → `405` with `Allow` listing the
    methods registered for that path, sorted
  - otherwise → `404`
  - `HEAD` reuses the `GET` route's status and `Content-Length` but sends no
    body.
- **Query strings** are not part of matching; the raw target remains available
  to the application (see A3) and is `untrusted`.
- Keep-alive: HTTP/1.1 defaults to persistent; `Connection: close` on the
  request or reaching the per-connection cap closes. Idle timeout applies
  between requests. Response carries `Content-Length` and the appropriate
  `Connection` header.
- Malformed framing (bad request line, invalid header syntax) → `400`.
- No `Date` header in v1 (avoids a `Clock` capability dependency); documented.

### A3 — Dynamic handlers (stage 2)

Static route tables are enough for health checks, redirects, and fixed
payloads. Per-request logic needs a callable. Isurus already ships function
pointers and closures, so stage 2 adds:

```isurus
http_route_fn(server: i64, method: str, path: str, handler: fn(str) -> str) -> res[unit, str]
```

where the argument is a length-delimited request target plus body accessor, and
the return is the response body. This is **not** in Part A's MVP; the routing
table shipped first must not be designed in a way that blocks it. Concretely:
store routes as `{method, path, kind, status, body, handler_slot}` so adding the
function variant is additive.

### A4 — Error and taint policy

- Request target, header values, and bodies enter as `untrusted[str]`.
  Routing compares them without letting them reach `Proc`/`FS.*`/`Net.*`
  sinks; the checker enforces `E223`.
- `http_serve` must respect `--deny Net.Listen` and `allow_hosts`
  exactly as the existing helpers do.
- **Shutdown:** once `signal_interrupted()` is set, `http_serve` stops
  accepting new connections, lets in-flight requests finish up to their
  deadline, and returns `Ok(served)`. Open WebSocket sessions are closed with
  code `1001` (going away). See the filesystem/shutdown spec for the bounded
  wakeup guarantee.

## Part B — WebSocket (stage 2, depends on async TCP)

WebSocket is a protocol layer over the async completion API. It does not use
`http_serve_*` and must not be built on the `strlen` write path.

### B1 — Handshake

- Only on an explicitly opted-in route: `ws_route(server, path) -> res[unit, str]`
  (or a route kind passed to `http_route`). A WebSocket upgrade arriving at a
  normal HTTP route is rejected with `400`, not silently accepted.
- Validate: `Upgrade: websocket` (case-insensitive token),
  `Connection` contains `upgrade`, `Sec-WebSocket-Version: 13`,
  `Sec-WebSocket-Key` present and 16 bytes of base64. Otherwise `426` with
  `Sec-WebSocket-Version: 13` for version errors, `400` otherwise.
- Accept key is `base64(SHA1(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))`
  per RFC 6455. The runtime needs a minimal SHA-1 and base64 encoder for this.
  **SHA-1 here is protocol-mandated and is not used for authentication or
  integrity of secret material**; document that and never expose it as a
  general hash builtin.
- **Preserve bytes after the `\r\n\r\n` header terminator.** The async recv
  buffer may already contain the first WebSocket frame. Those bytes must be
  handed to the session, not dropped. This is the single most common upgrade
  bug and gets a dedicated test.
- Origin policy: `ws_accept(..., origin_allowlist)` where the allowlist is an
  explicit string list; default is deny unless `"*"`. No implicit same-origin
  guessing.
- Send `101 Switching Protocols` with `Upgrade`, `Connection`, and
  `Sec-WebSocket-Accept`, then transfer the stream to exactly one session
  owner.

### B2 — Session API

```isurus
ws_accept(loop: i64, stream: i64, origin_allowlist: str) -> res[i64, str]
ws_poll(session: i64, timeout_ms: i64) -> res[opt[i64], str]
ws_msg_kind(msg: i64) -> i64          # 1 text, 2 binary, 8 close, 9 ping, 10 pong
ws_msg_len(msg: i64) -> i64
ws_msg_bytes(msg: i64) -> untrusted[str]
ws_msg_release(msg: i64) -> unit
ws_send_text(session: i64, data: str, len: i64) -> res[i64, str]
ws_send_binary(session: i64, data: str, len: i64) -> res[i64, str]
ws_ping(session: i64, data: str, len: i64) -> res[i64, str]
ws_close(session: i64, code: i64, reason: str, len: i64) -> res[unit, str]
ws_session_free(session: i64) -> unit
```

- All lengths are explicit; `ws_msg_len` is authoritative and embedded NULs
  are preserved (see the async binary contract).
- Payloads are `untrusted[str]`.

### B3 — Framing rules

- Server→client frames are never masked; client→server frames must be masked
  or the connection is closed with `1002`.
- Fragment continuation reassembly with a max message size (default 8 MiB) →
  `1009` when exceeded. Max frame (default 1 MiB) → `1009`.
- Control frames (`close`, `ping`, `pong`) must be unfragmented and ≤ 125
  bytes → `1002` otherwise.
- Text frames must be valid UTF-8 → `1007`. Binary frames are not validated.
- Ping is answered with an identical-payload pong; pong is reported to the
  application (kind `10`) so it can drive liveness.
- Close handshake: send close, wait up to 1 s for the peer echo, then close
  TCP. Close exactly once on error, timeout, or shutdown. Unknown close codes
  are rejected.
- Bounded idle/close timeouts; an idle WebSocket must not delay other
  connections (covered by the async loop's fairness invariant).

## Testing

Extend `tests/integration.rs` beside `v11_cli_args_fs_and_string_stdlib`,
`run_v07_proc_and_live_local_http_and_policy_deny`, and
`v12_multi_request_http_serve_n_and_https_policy`:

**Legacy compatibility**

- `http_serve_once` / `http_serve_n` outputs unchanged.
- `--deny Net.Listen` still blocks the new server too.

**Routing**

- Exact route hit returns the registered status and body.
- `404` for unknown path; `405` + sorted `Allow` for wrong method.
- Query string does not affect matching.
- Split request across multiple writes.
- Limits: `414`, `431`, `413`, `408`, `501` for chunked, `411` for missing
  length.
- Duplicate route registration rejected.
- Keep-alive: three requests on one connection; `Connection: close` honored.
- `HEAD` returns headers with `Content-Length` and no body.
- Ephemeral port via `http_server_port`.

**WebSocket**

- RFC 6455 handshake vector: known key → known accept value.
- Upgrade rejected on a plain HTTP route.
- Bytes following the handshake header are delivered as the first frame.
- Text round trip, binary round trip with embedded NUL (length-checked, no
  `strlen` truncation).
- Fragmented message reassembly; oversized message → `1009`.
- Unmasked client frame → `1002`; invalid UTF-8 text → `1007`.
- Ping/pong and close handshake with code echo.
- Idle WebSocket does not delay a second HTTP client on the same server.
- Cleanup after disconnect, idle timeout, and `async_stop`.

All tests use loopback and OS-assigned ports, with bounded deadlines, on
Linux/macOS/Windows.

## Files touched (implementation)

- `runtime/isurus_rt.h` — HTTP parser/route table, WebSocket framing, minimal
  SHA-1 + base64 (handshake-only), session state.
- `src/checker.rs` — new signatures, `Net.Listen` gates, `untrusted` returns.
- `src/codegen_c.rs` — builtin dispatch.
- `SPEC.md`, `ROADMAP.md` — document routing/WS and their limits.
- `tests/integration.rs` — cases above.

## Milestones

1. **M1 — HTTP routing core** (no async dependency): parse, route table,
   `404`/`405`, limits, keep-alive, `HEAD`, error statuses. Runs over the
   async loop when present.
2. **M2 — Dynamic handler routes** (`http_route_fn`) using existing function
   pointers/closures.
3. **M3 — WebSocket handshake** with buffered-byte preservation and `101`.
4. **M4 — Frames**: text/binary, fragmentation, control frames, close
   handshake, size/UTF-8 enforcement.
5. **M5 — Lifecycle hardening**: idle timeouts, shutdown integration, leak
   checks.

## Non-goals

- HTTP/2, HTTP/3, TLS termination.
- Chunked request bodies (explicitly `501` in v1).
- Multipart, compression, cookies, sessions, auth frameworks.
- A template engine or JSX-like response builder.
- Proxying/upstream connections.
- WebSocket extensions (`permessage-deflate`) and subprotocol negotiation
  beyond reporting the requested header.

## Risks

- The default per-connection cap and keep-alive change latency expectations
  compared to the old one-shot helpers; the legacy API stays one-shot so
  nothing breaks.
- Adding SHA-1 invites reuse; keeping it out of the public hash namespace and
  documenting its handshake-only role is mandatory.
- WebSocket framing over a NUL-terminated `str` requires discipline at every
  boundary; the dedicated embedded-NUL test exists to catch regressions.
- Without async M1–M3, WebSocket cannot ship; Part A is intentionally split so
  routing delivers value first.
