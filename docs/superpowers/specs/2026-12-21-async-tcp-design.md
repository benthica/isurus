# Native Async TCP I/O — Design Spec

Date: 2026-12-21
Status: Proposed
Stream: 3 of 4 (Async runtime foundation)
Related: `2026-12-21-http-websocket-design.md`, `2026-12-21-filesystem-time-shutdown-design.md`

## Goal

Give Isurus a real async I/O foundation for long-lived servers: server-side TCP
accept/recv/send/close driven by native `epoll` (Linux), `kqueue`
(macOS/FreeBSD), and `IOCP` (Windows), with explicit operation completion,
deadlines, cancellation, and bounded shutdown — without adding a Rust
dependency or a second copy of the runtime.

This spec is the foundation the HTTP/WebSocket stream builds on. Outbound
TCP, UDP, TLS, files, pipes, and consoles are later milestones.

## Current state (verified)

`runtime/isurus_rt.h:2832–3040` ships `tcp_listen`, `tcp_accept_timeout`,
`tcp_read_timeout`, `tcp_write_all_timeout`, `tcp_close`,
`http_set_sock_timeouts`, `io_poll_sleep_ms`; all wait with `select` on
blocking sockets and use `strlen` for writes.

`runtime/isurus_rt.h:3811–3969` ships a **readiness** reactor
(`reactor_new/add/del/poll/close`, `ISURUS_IO_READ=1`, `ISURUS_IO_WRITE=2`) backed
by:

| Platform | Backend | Notes |
| --- | --- | --- |
| Linux | `epoll_wait`, one event | level-triggered; `add` is `EPOLL_CTL_ADD` only |
| macOS/FreeBSD | `kevent`, one event | `add`/`del` semantics differ from epoll |
| Windows | `WSAPoll`, fixed 1024 slots | readiness only, not IOCP |

Defects that block scaling:

1. `reactor_poll` returns a bare fd, `0` for timeout, `-1` for error. Socket
   handle `0` is therefore ambiguous with a timeout.
2. Event flags are dropped, so a caller cannot tell readable from writable
   when both are registered.
3. Re-registration is `EPOLL_CTL_ADD`-only; `kqueue` uses `EV_ADD | EV_ENABLE`
   with different duplicate rules; `WSAPoll` differs again.
4. Nothing performs readiness→operation translation, so every caller must
   hand-roll nonblocking syscalls and partial I/O.
5. No IOCP path, so Windows servers cannot scale without thread-per-connection.
6. Sockets are blocking outside the timeout helpers.

## Design principles

- **Additive.** `reactor_*` and all `tcp_*` helpers keep their current
  behavior; existing programs and tests (`v24_async_io_reactor`,
  `v22_nonblocking_tcp_listen_and_timeout_poll`, `v23_socket_io_timeout_helpers`)
  must pass unchanged.
- **Completions, not readiness.** The new API reports "this operation
  finished with this outcome", which maps honestly to `IOCP` and can be built
  on top of level-triggered `epoll`/`kqueue`.
- **One terminal outcome per operation.** Success, failure, cancellation, or
  timeout — exactly once.
- **Runtime owns buffers until release.** No borrowed pointers cross a wait.
- **Self-contained strict C99.** Everything ships inside `isurus_rt.h`; the
  embedded-runtime test (`tests/installed.rs`) must keep passing and
  `isurus emit-c` must not require external headers.

## API surface

Opaque handles are `i64` (same convention as `tcp_*` / `reactor_*`).
New builtins are capability-gated and return `res` so failures are explicit.

### Loop

```isurus
async_loop_new() -> res[i64, str]
async_loop_close(loop: i64) -> unit
async_stop(loop: i64) -> unit
async_next(loop: i64, timeout_ms: i64) -> res[opt[i64], str]
async_listener_port(listener: i64) -> res[i64, str]
```

- `async_loop_new` selects the native backend at compile time. Unsupported
  platforms return `Err("async: unsupported platform")` rather than a stub
  that pretends to work.
- `async_next` returns `Some(op_id)` for the next completed operation, `None`
  when the wait elapsed with no completion, and `Err` only for a loop-level
  failure. This removes the fd-`0` ambiguity: ids are opaque and nonzero.
- `async_listener_port` resolves an ephemeral (`port = 0`) listener via
  `getsockname`, needed for tests on OS-assigned ports.
- `async_stop` marks the loop stopping, fails pending operations as
  cancelled, and wakes the backend so `async_next` returns promptly.

### Operations

```isurus
async_tcp_listen(loop: i64, port: i64) -> res[i64, str]
async_accept(loop: i64, listener: i64) -> res[i64, str]
async_recv(loop: i64, stream: i64, max_bytes: i64, timeout_ms: i64) -> res[i64, str]
async_send(loop: i64, stream: i64, data: str, len: i64, timeout_ms: i64) -> res[i64, str]
async_close(loop: i64, stream: i64) -> res[i64, str]
async_cancel(loop: i64, op: i64) -> res[unit, str]
```

- `async_tcp_listen` binds `127.0.0.1` like the existing helpers (binding a
  public interface is a later, explicitly scoped decision).
- `async_accept/recv/send/close` return an **operation id**, not the result.
  The result is read through the accessors after `async_next` reports it.
- `timeout_ms < 0` means no deadline; `>= 0` is a deadline in milliseconds
  from submission. Callers that need bounded shutdown pass a finite value.
- `async_send` takes an explicit `len` and copies `len` bytes into an
  op-owned buffer. `str` is NUL-terminated, so a `strlen`-based write cannot
  send binary; the explicit length fixes that. Copy cost is accepted in v1;
  zero-copy is a follow-up.
- `async_close` completes only after pending operations on that stream have a
  terminal outcome. It closes the descriptor exactly once.

### Result accessors

```isurus
async_op_status(op: i64) -> i64        # 0 pending, 1 ok, 2 cancelled, 3 failed
async_op_count(op: i64) -> i64         # bytes transferred
async_op_fd(op: i64) -> i64            # accepted stream for accept ops, else -1
async_op_bytes(op: i64) -> untrusted[str]
async_op_error(op: i64) -> opt[str]
async_op_release(op: i64) -> unit
```

- Accessors read the op but never change its outcome; they are valid until
  `async_op_release`.
- `async_op_bytes` is the received payload (recv) or the sent payload (send),
  NUL-terminated for convenience, with `async_op_count` as the **authoritative
  length**.
- **Binary contract:** embedded NUL bytes are preserved in the buffer and
  counted by `async_op_count`, but any `strlen`-based consumer truncates.
  Protocol layers (HTTP/WebSocket) must use `async_op_count`. A first-class
  dynamic byte-buffer type is a follow-up; it is not required for v1 because
  length-delimited access is sufficient.
- `async_op_error` carries a short stable message (`"timeout"`,
  `"cancelled"`, `"eof"`, `"would_block"`, `"fd_exhausted"`, ...).
- `async_op_release` frees the op and its buffers. Releasing twice is a
  no-op; the runtime must not double free.
- Received data is `untrusted[str]` so the taint rules (`E223`) apply to
  anything a remote peer sends.

## Backend mapping

Common layer translates one deadline + one resource into a backend request.

| Concern | Linux (`epoll`) | macOS/FreeBSD (`kqueue`) | Windows (`IOCP`) |
| --- | --- | --- | --- |
| Socket mode | nonblocking | nonblocking | `WSA_FLAG_OVERLAPPED` |
| Accept | `accept4`/`accept` on `EPOLLIN` | `accept` on `EVFILT_READ` | `AcceptEx` + `GetAcceptExSockaddrs` |
| Recv | `recv` on `EPOLLIN` | `recv` on `EVFILT_READ` | `WSARecv` |
| Send | `send` loop on `EPOLLOUT` | `send` loop on `EVFILT_WRITE` | `WSASend` |
| Cancel | op suspended, fd stays registered | op suspended | `CancelIoEx` |
| Wait | `epoll_wait` | `kevent` | `GetQueuedCompletionStatusEx` |
| Shutdown wake | `eventfd` | `EVFILT_USER` | `PostQueuedCompletionStatus` |
| Close | `close` | `close` | `closesocket` after drain |

- Linux/macOS use **level-triggered** registration so the common translation
  layer stays simple and cannot lose edges.
- IOCP is completion-based: an `OVERLAPPED`-associated structure must stay
  allocated until its completion is dequeued, **including after
  cancellation**. The common layer models this with a per-op refcount that
  `async_op_release` drops only once the completion has been drained.
- Windows closes: `CancelIoEx` then drain, then `closesocket`.
- `accept` under descriptor exhaustion returns a failed op with
  `"fd_exhausted"`, not a busy loop.

## Lifecycle and invariants

1. Every submitted op reaches exactly one state: `ok`, `cancelled`, or
   `failed`. A cancelled op still consumes a terminal `async_next` slot so
   callers cannot hang.
2. An op's buffers belong to the runtime from submission until
   `async_op_release`. The caller's `str` may be freed immediately after
   `async_send` returns.
3. `async_cancel` on an already-terminal op is a no-op returning `Ok`.
4. `async_loop_close` with pending ops: fail them as `cancelled`, drain the
   backend, free all ops, then release the backend handle.
5. A single `async_next` call does at most a bounded amount of work (one
   backend wait, then one common-layer translation). One busy connection must
   not starve accept completions on another.
6. No operation may block the calling thread beyond the documented deadline.
7. `async_stop` is idempotent and composes with the signal flag from the
   filesystem/shutdown spec: the loop waits in slices of at most 100 ms, so a
   delivered `SIGTERM` is observed within that bound without a separate
   async-signal-safe path.

## Capabilities and taint

- `async_loop_new`, `async_next`, `async_cancel`, `async_stop`,
  `async_op_*`, `async_loop_close` — no capability (they only touch
  runtime-owned state).
- `async_tcp_listen`, `async_accept`, `async_recv`, `async_send`,
  `async_close` — `Net.Listen`, matching the existing `tcp_*` family. No new
  capability name is introduced, so existing capability budgets and
  `isurus.lock` files stay valid.
- Network input is `untrusted[str]`. The checker must reject feeding
  `async_op_bytes` output into `Proc`/`FS.*`/`Net.*` sinks without
  validation (`E223`), exactly like `tcp_read_timeout`.
- Scoped capabilities (`Net.Listen("127.0.0.1:8080")`) are planned; v1 keeps
  the loopback bind and the existing `allow_hosts` runtime guard.

## Testing

Extend `tests/integration.rs` beside `v24_async_io_reactor`, running the
native backend for the CI matrix OS (`ubuntu-latest`, `macos-latest`,
`windows-latest`):

- Backend selection: assert the expected native backend is compiled in and
  that `async_loop_new` succeeds on all three OSes.
- Real loopback traffic on `port = 0` via `async_listener_port`.
- accept → recv → send → close happy path with a real client.
- Split/partial reads: client sends in two writes with a delay.
- Partial writes and backpressure: small receive window / large payload,
  assert `async_op_count` accumulates and completion only fires when done.
- EOF and half-close: client `shutdown(SHUT_WR)` yields `"eof"`.
- Concurrent clients: 32 connections, all served without blocking one
  connection on another.
- Deadline: an idle stream yields `"timeout"` at the deadline.
- Cancellation: cancel before completion; assert exactly one terminal
  outcome and no leak.
- `async_stop` during a blocked `async_next` returns promptly.
- Close with pending ops drains and does not use a freed descriptor.
- Id-0 regression: a completion must never be confused with "no completion".
- Legacy compatibility: `reactor_*` and `tcp_*` tests unchanged.
- Lifecycle/leak checks in the Linux ASan/UBSan/LSan job.

## Files touched (implementation)

- `runtime/isurus_rt.h` — new async section placed **inside** the include guard
  (the current guard ends before the reactor block, `:3556`; new code must not
  repeat that layout so `emit-c` embedding stays correct), backend blocks,
  common op table.
- `src/checker.rs` — signatures + `Net.Listen` gates + `untrusted` return for
  `async_op_bytes`.
- `src/codegen_c.rs` — builtin dispatch entries; keep `include_str!` layout.
- `SPEC.md`, `ROADMAP.md` — document the completion API and mark progress.
- `tests/integration.rs` — cases above.

## Milestones

1. **M1 — Linux `epoll`**: loop, listen, accept, recv, send, close,
   deadlines, release. Full test set on `ubuntu-latest`.
2. **M2 — macOS/FreeBSD `kqueue`**: same contract; handle `kevent` ident
   semantics and close-removes-registration.
3. **M3 — Windows `IOCP`**: overlapping sockets, `AcceptEx`, drain-on-cancel,
   `PostQueuedCompletionStatus` wake. `WSAPoll` stays on the legacy path.
4. **M4 — Hardening**: cancellation races, fd-exhaustion behavior, multi-target
   build check, sanitizer coverage, docs.

## Explicit non-goals (next milestones, separate specs)

- Outbound TCP connect and client-side streams.
- UDP datagrams.
- TLS (belongs with a transport-security spec; do not hand-roll crypto).
- Regular files, pipes, and consoles — `epoll` cannot watch regular files and
  IOCP needs overlap-capable handles, so they must not be promised under the
  same contract.
- Zero-copy send, io_uring, and a dynamic byte-buffer type.

## Risks

- IOCP semantics differ fundamentally from readiness; keeping the completion
  contract identical across backends is the main design cost.
- `CancelIoEx` racing with completion is the classic source of
  use-after-free; the completion-drain refcount is mandatory, not optional.
- Level-triggered `epoll` can produce repeated wakeups for a stream the caller
  ignores; document that callers must drain or re-register.
