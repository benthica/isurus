# Isurus Async Runtime Architecture (Wave 13 Track 1)

## Overview

`runtime/isurus_async_runtime.h` is a standalone, header-only, strict ISO C99
(`-std=c99 -O2 -Wall -Wextra -Werror -pthread`, zero `-lm`, all functions
`static inline`) multi-core work-stealing async task scheduler and non-blocking
I/O runtime. It complements the existing single-reactor network engine
(`runtime/isurus_reactor_net.h`) and queue-based scheduler
(`runtime/isurus_scheduler.h`) without symbol collisions.

The pure Isurus surface layer lives in `packages/isurus_async_std/` with zero
declared capabilities (`[policy] allow = []`) and `pre`/`post` contracts over
all five core abstractions: `TimeoutBudget`, `CancelToken`, `TaskGroup`,
`BoundedChannel`, and `SelectOutcome`.

## Components

1. **Multi-Worker Work-Stealing Threadpool (`isurus_async_runtime_t`)**
   - `N` OS worker threads (POSIX `pthread` / Win32 threads), each owning a
     growable power-of-two ring deque (`isurus_async_deque_t`).
   - Owner fast path: LIFO `pop_bottom` for cache locality.
   - Thief path: FIFO `steal_top` from `(worker_id + i) % num_workers` for
     balanced multi-core utilization.
   - External `isurus_async_spawn` assigns tasks round-robin across worker
     deques and signals `wake_cv`.
   - Strict ISO C99 compatibility: uses per-deque mutex guards rather than C11
     `<stdatomic.h>`, eliminating data races across GCC/Clang/MSVC.

2. **Structured Hierarchical Cancellation (`isurus_cancel_token_t`)**
   - Parent-to-child tree with automatic deadline clamping
     (`min(parent.deadline_ms, child.deadline_ms)`).
   - `isurus_cancel_trigger` marks the token cancelled, snapshots its child
     array under lock, releases the lock, and recursively triggers children
     (preventing AB-BA lock inversion).
   - `isurus_cancel_is_cancelled` checks the token and walks the `parent` chain
     against monotonic time (`CLOCK_MONOTONIC` / `GetTickCount64`), providing
     immediate visibility for both explicit cancellation and deadline expiry.

3. **Bounded MPMC Channel (`isurus_async_chan_t`)**
   - Fixed-capacity ring buffer supporting arbitrary fixed `elem_size` (defaults
     to `sizeof(void*)` when `0`).
   - Mutex + dual condition variables (`not_empty`, `not_full`).
   - Blocking `send`/`recv` with optional `timeout_ms` and
     `isurus_cancel_token_t*`, non-blocking `try_send`/`try_recv`, and graceful
     `close` broadcasting to all blocked waiters.
   - After `close`, buffered items remain readable until drained, after which
     receivers observe `ISURUS_ASYNC_CLOSED`.

4. **Task Handles & Combinators (`isurus_task_handle_t`)**
   - Reference-counted heap-allocated `isurus_task_state_t` (starts at `2` when
     a handle is requested, `1` for fire-and-forget) so workers and waiters can
     finish in any order without use-after-free.
   - `isurus_async_await`: waits on `done_cv` with optional timeout/cancellation.
   - `isurus_async_join_all`: awaits an array of handles under a shared deadline.
   - `isurus_async_select_first`: races 2+ handles and returns the index and
     result of the first handle to complete or cancel.

5. **Non-Blocking I/O Poller & Async TCP**
   - Cross-platform backend selection:
     - Linux: `epoll` (`ISURUS_ASYNC_BACKEND_EPOLL`)
     - macOS / BSD: `kqueue` (`ISURUS_ASYNC_BACKEND_KQUEUE`)
     - Other POSIX: `poll` (`ISURUS_ASYNC_BACKEND_POLL`)
     - Windows: `WSAPoll` (`ISURUS_ASYNC_BACKEND_WSAPOLL`)
   - Single-fd sliced readiness polling (`isurus_async_wait_fd`) polls in 5 ms
     slices so blocked TCP operations respond promptly to cancellation tokens
     and per-operation timeouts.
   - Helpers: `isurus_async_tcp_listen`, `isurus_async_tcp_accept`,
     `isurus_async_tcp_connect`, `isurus_async_tcp_read`,
     `isurus_async_tcp_write`, `isurus_async_tcp_read_exact`,
     `isurus_async_tcp_write_all`, `isurus_async_close_sock`.

## Thread-Safety & Shutdown Invariants

- **No nested parent/child token locks**: `isurus_cancel_init`,
  `isurus_cancel_trigger`, and `isurus_cancel_destroy` never hold a parent's
  mutex and a child's mutex simultaneously.
- **No leaked tasks on shutdown**: `isurus_async_runtime_shutdown(rt, drain)`
  joins all workers first, then drains and releases any unexecuted tasks (when
  `drain == 0`), marking their handles `ISURUS_TASK_CANCELLED` and waking all
  awaiters before freeing deques and mutexes.
- **Monotonic timed waits**: On Linux/POSIX (non-Apple), condvars use
  `CLOCK_MONOTONIC` via `pthread_condattr_setclock` to stay immune to wall-clock
  jumps.
- **Pool-starvation caution**: Tasks that synchronously await another task
  scheduled on the *same* fixed-size pool should be sized with sufficient
  workers or separated into distinct server/client pools (as done in
  `test_tcp_loopback_fanout`).

## Verified Benchmarks & Test Results (Linux 6.12.105+ x86_64, 2 vCPU, GCC 12.2.0)

| Build Mode | Suite | Result | Measured Metrics |
|---|---|---|---|
| `cc -std=c99 -O2 -Wall -Wextra -Werror -pthread` | `tests/test_async_runtime_c99.c` | 6/6 PASS | 1,200 tasks / 4 workers: **5.26 ms** (**228,331 tasks/s**), **873 steals**, sum=720,600; MPMC 4x4: 1,000 msgs, sum=500,500; TCP loopback (`epoll`): 24 concurrent clients in **5.57 ms** |
| `cc -std=c99 -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror -pthread` | `tests/test_async_runtime_c99.c` | 6/6 PASS (0 leaks, 0 UB) | 1,200 tasks / 4 workers: **19.24 ms** (**62,377 tasks/s**), **892 steals**; TCP loopback (`epoll`): 24 concurrent clients in **10.18 ms** |
| `isurus test` | `packages/isurus_async_std/tests/async_std_test.isr` | 5/5 PASS | `timeout_budget`, `cancel_token`, `task_group`, `bounded_channel`, `select_outcome` |
| `isurus check` | `packages/isurus_async_std/src/lib.isr` | OK | Zero errors, zero capabilities (`uses []`) |
