# Phase D #11: Runtime Concurrency, Reactor, Timers, Cancellation & Bounded Queue Spec

- **Repo:** `/tmp/isurus_320` (HEAD `cdd0c84`, Wave P merged) — **READ-ONLY audit**
- **Scope:** `runtime/isurus_rt.h`, `src/codegen_c.rs`, `src/checker.rs`, `tests/track2_generics_reactor.rs`, `examples/`
- **Date:** 2026-12-23

---

## 1. Current Capabilities (Verified in Source)

### 1.1 Structured Concurrency (`scope` / `spawn`)
- **Runtime API** (`runtime/isurus_rt.h:2011–2112`):
  - `isurus_scope` (dynamic array of `HANDLE` on `_WIN32` / `pthread_t` on POSIX, growth factor 2× starting at cap 4).
  - `isurus_scope_new(void)` — zero-initialized scope handle.
  - `isurus_scope_spawn(isurus_scope* s, void* (*fn)(void*), void* arg)` — spawns a 1:1 OS thread (`_beginthreadex` via `isurus_win_thread_trampoline` on Win32; `pthread_create` on POSIX). On failure prints `ISURUS CONCURRENCY FAILURE` and calls `exit(104)`. Sets `isurus_str_rc_mt = 1` before `pthread_create` on POSIX (`runtime/isurus_rt.h:2095`).
  - `isurus_scope_join(isurus_scope* s)` — sequentially joins all threads (`WaitForSingleObject(..., INFINITE)` + `CloseHandle` on Win32; `pthread_join` on POSIX) and frees `s->threads`.
- **C Codegen** (`src/codegen_c.rs:2477–2585`):
  - `Stmt::Scope` emits `isurus_scope scope_N = isurus_scope_new();`, pushes onto `self.scope_stack`, emits body with its own `rc_scopes` / `zeroize_scopes`, drops top RC scope, and emits `isurus_scope_join(&scope_N);`.
  - `Stmt::Spawn` emits a `typedef struct` (`tramp_N_args`) and a `static void* tramp_N(void* __raw)` function into `self.trampolines`. Heap-allocates args via `malloc` (checked with `isurus_oom()`), calls callee, zeroizes PQC secret return/args when `pqc::contains_secret(...)`, calls `free(__a)`, and returns `NULL`.
  - **Early-return join safety:** `isurus_scope_join` is emitted in reverse `scope_stack` order on `Stmt::Return` (`src/codegen_c.rs:2668–2670`, `2679–2681`) and `ExprKind::Try` (`src/codegen_c.rs:4161–4163`).
- **Static Checking** (`src/checker.rs:2810–2921`):
  - `E209_SPAWN_OUTSIDE_SCOPE` when `scope_depth == 0`.
  - `E238_CLOSURE_NON_SEND_CAPTURE` for closures capturing non-Send values (`vec`/`map`).
  - `E215_NON_SEND_SPAWN_ARG` for non-Send arguments.
  - `E204_MISSING_CAPABILITY` / `E221_CAPABILITY_SCOPE_EXCEEDED` checking callee's `uses` against caller's `allowed_caps`.
- **Backend Coverage:** C99 backend only. YDIR explicitly returns `YdirError::Unsupported("scope block" | "spawn statement")` (`src/codegen_ydir.rs:563–564`); WGSL rejects `Stmt::Spawn` (`src/codegen_wgsl.rs:432`).
- **String RC Thread Safety** (`runtime/isurus_rt.h:569–588`):
  - Win32: unconditional `InterlockedCompareExchange` spinlock (`isurus_str_rc_lock_flag`).
  - POSIX: `pthread_mutex_t isurus_str_rc_mu`, gated by plain `static int isurus_str_rc_mt` (set to `1` in `isurus_scope_spawn`).

### 1.2 Async I/O Reactor (`ISURUS_RT_SEC:ASYNC_REACTOR_V24`)
- **Runtime API** (`runtime/isurus_rt.h:5305–5541`):
  - Bitmasks: `ISURUS_IO_READ = 1`, `ISURUS_IO_WRITE = 2`, `ISURUS_IO_ERR = 4`, `ISURUS_IO_HUP = 8`.
  - TLS last event mask: `isurus_reactor_last_events_tls` (`__declspec(thread)` / `_Thread_local` / `__thread`), read via `isurus_reactor_last_events()`.
  - `isurus_reactor_new()`, `isurus_reactor_add(rx, fd, events)`, `isurus_reactor_del(rx, fd)`, `isurus_reactor_poll(rx, timeout_ms)`, `isurus_reactor_poll_events(rx, timeout_ms)`, `isurus_reactor_close(rx)`.
  - **Windows (`WSAPoll`):** `isurus_reactor_win_t` with fixed `WSAPOLLFD fds[ISURUS_REACTOR_MAX_FDS]` (`1024`). `add` updates in place if fd already present; `del` swaps with last element; empty set sleeps via `isurus_io_poll_sleep_ms(timeout_ms)`.
  - **Linux (`epoll`):** `epoll_create(16)`, `epoll_ctl` (`EPOLL_CTL_ADD` / `EPOLL_CTL_DEL`), `epoll_wait(..., 1, (int)timeout_ms)`. Maps `EPOLLHUP | EPOLLRDHUP` to `ISURUS_IO_HUP`.
  - **macOS / FreeBSD (`kqueue`):** `kqueue()`, `EV_SET` with `EVFILT_READ` / `EVFILT_WRITE` (`EV_ADD | EV_ENABLE`), `kevent(..., 1, tsp)`. `del` issues two `kevent` calls ignoring return values.
  - **Fallback (`#else`):** all functions return `-1`.
- **Non-blocking Socket Helpers** (`runtime/isurus_rt.h:7798–7957`, inside `ISURUS_RT_SEC:HTTP_WS_T2`):
  - `isurus_reactor_set_nonblock(fd)`, `isurus_reactor_accept_nb(listen_fd)`, `isurus_reactor_recv_nb(fd, max_bytes)`, `isurus_reactor_send_nb(fd, data)`, `isurus_reactor_recv_nb_status(fd, max_bytes)` + `isurus_reactor_recv_last_status()` (TLS: `OK=1`, `EAGAIN=0`, `EOF=-1`, `ERR=-2`), `isurus_reactor_send_nb_off(fd, data, offset)`.
- **Checker Gating** (`src/checker.rs:396–451, 692–747`): all `reactor_*` builtins require `uses: ["Net.Listen"]`.
- **Usage in Examples & Tests:**
  - `tests/track2_generics_reactor.rs:313–394` (`reactor_nonblocking_http_and_tarpit_drip_concurrently`): single-threaded poll loop driving `/health`, `/tarpit`, and `tarpit_tick` with a 20 ms poll timeout.
  - `tests/integration.rs:2807–2812`: basic `reactor_new`/`add`/`poll`/`del`/`close` smoke test.
  - `examples/v32_rest_api.isr:163` and `examples/api_service_kit/service.isr:497`: use `reactor_recv_nb`.

### 1.3 Clock & Sleep Primitives
- `isurus_clock_now_ms()` (`runtime/isurus_rt.h:953–981`) and `isurus_clock_now_ns()` (`runtime/isurus_rt.h:7032–7065`) use `CLOCK_REALTIME` (POSIX) / `GetSystemTimeAsFileTime` (Win32) and integrate with trace replay (`isurus_trace_replay_next("CLOCK")` / `isurus_trace_record_line("CLOCK", ...)`).
- `isurus_sleep_ms()` (`runtime/isurus_rt.h:983–990`) and `isurus_io_poll_sleep_ms()` (`runtime/isurus_rt.h:4297–4307`) wrap `Sleep` / `nanosleep`.
- `isurus_tarpit_new` / `isurus_tarpit_tick` (`runtime/isurus_rt.h:8187, 8202`) compute elapsed time from `isurus_clock_now_ms()`.

### 1.4 Verified Absent Primitives
Confirmed not present in `runtime/isurus_rt.h` or `src/checker.rs`:
- Monotonic clock (`CLOCK_MONOTONIC`, `QueryPerformanceCounter`, `mach_absolute_time`).
- Timer wheel, min-heap scheduler, or deadline tracking.
- Cancellation tokens / cooperative abort signals.
- Bounded task queue, semaphore, or thread pool / backpressure mechanism.
- Cross-thread reactor wakeup (`eventfd`, self-pipe, or dummy socket).
- Multi-event batch `poll` or `userdata` pointer association.

---

## 2. Exact Limitations vs Production Services

| Area | Current Behavior (Verified) | Production Failure Mode / Impact |
|---|---|---|
| **Batch polling** | `epoll_wait` and `kevent` pass `maxevents = 1` (`runtime/isurus_rt.h:5441, 5450, 5503, 5519`). `WSAPoll` returns only the first slot with `revents != 0` (`5382–5386, 5400–5411`). | Under high connection counts, 1 syscall per ready fd caps throughput; low-index fds can starve higher-index fds on `WSAPoll`. |
| **Interest updates** | Linux uses `EPOLL_CTL_ADD` only (`5432`). No `isurus_reactor_mod`. | Switching between `READ` and `WRITE` requires `del` + `add` (2 syscalls) on Linux, unlike Win32 which updates in place (`5347–5350`). |
| **Signal safety** | `epoll_wait` and `kevent` do not retry on `EINTR` (`5443, 5451, 5505, 5520`). | Any caught signal (`SIGCHLD`, `SIGUSR1`, `SIGINT`) turns a wait into a hard `-1` error. |
| **fd/timeout ambiguity** | `isurus_reactor_poll` returns bare `int64_t fd`, `0` for timeout, `-1` for error. | Cannot associate a task/conn pointer without an external map; on POSIX, `fd == 0` collides with timeout. |
| **Wakeup channel** | No `eventfd` / self-pipe / wakeup socket. | Another thread cancelling a token or pushing a task cannot wake a thread blocked in `poll(rx, timeout_ms)`. |
| **Unbounded `spawn`** | Every `spawn` calls `pthread_create` / `_beginthreadex` (`2053, 2096`) and `exit(104)` on failure. | Traffic spikes exhaust OS threads/memory and crash the entire process instead of shedding load or queueing. |
| **Join has no deadline** | `isurus_scope_join` blocks with `INFINITE` / `pthread_join` (`2064, 2105`). | One hung task stalls scope exit and prevents graceful shutdown. |
| **No cancellation** | No shared atomic token propagated into `scope` or `reactor_poll`. | Timed-out or client-disconnected requests continue doing work and holding sockets/FDs. |
| **Wall-clock deadlines** | `isurus_clock_now_ms()` uses `CLOCK_REALTIME` / `GetSystemTimeAsFileTime` (`963, 973`). | NTP step-back freezes `tarpit_tick` and timeout loops; step-forward prematurely expires active deadlines. |
| **`WSAPoll` scaling** | Fixed `ISURUS_REACTOR_MAX_FDS = 1024`, `O(n)` linear scan on `add`/`del`/`poll`. | Hard cap at 1024 sockets on Windows; linear scan overhead grows with idle connections. |
| **Binary `send_nb`** | `isurus_reactor_send_nb` uses `strlen(data)` (`7856`) and `send_nb_off` uses `strlen(data)` (`7938`). | Truncates payloads containing embedded NUL bytes; `send_nb` silently drops partial write state unless caller tracks offset. |
| **Capability coupling** | All `reactor_*` builtins require `uses: ["Net.Listen"]`. | Pure timer or cancellation primitives should not require network listen capability. |
| **MT init flag** | POSIX `isurus_str_rc_mt` is a plain `int` (`580`). | Strictly safer as `_Atomic int` / `__atomic_load_n` under TSan/C11 memory model. |

---

## 3. Minimal Incremental Implementation Plan

All new runtime primitives should live in a dedicated slim-runtime section (`/* === ISURUS_RT_SEC:CONCURRENCY_V1_BEGIN === */` ... `END`) so binaries that do not use timers, cancellation, or bounded queues pay zero compile/code-size cost. Keep all existing `isurus_reactor_*` and `isurus_scope_*` signatures untouched for backward compatibility.

### Step 1: Monotonic Timers + Deadline Cancellation Tokens

#### 1A. Monotonic Clock (Zero Extra Capability)
```c
/* Strict ISO C99, cross-platform, NOT affected by NTP wall-clock jumps. */
static inline int64_t isurus_mono_now_ms(void);
static inline int64_t isurus_mono_now_ns(void);
```
- **POSIX (Linux/macOS/FreeBSD):** `clock_gettime(CLOCK_MONOTONIC, &ts)`.
- **Windows:** `QueryPerformanceCounter` scaled by cached `QueryPerformanceFrequency` (fallback to `GetTickCount64()` if unavailable).
- **Trace replay:** Keep `isurus_clock_now_ms()` unchanged for wall-clock deterministic replay; optionally record monotonic ticks under a separate `"MONO"` tag when tracing is enabled.
- **Bugfix opportunity:** Switch `isurus_tarpit_new` / `isurus_tarpit_tick` (`runtime/isurus_rt.h:8187, 8202`) from `isurus_clock_now_ms()` to `isurus_mono_now_ms()` (preserve `CLOCK` replay only if existing tests require it).

#### 1B. Cancellation Token (`isurus_cancel_t`)
Minimal lock-free atomic flag + optional monotonic deadline:
```c
typedef struct {
#if defined(_WIN32)
    volatile LONG cancelled;
#elif defined(__GNUC__) || defined(__clang__)
    volatile int cancelled; /* accessed via __atomic_load_n / __atomic_store_n */
#else
    volatile int cancelled;
#endif
    int64_t deadline_ms; /* 0 = no deadline; >0 = monotonic ms deadline */
    int64_t wake_rx;     /* optional reactor handle to wake on cancel (-1 = none) */
} isurus_cancel_t;
```
API:
- `int64_t isurus_cancel_new(int64_t timeout_ms)` — allocates token (`timeout_ms <= 0` means no deadline; otherwise `deadline_ms = isurus_mono_now_ms() + timeout_ms`).
- `void isurus_cancel_trigger(int64_t tok)` — atomically sets `cancelled = 1` (release ordering); if `wake_rx >= 0`, writes 1 byte to the reactor's wakeup fd.
- `int64_t isurus_cancel_is_cancelled(int64_t tok)` — returns `1` if `cancelled != 0` or `(deadline_ms > 0 && isurus_mono_now_ms() >= deadline_ms)`, else `0`.
- `int64_t isurus_cancel_remaining_ms(int64_t tok)` — returns `0` if cancelled/expired, `-1` if no deadline, else clamped `deadline_ms - now`.
- `void isurus_cancel_free(int64_t tok)` — frees token (only valid after scope join / owner exit).

#### 1C. Min-Heap Timer Table (O(log n) Next-Deadline)
For single-threaded reactor loops (and later executors), replace fixed-interval `reactor_poll(rx, 20)` polling with a compact min-heap of `(deadline_ms, id, cancelled)`:
```c
typedef struct {
    int64_t deadline_ms;
    int64_t timer_id;
    uint8_t cancelled;
} isurus_timer_entry_t;

typedef struct {
    isurus_timer_entry_t* heap;
    int64_t len;
    int64_t cap;
    int64_t next_id;
} isurus_timer_wheel_t;
```
API:
- `int64_t isurus_timer_new(void)` / `void isurus_timer_close(int64_t tw)`
- `int64_t isurus_timer_schedule(int64_t tw, int64_t delay_ms)` — returns `timer_id >= 1`, caps `len` at `ISURUS_MAX_TIMERS` (e.g., `65536`, returns `-1` on overflow).
- `int64_t isurus_timer_cancel(int64_t tw, int64_t timer_id)` — marks entry cancelled (lazy pop on root).
- `int64_t isurus_timer_next_timeout_ms(int64_t tw, int64_t max_ms)` — pops cancelled roots; returns `0` if due now, `min(deadline - now, max_ms)` if pending, or `max_ms` if empty. Passed directly to `isurus_reactor_poll(rx, timeout)`.
- `int64_t isurus_timer_pop_expired(int64_t tw)` — pops and returns next expired `timer_id`, or `0` if none due.

#### 1D. Reactor Wakeup & `EINTR` Hardening (Minimal)
- Retry `epoll_wait` / `kevent` when `n < 0 && errno == EINTR`.
- Add optional `isurus_reactor_mod(rx, fd, events)` (`EPOLL_CTL_MOD` on Linux; in-place update on Win32; `EV_ADD` on kqueue).
- Add optional internal wakeup fd (`eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` on Linux; `pipe()` with `O_NONBLOCK` on macOS/FreeBSD; loopback UDP/TCP socketpair or keep short poll slice on Win32) to support `isurus_reactor_wake(rx)` from `isurus_cancel_trigger`.
- Expose `mono_now_ms`, `cancel_*`, and `timer_*` in `src/checker.rs` with `uses: []` (pure local timing/cancellation does not require `Net.Listen`).

#### 1E. Acceptance Criteria for Step 1
1. `isurus_mono_now_ms()` is strictly non-decreasing across 10,000 back-to-back calls on Linux, macOS, and Windows.
2. `isurus_cancel_new(50)` transitions `is_cancelled` from `0` to `1` within ~50–65 ms without busy-waiting.
3. `isurus_timer_pop_expired` fires timers in strict deadline order; cancelled timers never fire.
4. Integration test runs a reactor loop using `isurus_timer_next_timeout_ms` to drive both an HTTP `/health` endpoint and a periodic drip without a hardcoded 20 ms tick.
5. `isurus_cancel_trigger` from a `spawn`ed thread wakes a blocked `reactor_poll` well before its nominal timeout.

---

### Step 2: Bounded Task Queue & Backpressure

#### 2A. Design Goals
Eliminate unbounded 1:1 `pthread_create` / `_beginthreadex` per `spawn` in service loops while keeping the existing `scope { spawn f(...) }` structured-lifetime invariant (all submitted tasks complete before `scope` exits).

#### 2B. Bounded MPMC Ring Buffer (`isurus_task_queue_t`)
Fixed-capacity ring buffer guarded by mutex + two condition variables (`not_empty`, `not_full`) — matches strict ISO C99 + existing `pthread` / Win32 SRWLock/CONDITION_VARIABLE baseline with zero external dependencies:
```c
typedef struct {
    void* (*fn)(void*);
    void* arg;
    isurus_cancel_t* cancel; /* optional; skipped if already cancelled */
} isurus_task_item_t;

typedef struct {
    isurus_task_item_t* ring;
    size_t cap;
    size_t head;
    size_t tail;
    size_t count;
    int closed;
    /* pthread_mutex_t + 2x pthread_cond_t on POSIX;
     * CRITICAL_SECTION + 2x CONDITION_VARIABLE on _WIN32 */
} isurus_task_queue_t;
```
**Backpressure modes** (explicit return codes so callers never silently block or OOM):
- `ISURUS_QUEUE_OK = 0` — task enqueued.
- `ISURUS_QUEUE_FULL = 1` — non-blocking `try_push` rejected (caller returns HTTP `503 Service Unavailable` / `Retry-After`).
- `ISURUS_QUEUE_CLOSED = -1` — shutdown in progress.
- `ISURUS_QUEUE_TIMEOUT = -2` — bounded `push_timeout` expired without space.
- `ISURUS_QUEUE_CANCELLED = -3` — caller's cancel token fired while waiting for space.

#### 2C. Fixed Worker Pool (`isurus_pool_t`)
- `isurus_pool_new(int64_t workers, int64_t queue_cap)` — clamps `workers` to `[1, ISURUS_MAX_POOL_WORKERS]` (e.g., `256`) and `queue_cap` to `[1, ISURUS_MAX_QUEUE_CAP]` (e.g., `65536`).
- `isurus_pool_try_submit(pool, fn, arg, cancel)` — non-blocking; returns `ISURUS_QUEUE_FULL` immediately under overload (preferred for ingress accept loops).
- `isurus_pool_submit_timeout(pool, fn, arg, cancel, timeout_ms)` — blocks up to `timeout_ms` for queue slot.
- `isurus_pool_drain(pool, timeout_ms)` — closes queue to new work, waits up to `timeout_ms` for in-flight tasks, triggers cancel token on remaining if timeout elapses, joins workers.
- Worker loop pops item, checks `if (item.cancel && isurus_cancel_is_cancelled(item.cancel))` to skip stale queued work (**queue-level load shedding**), otherwise runs `item.fn(item.arg)`.
- **Observability counters (atomic):** `enqueued`, `completed`, `dropped_full`, `skipped_cancelled`, `queue_depth` (needed for `/metrics` and verifying backpressure under load).

#### 2D. Integration with `isurus_str_rc_mt` & `scope`
- Flip `isurus_str_rc_mt = 1` atomically inside `isurus_pool_new` before creating workers (same safety rule as `isurus_scope_spawn`).
- Convert POSIX `isurus_str_rc_mt` from plain `int` to `_Atomic int` (or `__atomic_load_n` with `relaxed`/`acquire` ordering).
- Optional later syntax sugar (does not block C runtime): `scope(workers = 4, queue = 256) { ... }`. In Step 2, expose the pool via explicit runtime builtins first to avoid parser/AST churn.

#### 2E. Acceptance Criteria for Step 2
1. Pool of 4 workers with `queue_cap = 8` never spawns more than 4 OS threads under 1,000 concurrent submissions.
2. `try_submit` returns `ISURUS_QUEUE_FULL` when `count == cap`, incrementing `dropped_full`.
3. Pre-cancelled tasks are skipped by workers without executing `fn`.
4. `isurus_pool_drain` returns cleanly with zero leaked threads or allocations (verified under `-fsanitize=address,thread` on Linux/macOS where available).

---

### Step 3: Work-Stealing Evaluation (Decision Gate — Do Not Implement Prematurely)

Do **not** implement Chase-Lev work-stealing deques until Step 1 and Step 2 are benchmarked under real workloads.

#### Evaluation Criteria
Benchmark the Step 2 single-mutex bounded MPMC pool against a prototype Chase-Lev per-worker deque (1 owner thread `push`/`pop` bottom, thieves `steal` top with atomic CAS) on:
1. **Ingress-heavy HTTP / echo workload** (short uniform tasks, 1–64 threads): measure p50/p99 latency and `pthread_mutex` contention.
2. **Fork-join / recursive compute workload** (unbalanced task trees spawning child tasks from workers).
3. **Tail-latency under overload** (queue saturation + cancellation).

#### Go / No-Go Threshold
- **Stay on Step 2 bounded MPMC pool** if mutex contention accounts for `< 10%` of CPU time at target concurrency (e.g., 4–16 cores) or if task durations are `>= 10 µs` (typical I/O, JSON parsing, DB queries, PQC ops). The single-mutex ring buffer is ~150 lines of ISO C99, trivially portable across Win32/Linux/macOS, and easy to verify under TSan.
- **Adopt work-stealing** only if workloads demonstrate sub-microsecond recursive task spawning where global queue lock contention exceeds `15–20%` CPU time **and** a C11 `_Atomic` / Win32 `Interlocked*` memory-order test suite (TSan + litmus stress test) is added to CI first.

---

## 4. Risks & Watch-Outs

1. **Perceus / String RC Contention:** `isurus_str_rc_mu` is a single global mutex on POSIX and a spinning `InterlockedCompareExchange` lock on Win32 (`runtime/isurus_rt.h:569–588`). Under multi-worker pools doing heavy string allocation, this global RC table lock will become the bottleneck long before the task queue mutex does.
2. **Arena Tracking Thread Safety:** Verify `isurus_arena_track` (called by `isurus_reactor_recv_nb` at `runtime/isurus_rt.h:7839, 7848, 7851`) before sharing non-blocking recv buffers across worker threads.
3. **YDIR / JIT Parity:** Adding new builtins to `src/checker.rs` requires updating `src/codegen_c.rs` name mapping and deciding whether `src/codegen_ydir.rs` falls back to C99 (matching existing reactor/scope behavior).
4. **Hardened Mode (`ISURUS_HARDENED`):** New runtime helpers must avoid leaking internal pointers or timer IDs as oracles when compiled with `-DISURUS_HARDENED`.

---

**UNVERIFIED / GAPS:**
- `isurus_arena_track` implementation internals were not audited for thread safety under concurrent `isurus_reactor_recv_nb` calls across worker threads.
- `examples/v32_rest_api.isr` and `examples/api_service_kit/service.isr` were only matched by `grep` for `reactor_recv_nb`; their full accept/event loops were not read.
