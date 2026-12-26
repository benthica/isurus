#ifndef ISURUS_SHUTDOWN_H
#define ISURUS_SHUTDOWN_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define ISURUS_SHUTDOWN_MAX_HOOKS 256

/* Lifecycle states for graceful shutdown. */
typedef enum {
    ISURUS_SHUTDOWN_RUNNING  = 0, /* Accepting new connections/requests. */
    ISURUS_SHUTDOWN_DRAINING = 1, /* Stopped accepting; draining in-flight work. */
    ISURUS_SHUTDOWN_STOPPED  = 2  /* Drain finished or forced; hooks executed. */
} isurus_shutdown_state_t;

/* Callback invoked during ordered shutdown hook execution. */
typedef void (*isurus_shutdown_hook_fn)(void* ctx);

typedef struct {
    isurus_shutdown_hook_fn fn;
    void* ctx;
    int priority;     /* Lower value runs first (e.g., 10=listener, 50=workers, 90=db). */
    uint64_t order;   /* Registration sequence for FIFO tie-breaking. */
    const char* name; /* Optional static label (not owned). */
} isurus_shutdown_hook_t;

typedef struct {
    isurus_shutdown_state_t state;
    int64_t in_flight;
    int64_t total_entered;
    int64_t total_rejected;
    int last_signal;
    bool signals_registered;
    bool hooks_ran;
    bool init_ok;
    bool monotonic_cv;

    isurus_shutdown_hook_t* hooks;
    size_t hook_count;
    size_t hook_cap;
    uint64_t next_hook_order;

#ifdef _WIN32
    CRITICAL_SECTION mu;
    CONDITION_VARIABLE cv;
#else
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int wake_rfd;
    int wake_wfd;
    struct sigaction prev_sigint;
    struct sigaction prev_sigterm;
#endif
} isurus_shutdown_t;

/* --- Global async-signal-safe state --- */
#ifdef _WIN32
static volatile LONG isurus_shutdown_sig_flag = 0;
static volatile LONG isurus_shutdown_sig_num = 0;

static BOOL WINAPI isurus_shutdown_win_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT || ctrl_type == CTRL_CLOSE_EVENT) {
        InterlockedExchange(&isurus_shutdown_sig_num, (LONG)ctrl_type);
        InterlockedExchange(&isurus_shutdown_sig_flag, 1);
        return TRUE;
    }
    return FALSE;
}
#else
static volatile sig_atomic_t isurus_shutdown_sig_flag = 0;
static volatile sig_atomic_t isurus_shutdown_sig_num = 0;
static volatile sig_atomic_t isurus_shutdown_pipe_wfd = -1;

static void isurus_shutdown_posix_handler(int sig) {
    int saved_errno = errno;
    int wfd = (int)isurus_shutdown_pipe_wfd;
    isurus_shutdown_sig_num = (sig_atomic_t)sig;
    isurus_shutdown_sig_flag = 1;
    if (wfd >= 0) {
        unsigned char b = (unsigned char)(sig & 0xFF);
        ssize_t n = write(wfd, &b, 1);
        (void)n;
    }
    errno = saved_errno;
}
#endif

/* --- Monotonic clock helpers --- */
static inline int64_t isurus_shutdown_mono_ms(void) {
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
    }
    return 0;
#endif
}

static inline int64_t isurus_shutdown_deadline_from_now(int64_t timeout_ms) {
    int64_t now = isurus_shutdown_mono_ms();
    if (timeout_ms <= 0) {
        return now;
    }
    if (timeout_ms > INT64_MAX - now) {
        return INT64_MAX;
    }
    return now + timeout_ms;
}

/* --- Internal lock helpers --- */
static inline void isurus_shutdown_lock(isurus_shutdown_t* s) {
#ifdef _WIN32
    EnterCriticalSection(&s->mu);
#else
    pthread_mutex_lock(&s->mu);
#endif
}

static inline void isurus_shutdown_unlock(isurus_shutdown_t* s) {
#ifdef _WIN32
    LeaveCriticalSection(&s->mu);
#else
    pthread_mutex_unlock(&s->mu);
#endif
}

static inline void isurus_shutdown_broadcast(isurus_shutdown_t* s) {
#ifdef _WIN32
    WakeAllConditionVariable(&s->cv);
#else
    pthread_cond_broadcast(&s->cv);
#endif
}

static inline bool isurus_shutdown_sig_flag_set(void) {
#ifdef _WIN32
    return InterlockedCompareExchange((volatile LONG*)&isurus_shutdown_sig_flag, 0, 0) != 0;
#else
    return isurus_shutdown_sig_flag != 0;
#endif
}

static inline int isurus_shutdown_sig_flag_num(void) {
#ifdef _WIN32
    return (int)InterlockedCompareExchange((volatile LONG*)&isurus_shutdown_sig_num, 0, 0);
#else
    return (int)isurus_shutdown_sig_num;
#endif
}

/* --- Signal registration / unregistration --- */
static inline void isurus_shutdown_unregister_signals(isurus_shutdown_t* s) {
    if (!s || !s->init_ok || !s->signals_registered) {
        return;
    }
#ifdef _WIN32
    SetConsoleCtrlHandler(isurus_shutdown_win_handler, FALSE);
    InterlockedExchange(&isurus_shutdown_sig_flag, 0);
    InterlockedExchange(&isurus_shutdown_sig_num, 0);
#else
    sigaction(SIGINT, &s->prev_sigint, NULL);
    sigaction(SIGTERM, &s->prev_sigterm, NULL);
    isurus_shutdown_pipe_wfd = -1;
    isurus_shutdown_sig_flag = 0;
    isurus_shutdown_sig_num = 0;
    if (s->wake_rfd >= 0) {
        close(s->wake_rfd);
        s->wake_rfd = -1;
    }
    if (s->wake_wfd >= 0) {
        close(s->wake_wfd);
        s->wake_wfd = -1;
    }
#endif
    s->signals_registered = false;
}

static inline int isurus_shutdown_register_signals(isurus_shutdown_t* s) {
    if (!s || !s->init_ok) {
        return -1;
    }
    if (s->signals_registered) {
        return 0;
    }
#ifdef _WIN32
    InterlockedExchange(&isurus_shutdown_sig_flag, 0);
    InterlockedExchange(&isurus_shutdown_sig_num, 0);
    if (!SetConsoleCtrlHandler(isurus_shutdown_win_handler, TRUE)) {
        return -1;
    }
    s->signals_registered = true;
    return 0;
#else
    int fds[2];
    if (pipe(fds) != 0) {
        return -1;
    }
    for (int i = 0; i < 2; i++) {
        int flags = fcntl(fds[i], F_GETFL, 0);
        if (flags >= 0) {
            (void)fcntl(fds[i], F_SETFL, flags | O_NONBLOCK);
        }
        int fdflags = fcntl(fds[i], F_GETFD, 0);
        if (fdflags >= 0) {
            (void)fcntl(fds[i], F_SETFD, fdflags | FD_CLOEXEC);
        }
    }
    s->wake_rfd = fds[0];
    s->wake_wfd = fds[1];
    isurus_shutdown_sig_flag = 0;
    isurus_shutdown_sig_num = 0;
    isurus_shutdown_pipe_wfd = (sig_atomic_t)s->wake_wfd;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = isurus_shutdown_posix_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* Clear SA_RESTART so blocking accept/poll wakes immediately. */

    if (sigaction(SIGINT, &sa, &s->prev_sigint) != 0) {
        isurus_shutdown_pipe_wfd = -1;
        close(s->wake_rfd);
        close(s->wake_wfd);
        s->wake_rfd = -1;
        s->wake_wfd = -1;
        return -1;
    }
    if (sigaction(SIGTERM, &sa, &s->prev_sigterm) != 0) {
        sigaction(SIGINT, &s->prev_sigint, NULL);
        isurus_shutdown_pipe_wfd = -1;
        close(s->wake_rfd);
        close(s->wake_wfd);
        s->wake_rfd = -1;
        s->wake_wfd = -1;
        return -1;
    }
    s->signals_registered = true;
    return 0;
#endif
}

/* Read end of the self-pipe for reactor integration (epoll/kqueue/poll). Returns -1 if unavailable. */
static inline int isurus_shutdown_wake_fd(const isurus_shutdown_t* s) {
    if (!s || !s->init_ok) {
        return -1;
    }
#ifdef _WIN32
    return -1;
#else
    return s->wake_rfd;
#endif
}

/* --- Init / destroy --- */
static inline int isurus_shutdown_init(isurus_shutdown_t* s) {
    if (!s) {
        return -1;
    }
    memset(s, 0, sizeof(*s));
    s->state = ISURUS_SHUTDOWN_RUNNING;
#ifdef _WIN32
    InitializeCriticalSection(&s->mu);
    InitializeConditionVariable(&s->cv);
    s->monotonic_cv = true;
    s->init_ok = true;
    return 0;
#else
    s->wake_rfd = -1;
    s->wake_wfd = -1;
    if (pthread_mutex_init(&s->mu, NULL) != 0) {
        return -1;
    }
#if defined(CLOCK_MONOTONIC) && !defined(__APPLE__)
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) == 0) {
        if (pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0) {
            if (pthread_cond_init(&s->cv, &attr) == 0) {
                s->monotonic_cv = true;
                pthread_condattr_destroy(&attr);
                s->init_ok = true;
                return 0;
            }
        }
        pthread_condattr_destroy(&attr);
    }
#endif
    if (pthread_cond_init(&s->cv, NULL) != 0) {
        pthread_mutex_destroy(&s->mu);
        return -1;
    }
    s->monotonic_cv = false;
    s->init_ok = true;
    return 0;
#endif
}

static inline void isurus_shutdown_destroy(isurus_shutdown_t* s) {
    if (!s || !s->init_ok) {
        return;
    }
    if (s->signals_registered) {
        isurus_shutdown_unregister_signals(s);
    }
    free(s->hooks);
    s->hooks = NULL;
    s->hook_count = 0;
    s->hook_cap = 0;
#ifdef _WIN32
    DeleteCriticalSection(&s->mu);
#else
    pthread_cond_destroy(&s->cv);
    pthread_mutex_destroy(&s->mu);
#endif
    s->init_ok = false;
}

/* --- State transitions & signal polling --- */
static inline void isurus_shutdown_begin(isurus_shutdown_t* s) {
    if (!s || !s->init_ok) {
        return;
    }
    isurus_shutdown_lock(s);
    if (s->state == ISURUS_SHUTDOWN_RUNNING) {
        s->state = ISURUS_SHUTDOWN_DRAINING;
    }
    isurus_shutdown_broadcast(s);
    isurus_shutdown_unlock(s);
#ifndef _WIN32
    if (s->wake_wfd >= 0) {
        unsigned char b = 1;
        ssize_t n = write(s->wake_wfd, &b, 1);
        (void)n;
    }
#endif
}

/* Alias for readability at accept-loop call sites. */
static inline void isurus_shutdown_stop_accept(isurus_shutdown_t* s) {
    isurus_shutdown_begin(s);
}

/* Drain pending bytes from self-pipe and transition to DRAINING if a signal arrived.
 * Returns the signal number (SIGINT/SIGTERM/CTRL_*_EVENT) if received, else 0. */
static inline int isurus_shutdown_poll_signal(isurus_shutdown_t* s) {
    if (!s || !s->init_ok) {
        return 0;
    }
#ifndef _WIN32
    if (s->wake_rfd >= 0) {
        unsigned char buf[64];
        while (read(s->wake_rfd, buf, sizeof(buf)) > 0) {
            /* drain all wake bytes */
        }
    }
#endif
    if (s->signals_registered && isurus_shutdown_sig_flag_set()) {
        int sig = isurus_shutdown_sig_flag_num();
        isurus_shutdown_lock(s);
        if (s->last_signal == 0) {
            s->last_signal = sig;
        }
        if (s->state == ISURUS_SHUTDOWN_RUNNING) {
            s->state = ISURUS_SHUTDOWN_DRAINING;
        }
        isurus_shutdown_broadcast(s);
        isurus_shutdown_unlock(s);
        return sig;
    }
    return 0;
}

static inline isurus_shutdown_state_t isurus_shutdown_state(isurus_shutdown_t* s) {
    isurus_shutdown_state_t st;
    if (!s || !s->init_ok) {
        return ISURUS_SHUTDOWN_STOPPED;
    }
    isurus_shutdown_lock(s);
    if (s->state == ISURUS_SHUTDOWN_RUNNING && s->signals_registered && isurus_shutdown_sig_flag_set()) {
        s->last_signal = isurus_shutdown_sig_flag_num();
        s->state = ISURUS_SHUTDOWN_DRAINING;
    }
    st = s->state;
    isurus_shutdown_unlock(s);
    return st;
}

static inline bool isurus_shutdown_is_accepting(isurus_shutdown_t* s) {
    return isurus_shutdown_state(s) == ISURUS_SHUTDOWN_RUNNING;
}

/* --- In-flight request tracking --- */
static inline bool isurus_shutdown_enter(isurus_shutdown_t* s) {
    bool ok = false;
    if (!s || !s->init_ok) {
        return false;
    }
    isurus_shutdown_lock(s);
    if (s->state == ISURUS_SHUTDOWN_RUNNING && s->signals_registered && isurus_shutdown_sig_flag_set()) {
        s->last_signal = isurus_shutdown_sig_flag_num();
        s->state = ISURUS_SHUTDOWN_DRAINING;
    }
    if (s->state == ISURUS_SHUTDOWN_RUNNING) {
        s->in_flight++;
        s->total_entered++;
        ok = true;
    } else {
        s->total_rejected++;
    }
    isurus_shutdown_unlock(s);
    return ok;
}

static inline void isurus_shutdown_leave(isurus_shutdown_t* s) {
    if (!s || !s->init_ok) {
        return;
    }
    isurus_shutdown_lock(s);
    if (s->in_flight > 0) {
        s->in_flight--;
        if (s->in_flight == 0 && s->state != ISURUS_SHUTDOWN_RUNNING) {
            isurus_shutdown_broadcast(s);
        }
    }
    isurus_shutdown_unlock(s);
}

static inline int64_t isurus_shutdown_in_flight(isurus_shutdown_t* s) {
    int64_t count = 0;
    if (!s || !s->init_ok) {
        return 0;
    }
    isurus_shutdown_lock(s);
    count = s->in_flight;
    isurus_shutdown_unlock(s);
    return count;
}

/* --- Drain until in_flight == 0 or monotonic deadline expires --- */
static inline bool isurus_shutdown_drain_until(isurus_shutdown_t* s, int64_t deadline_ms) {
    if (!s || !s->init_ok) {
        return false;
    }
    isurus_shutdown_lock(s);
    if (s->state == ISURUS_SHUTDOWN_RUNNING) {
        s->state = ISURUS_SHUTDOWN_DRAINING;
    }
    while (s->in_flight > 0) {
        int64_t now = isurus_shutdown_mono_ms();
        if (now >= deadline_ms) {
            isurus_shutdown_unlock(s);
            return false;
        }
        int64_t rem_ms = deadline_ms - now;
#ifdef _WIN32
        DWORD wait_ms = (rem_ms > (int64_t)INFINITE - 1) ? ((DWORD)INFINITE - 1) : (DWORD)rem_ms;
        if (wait_ms == 0) {
            wait_ms = 1;
        }
        (void)SleepConditionVariableCS(&s->cv, &s->mu, wait_ms);
#else
        struct timespec ts;
        if (s->monotonic_cv) {
            ts.tv_sec = (time_t)(deadline_ms / 1000LL);
            ts.tv_nsec = (long)((deadline_ms % 1000LL) * 1000000LL);
            (void)pthread_cond_timedwait(&s->cv, &s->mu, &ts);
        } else {
            /* Fallback for platforms without CLOCK_MONOTONIC condattr (e.g. macOS):
             * cap each wait slice to 50ms and re-check the monotonic deadline. */
            int64_t slice_ms = (rem_ms > 50LL) ? 50LL : rem_ms;
            if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
                isurus_shutdown_unlock(s);
                return false;
            }
            ts.tv_sec += (time_t)(slice_ms / 1000LL);
            ts.tv_nsec += (long)((slice_ms % 1000LL) * 1000000LL);
            if (ts.tv_nsec >= 1000000000L) {
                ts.tv_sec += 1;
                ts.tv_nsec -= 1000000000L;
            }
            (void)pthread_cond_timedwait(&s->cv, &s->mu, &ts);
        }
#endif
    }
    isurus_shutdown_unlock(s);
    return true;
}

static inline bool isurus_shutdown_drain(isurus_shutdown_t* s, int64_t timeout_ms) {
    if (!s || !s->init_ok) {
        return false;
    }
    return isurus_shutdown_drain_until(s, isurus_shutdown_deadline_from_now(timeout_ms));
}

/* --- Ordered shutdown hook registry --- */
static inline int isurus_shutdown_register_hook(
    isurus_shutdown_t* s,
    isurus_shutdown_hook_fn fn,
    void* ctx,
    int priority,
    const char* name
) {
    if (!s || !s->init_ok || !fn) {
        return -1;
    }
    isurus_shutdown_lock(s);
    if (s->hooks_ran || s->hook_count >= ISURUS_SHUTDOWN_MAX_HOOKS) {
        isurus_shutdown_unlock(s);
        return -1;
    }
    if (s->hook_count == s->hook_cap) {
        size_t new_cap = (s->hook_cap == 0) ? 8U : (s->hook_cap * 2U);
        if (new_cap > ISURUS_SHUTDOWN_MAX_HOOKS) {
            new_cap = ISURUS_SHUTDOWN_MAX_HOOKS;
        }
        isurus_shutdown_hook_t* resized = (isurus_shutdown_hook_t*)realloc(
            s->hooks, new_cap * sizeof(isurus_shutdown_hook_t));
        if (!resized) {
            isurus_shutdown_unlock(s);
            return -1;
        }
        s->hooks = resized;
        s->hook_cap = new_cap;
    }
    isurus_shutdown_hook_t* h = &s->hooks[s->hook_count++];
    h->fn = fn;
    h->ctx = ctx;
    h->priority = priority;
    h->order = s->next_hook_order++;
    h->name = name;
    isurus_shutdown_unlock(s);
    return 0;
}

/* Executes registered hooks outside the mutex in (priority ASC, registration order ASC).
 * Idempotent: returns the number of hooks executed (0 on subsequent calls). */
static inline size_t isurus_shutdown_run_hooks(isurus_shutdown_t* s) {
    isurus_shutdown_hook_t* list = NULL;
    size_t count = 0;

    if (!s || !s->init_ok) {
        return 0;
    }
    isurus_shutdown_lock(s);
    if (s->hooks_ran) {
        isurus_shutdown_unlock(s);
        return 0;
    }
    s->hooks_ran = true;
    s->state = ISURUS_SHUTDOWN_STOPPED;
    isurus_shutdown_broadcast(s);
    list = s->hooks;
    count = s->hook_count;
    s->hooks = NULL;
    s->hook_count = 0;
    s->hook_cap = 0;
    isurus_shutdown_unlock(s);

    if (!list || count == 0) {
        free(list);
        return 0;
    }

    /* Stable insertion sort by (priority ASC, order ASC). */
    for (size_t i = 1; i < count; i++) {
        isurus_shutdown_hook_t key = list[i];
        size_t j = i;
        while (j > 0) {
            const isurus_shutdown_hook_t* prev = &list[j - 1];
            bool after = (prev->priority > key.priority) ||
                         (prev->priority == key.priority && prev->order > key.order);
            if (!after) {
                break;
            }
            list[j] = list[j - 1];
            j--;
        }
        list[j] = key;
    }

    for (size_t i = 0; i < count; i++) {
        if (list[i].fn) {
            list[i].fn(list[i].ctx);
        }
    }
    free(list);
    return count;
}

/* Convenience full shutdown sequence: stop accept -> drain(timeout_ms) -> run hooks. */
static inline bool isurus_shutdown_execute(isurus_shutdown_t* s, int64_t timeout_ms) {
    if (!s || !s->init_ok) {
        return false;
    }
    isurus_shutdown_begin(s);
    bool drained = isurus_shutdown_drain(s, timeout_ms);
    (void)isurus_shutdown_run_hooks(s);
    return drained;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_SHUTDOWN_H */
