#ifndef ISURUS_DB_POOL_H
#define ISURUS_DB_POOL_H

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
#include <pthread.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    ISURUS_POOL_OK       = 0,
    ISURUS_POOL_TIMEOUT  = 1,
    ISURUS_POOL_CLOSED   = 2,
    ISURUS_POOL_ERR_OPEN = 3
} isurus_pool_status_t;

/* Backend callback signatures.
 * All callbacks are invoked WITHOUT holding the pool mutex.
 * open_fn:  return 0 on success and write handle to *out_conn; non-zero on error.
 * close_fn: close/free backend handle (may be NULL).
 * ping_fn:  return 0 if connection is healthy, non-zero if stale (may be NULL).
 * reset_fn: return 0 if reset succeeded, non-zero to discard connection (may be NULL).
 */
typedef int  (*isurus_pool_open_fn)(void* user_ctx, void** out_conn);
typedef void (*isurus_pool_close_fn)(void* user_ctx, void* conn);
typedef int  (*isurus_pool_ping_fn)(void* user_ctx, void* conn);
typedef int  (*isurus_pool_reset_fn)(void* user_ctx, void* conn);

typedef struct {
    isurus_pool_open_fn  open_fn;
    isurus_pool_close_fn close_fn;
    isurus_pool_ping_fn  ping_fn;
    isurus_pool_reset_fn reset_fn;
    void*   user_ctx;
    size_t  min_idle;
    size_t  max_open;
    int64_t acquire_timeout_ms; /* Default timeout when acquire receives < 0. */
    int64_t max_lifetime_ms;    /* 0 = unlimited. */
    int64_t idle_timeout_ms;    /* 0 = unlimited. */
} isurus_db_pool_config_t;

typedef struct {
    size_t   open;
    size_t   in_use;
    size_t   idle;
    uint64_t wait_count;
    uint64_t timeouts;
    uint64_t evicted;
    uint64_t failed_pings;
} isurus_db_pool_stats_t;

typedef struct isurus_db_pool_slot {
    void*   handle;
    int64_t created_ms;
    int64_t last_used_ms;
    int     state; /* 0 = free, 1 = idle, 2 = in_use, 3 = validating */
    struct isurus_db_pool_slot* next;
} isurus_db_pool_slot_t;

typedef struct {
    isurus_db_pool_config_t cfg;
    isurus_db_pool_slot_t*  slots;
    isurus_db_pool_slot_t*  idle_head;
    isurus_db_pool_slot_t*  idle_tail;

    size_t idle_count;
    size_t in_use_count;
    size_t validating_count;
    size_t opening_count;

    uint64_t wait_count;
    uint64_t timeouts;
    uint64_t evicted;
    uint64_t failed_pings;

    bool closed;
    bool init_ok;
    bool monotonic_cv;

#ifdef _WIN32
    CRITICAL_SECTION   mu;
    CONDITION_VARIABLE cv;
#else
    pthread_mutex_t mu;
    pthread_cond_t  cv;
#endif
} isurus_db_pool_t;

/* --- Monotonic clock helpers --- */
static inline int64_t isurus_db_pool_mono_ms(void) {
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

static inline int64_t isurus_db_pool_deadline_from_now(int64_t timeout_ms) {
    int64_t now = isurus_db_pool_mono_ms();
    if (timeout_ms <= 0) {
        return now;
    }
    if (timeout_ms > INT64_MAX - now) {
        return INT64_MAX;
    }
    return now + timeout_ms;
}

/* --- Internal lock / condvar helpers --- */
static inline void isurus_db_pool_lock(isurus_db_pool_t* p) {
#ifdef _WIN32
    EnterCriticalSection(&p->mu);
#else
    pthread_mutex_lock(&p->mu);
#endif
}

static inline void isurus_db_pool_unlock(isurus_db_pool_t* p) {
#ifdef _WIN32
    LeaveCriticalSection(&p->mu);
#else
    pthread_mutex_unlock(&p->mu);
#endif
}

static inline void isurus_db_pool_signal(isurus_db_pool_t* p) {
#ifdef _WIN32
    WakeConditionVariable(&p->cv);
#else
    pthread_cond_signal(&p->cv);
#endif
}

static inline void isurus_db_pool_broadcast(isurus_db_pool_t* p) {
#ifdef _WIN32
    WakeAllConditionVariable(&p->cv);
#else
    pthread_cond_broadcast(&p->cv);
#endif
}

static inline void isurus_db_pool_wait_forever(isurus_db_pool_t* p) {
#ifdef _WIN32
    (void)SleepConditionVariableCS(&p->cv, &p->mu, INFINITE);
#else
    (void)pthread_cond_wait(&p->cv, &p->mu);
#endif
}

static inline void isurus_db_pool_wait_until(isurus_db_pool_t* p, int64_t deadline_ms) {
    int64_t now = isurus_db_pool_mono_ms();
    if (now >= deadline_ms) {
        return;
    }
    int64_t rem_ms = deadline_ms - now;
#ifdef _WIN32
    DWORD wait_ms = (rem_ms > (int64_t)INFINITE - 1) ? ((DWORD)INFINITE - 1) : (DWORD)rem_ms;
    if (wait_ms == 0) {
        wait_ms = 1;
    }
    (void)SleepConditionVariableCS(&p->cv, &p->mu, wait_ms);
#else
    struct timespec ts;
    if (p->monotonic_cv) {
        ts.tv_sec = (time_t)(deadline_ms / 1000LL);
        ts.tv_nsec = (long)((deadline_ms % 1000LL) * 1000000LL);
        (void)pthread_cond_timedwait(&p->cv, &p->mu, &ts);
    } else {
        int64_t slice_ms = (rem_ms > 50LL) ? 50LL : rem_ms;
        if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
            return;
        }
        ts.tv_sec += (time_t)(slice_ms / 1000LL);
        ts.tv_nsec += (long)((slice_ms % 1000LL) * 1000000LL);
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        (void)pthread_cond_timedwait(&p->cv, &p->mu, &ts);
    }
#endif
}

/* --- Internal slot helpers (must hold p->mu) --- */
static inline size_t isurus_db_pool_total_reserved(const isurus_db_pool_t* p) {
    return p->idle_count + p->in_use_count + p->validating_count + p->opening_count;
}

static inline isurus_db_pool_slot_t* isurus_db_pool_alloc_slot(isurus_db_pool_t* p) {
    for (size_t i = 0; i < p->cfg.max_open; i++) {
        if (p->slots[i].state == 0) {
            return &p->slots[i];
        }
    }
    return NULL;
}

static inline isurus_db_pool_slot_t* isurus_db_pool_find_in_use(isurus_db_pool_t* p, void* conn) {
    for (size_t i = 0; i < p->cfg.max_open; i++) {
        if (p->slots[i].state == 2 && p->slots[i].handle == conn) {
            return &p->slots[i];
        }
    }
    return NULL;
}

static inline void isurus_db_pool_push_idle(isurus_db_pool_t* p, isurus_db_pool_slot_t* s) {
    s->state = 1;
    s->next = NULL;
    if (p->idle_tail) {
        p->idle_tail->next = s;
        p->idle_tail = s;
    } else {
        p->idle_head = s;
        p->idle_tail = s;
    }
    p->idle_count++;
}

static inline isurus_db_pool_slot_t* isurus_db_pool_pop_idle(isurus_db_pool_t* p) {
    isurus_db_pool_slot_t* s = p->idle_head;
    if (!s) {
        return NULL;
    }
    p->idle_head = s->next;
    if (!p->idle_head) {
        p->idle_tail = NULL;
    }
    s->next = NULL;
    p->idle_count--;
    return s;
}

static inline bool isurus_db_pool_lifetime_expired(
    const isurus_db_pool_t* p,
    const isurus_db_pool_slot_t* s,
    int64_t now_ms
) {
    return p->cfg.max_lifetime_ms > 0 && (now_ms - s->created_ms) >= p->cfg.max_lifetime_ms;
}

static inline bool isurus_db_pool_idle_expired(
    const isurus_db_pool_t* p,
    const isurus_db_pool_slot_t* s,
    int64_t now_ms
) {
    return p->cfg.idle_timeout_ms > 0 && (now_ms - s->last_used_ms) >= p->cfg.idle_timeout_ms;
}

/* Helper to release a validating slot after close_fn finishes outside lock. */
static inline void isurus_db_pool_finish_close_slot(
    isurus_db_pool_t* p,
    isurus_db_pool_slot_t* s,
    void* handle
) {
    if (p->cfg.close_fn) {
        p->cfg.close_fn(p->cfg.user_ctx, handle);
    }
    isurus_db_pool_lock(p);
    s->handle = NULL;
    s->created_ms = 0;
    s->last_used_ms = 0;
    s->state = 0;
    s->next = NULL;
    if (p->validating_count > 0) {
        p->validating_count--;
    }
    isurus_db_pool_broadcast(p);
    isurus_db_pool_unlock(p);
}

/* --- Public API --- */
static inline int isurus_db_pool_init(isurus_db_pool_t* p, const isurus_db_pool_config_t* cfg) {
    if (!p || !cfg || !cfg->open_fn || cfg->max_open == 0) {
        return -1;
    }
    if (cfg->max_lifetime_ms < 0 || cfg->idle_timeout_ms < 0) {
        return -1;
    }
    memset(p, 0, sizeof(*p));
    p->cfg = *cfg;
    if (p->cfg.min_idle > p->cfg.max_open) {
        p->cfg.min_idle = p->cfg.max_open;
    }
    p->slots = (isurus_db_pool_slot_t*)calloc(p->cfg.max_open, sizeof(isurus_db_pool_slot_t));
    if (!p->slots) {
        return -1;
    }

#ifdef _WIN32
    InitializeCriticalSection(&p->mu);
    InitializeConditionVariable(&p->cv);
    p->monotonic_cv = true;
#else
    if (pthread_mutex_init(&p->mu, NULL) != 0) {
        free(p->slots);
        p->slots = NULL;
        return -1;
    }
#if defined(CLOCK_MONOTONIC) && !defined(__APPLE__)
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) == 0) {
        if (pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0) {
            if (pthread_cond_init(&p->cv, &attr) == 0) {
                p->monotonic_cv = true;
            }
        }
        pthread_condattr_destroy(&attr);
    }
#endif
    if (!p->monotonic_cv) {
        if (pthread_cond_init(&p->cv, NULL) != 0) {
            pthread_mutex_destroy(&p->mu);
            free(p->slots);
            p->slots = NULL;
            return -1;
        }
    }
#endif
    p->init_ok = true;

    /* Best-effort pre-warm up to min_idle connections. */
    for (size_t i = 0; i < p->cfg.min_idle; i++) {
        void* handle = NULL;
        if (p->cfg.open_fn(p->cfg.user_ctx, &handle) != 0) {
            break;
        }
        int64_t now = isurus_db_pool_mono_ms();
        isurus_db_pool_lock(p);
        isurus_db_pool_slot_t* s = isurus_db_pool_alloc_slot(p);
        if (s) {
            s->handle = handle;
            s->created_ms = now;
            s->last_used_ms = now;
            isurus_db_pool_push_idle(p, s);
            isurus_db_pool_unlock(p);
        } else {
            isurus_db_pool_unlock(p);
            if (p->cfg.close_fn) {
                p->cfg.close_fn(p->cfg.user_ctx, handle);
            }
            break;
        }
    }

    return 0;
}

static inline isurus_pool_status_t isurus_db_pool_acquire(
    isurus_db_pool_t* p,
    int64_t timeout_ms,
    void** out_conn
) {
    if (!p || !p->init_ok || !out_conn) {
        return ISURUS_POOL_ERR_OPEN;
    }
    *out_conn = NULL;

    int64_t effective_timeout = (timeout_ms < 0) ? p->cfg.acquire_timeout_ms : timeout_ms;
    int64_t deadline_ms = isurus_db_pool_deadline_from_now(effective_timeout);

    isurus_db_pool_lock(p);
    for (;;) {
        if (p->closed) {
            isurus_db_pool_unlock(p);
            return ISURUS_POOL_CLOSED;
        }

        /* 1. Try borrowing an idle connection. */
        if (p->idle_head) {
            isurus_db_pool_slot_t* s = isurus_db_pool_pop_idle(p);
            void* handle = s->handle;
            int64_t now = isurus_db_pool_mono_ms();
            bool expired = isurus_db_pool_lifetime_expired(p, s, now) ||
                           isurus_db_pool_idle_expired(p, s, now);

            if (expired) {
                s->state = 3; /* validating/closing */
                p->validating_count++;
                p->evicted++;
                isurus_db_pool_unlock(p);
                isurus_db_pool_finish_close_slot(p, s, handle);
                isurus_db_pool_lock(p);
                continue;
            }

            if (p->cfg.ping_fn) {
                s->state = 3; /* validating */
                p->validating_count++;
                isurus_db_pool_unlock(p);

                int rc = p->cfg.ping_fn(p->cfg.user_ctx, handle);

                isurus_db_pool_lock(p);
                if (rc != 0) {
                    p->failed_pings++;
                    isurus_db_pool_unlock(p);
                    isurus_db_pool_finish_close_slot(p, s, handle);
                    isurus_db_pool_lock(p);
                    continue;
                }
                if (p->closed) {
                    isurus_db_pool_unlock(p);
                    isurus_db_pool_finish_close_slot(p, s, handle);
                    return ISURUS_POOL_CLOSED;
                }
                if (p->validating_count > 0) {
                    p->validating_count--;
                }
                s->state = 2; /* in_use */
                p->in_use_count++;
                *out_conn = handle;
                isurus_db_pool_unlock(p);
                return ISURUS_POOL_OK;
            }

            s->state = 2; /* in_use */
            p->in_use_count++;
            *out_conn = handle;
            isurus_db_pool_unlock(p);
            return ISURUS_POOL_OK;
        }

        /* 2. Open a new connection if under max_open. */
        if (isurus_db_pool_total_reserved(p) < p->cfg.max_open) {
            p->opening_count++;
            isurus_db_pool_unlock(p);

            void* handle = NULL;
            int rc = p->cfg.open_fn(p->cfg.user_ctx, &handle);
            int64_t now = isurus_db_pool_mono_ms();

            isurus_db_pool_lock(p);
            if (p->opening_count > 0) {
                p->opening_count--;
            }
            if (rc != 0) {
                isurus_db_pool_broadcast(p);
                isurus_db_pool_unlock(p);
                return ISURUS_POOL_ERR_OPEN;
            }
            if (p->closed) {
                isurus_db_pool_broadcast(p);
                isurus_db_pool_unlock(p);
                if (p->cfg.close_fn) {
                    p->cfg.close_fn(p->cfg.user_ctx, handle);
                }
                return ISURUS_POOL_CLOSED;
            }
            isurus_db_pool_slot_t* s = isurus_db_pool_alloc_slot(p);
            if (!s) {
                isurus_db_pool_broadcast(p);
                isurus_db_pool_unlock(p);
                if (p->cfg.close_fn) {
                    p->cfg.close_fn(p->cfg.user_ctx, handle);
                }
                return ISURUS_POOL_ERR_OPEN;
            }
            s->handle = handle;
            s->created_ms = now;
            s->last_used_ms = now;
            s->state = 2; /* in_use */
            s->next = NULL;
            p->in_use_count++;
            *out_conn = handle;
            isurus_db_pool_unlock(p);
            return ISURUS_POOL_OK;
        }

        /* 3. At capacity: wait up to deadline_ms. */
        int64_t now = isurus_db_pool_mono_ms();
        if (effective_timeout == 0 || now >= deadline_ms) {
            p->timeouts++;
            isurus_db_pool_unlock(p);
            return ISURUS_POOL_TIMEOUT;
        }
        p->wait_count++;
        isurus_db_pool_wait_until(p, deadline_ms);
    }
}

static inline void isurus_db_pool_release(isurus_db_pool_t* p, void* conn) {
    if (!p || !p->init_ok || !conn) {
        return;
    }

    isurus_db_pool_lock(p);
    isurus_db_pool_slot_t* s = isurus_db_pool_find_in_use(p, conn);
    if (!s) {
        isurus_db_pool_unlock(p);
        return;
    }

    if (p->in_use_count > 0) {
        p->in_use_count--;
    }
    s->state = 3; /* validating/resetting */
    p->validating_count++;

    int64_t now = isurus_db_pool_mono_ms();
    if (p->closed) {
        isurus_db_pool_unlock(p);
        isurus_db_pool_finish_close_slot(p, s, conn);
        return;
    }
    if (isurus_db_pool_lifetime_expired(p, s, now)) {
        p->evicted++;
        isurus_db_pool_unlock(p);
        isurus_db_pool_finish_close_slot(p, s, conn);
        return;
    }

    if (p->cfg.reset_fn) {
        isurus_db_pool_unlock(p);
        int rc = p->cfg.reset_fn(p->cfg.user_ctx, conn);
        isurus_db_pool_lock(p);
        if (rc != 0 || p->closed) {
            isurus_db_pool_unlock(p);
            isurus_db_pool_finish_close_slot(p, s, conn);
            return;
        }
    }

    if (p->validating_count > 0) {
        p->validating_count--;
    }
    s->last_used_ms = isurus_db_pool_mono_ms();
    isurus_db_pool_push_idle(p, s);
    isurus_db_pool_signal(p);
    isurus_db_pool_unlock(p);
}

static inline size_t isurus_db_pool_reap(isurus_db_pool_t* p) {
    if (!p || !p->init_ok) {
        return 0;
    }

    isurus_db_pool_lock(p);
    if (p->closed || !p->idle_head) {
        isurus_db_pool_unlock(p);
        return 0;
    }

    int64_t now = isurus_db_pool_mono_ms();
    isurus_db_pool_slot_t* evict_head = NULL;
    size_t evict_count = 0;

    isurus_db_pool_slot_t* prev = NULL;
    isurus_db_pool_slot_t* curr = p->idle_head;
    size_t remaining_idle = p->idle_count;

    while (curr) {
        isurus_db_pool_slot_t* next = curr->next;
        bool life_exp = isurus_db_pool_lifetime_expired(p, curr, now);
        bool idle_exp = isurus_db_pool_idle_expired(p, curr, now) &&
                        (remaining_idle > p->cfg.min_idle);

        if (life_exp || idle_exp) {
            if (prev) {
                prev->next = next;
            } else {
                p->idle_head = next;
            }
            if (curr == p->idle_tail) {
                p->idle_tail = prev;
            }
            p->idle_count--;
            remaining_idle--;
            p->evicted++;
            curr->state = 3; /* validating/closing */
            p->validating_count++;
            curr->next = evict_head;
            evict_head = curr;
            evict_count++;
        } else {
            prev = curr;
        }
        curr = next;
    }
    isurus_db_pool_unlock(p);

    isurus_db_pool_slot_t* s = evict_head;
    while (s) {
        isurus_db_pool_slot_t* next = s->next;
        void* handle = s->handle;
        isurus_db_pool_finish_close_slot(p, s, handle);
        s = next;
    }
    return evict_count;
}

static inline void isurus_db_pool_get_stats(isurus_db_pool_t* p, isurus_db_pool_stats_t* out_stats) {
    if (!out_stats) {
        return;
    }
    memset(out_stats, 0, sizeof(*out_stats));
    if (!p || !p->init_ok) {
        return;
    }
    isurus_db_pool_lock(p);
    out_stats->idle = p->idle_count;
    out_stats->in_use = p->in_use_count;
    out_stats->open = p->idle_count + p->in_use_count;
    out_stats->wait_count = p->wait_count;
    out_stats->timeouts = p->timeouts;
    out_stats->evicted = p->evicted;
    out_stats->failed_pings = p->failed_pings;
    isurus_db_pool_unlock(p);
}

static inline bool isurus_db_pool_close_internal(
    isurus_db_pool_t* p,
    bool has_timeout,
    int64_t timeout_ms
) {
    if (!p || !p->init_ok) {
        return false;
    }

    int64_t deadline_ms = has_timeout ? isurus_db_pool_deadline_from_now(timeout_ms) : INT64_MAX;
    isurus_db_pool_slot_t* to_close = NULL;

    isurus_db_pool_lock(p);
    p->closed = true;
    isurus_db_pool_broadcast(p);

    /* Detach all currently idle connections to close outside the mutex. */
    while (p->idle_head) {
        isurus_db_pool_slot_t* s = isurus_db_pool_pop_idle(p);
        s->state = 3;
        p->validating_count++;
        s->next = to_close;
        to_close = s;
    }
    isurus_db_pool_unlock(p);

    while (to_close) {
        isurus_db_pool_slot_t* next = to_close->next;
        void* handle = to_close->handle;
        isurus_db_pool_finish_close_slot(p, to_close, handle);
        to_close = next;
    }

    isurus_db_pool_lock(p);
    while (p->in_use_count > 0 || p->validating_count > 0 || p->opening_count > 0) {
        if (has_timeout) {
            if (isurus_db_pool_mono_ms() >= deadline_ms) {
                isurus_db_pool_unlock(p);
                return false;
            }
            isurus_db_pool_wait_until(p, deadline_ms);
        } else {
            isurus_db_pool_wait_forever(p);
        }
    }
    isurus_db_pool_unlock(p);
    return true;
}

static inline bool isurus_db_pool_close_timeout(isurus_db_pool_t* p, int64_t timeout_ms) {
    return isurus_db_pool_close_internal(p, true, timeout_ms);
}

static inline void isurus_db_pool_close(isurus_db_pool_t* p) {
    (void)isurus_db_pool_close_internal(p, false, 0);
}

static inline void isurus_db_pool_destroy(isurus_db_pool_t* p) {
    if (!p || !p->init_ok) {
        return;
    }
    isurus_db_pool_close(p);
#ifdef _WIN32
    DeleteCriticalSection(&p->mu);
#else
    pthread_cond_destroy(&p->cv);
    pthread_mutex_destroy(&p->mu);
#endif
    free(p->slots);
    p->slots = NULL;
    p->idle_head = NULL;
    p->idle_tail = NULL;
    p->init_ok = false;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_DB_POOL_H */
