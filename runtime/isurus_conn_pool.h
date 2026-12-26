#ifndef ISURUS_CONN_POOL_H
#define ISURUS_CONN_POOL_H

/*
 * isurus_conn_pool.h - Thread-Safe Persistent TCP/TLS Connection Pool
 *
 * Strict ISO C99, header-only (all static inline), zero -lm, cross-OS
 * POSIX/Win32 guards. Designed to be reused across HTTP/HTTPS, PostgreSQL,
 * and Redis clients without colliding with isurus_db_pool.h symbols.
 */

#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Error Codes
 * ============================================================================ */

enum {
    ISURUS_CP_OK          =  0,
    ISURUS_CP_ERR_BAD_ARG = -1,
    ISURUS_CP_ERR_OOM     = -2,
    ISURUS_CP_ERR_TIMEOUT = -3,
    ISURUS_CP_ERR_CONNECT = -4,
    ISURUS_CP_ERR_CLOSED  = -5,
    ISURUS_CP_ERR_INIT    = -6
};

static inline const char *isurus_cp_strerror(int rc) {
    switch (rc) {
    case ISURUS_CP_OK:          return "ok";
    case ISURUS_CP_ERR_BAD_ARG: return "invalid argument";
    case ISURUS_CP_ERR_OOM:     return "out of memory";
    case ISURUS_CP_ERR_TIMEOUT: return "acquire timeout (pool exhausted)";
    case ISURUS_CP_ERR_CONNECT: return "connect callback failed";
    case ISURUS_CP_ERR_CLOSED:  return "connection pool closed";
    case ISURUS_CP_ERR_INIT:    return "pool initialization failed";
    default:                    return "unknown connection pool error";
    }
}

/* ============================================================================
 * Callback Types & Configuration
 * ============================================================================ */

typedef int  (*isurus_cp_connect_fn)(void *user_ctx, void **out_conn, int *out_fd);
typedef void (*isurus_cp_close_fn)(void *user_ctx, void *conn);
/* Return 1 if healthy, 0 if dead / should be evicted. */
typedef int  (*isurus_cp_health_check_fn)(void *user_ctx, void *conn, int fd);

typedef struct {
    size_t max_conns;
    size_t min_idle;
    uint64_t idle_timeout_ms;
    uint64_t acquire_timeout_ms;
    uint64_t max_lifetime_ms;
    isurus_cp_connect_fn connect_fn;
    isurus_cp_close_fn close_fn;
    isurus_cp_health_check_fn health_check_fn;
    void *user_ctx;
} isurus_conn_pool_config_t;

typedef struct {
    uint64_t total_created;
    uint64_t total_reused;
    uint64_t total_evicted;
    size_t active_conns;
    size_t idle_conns;
    uint64_t wait_timeouts;
} isurus_conn_pool_stats_t;

typedef struct {
    void *conn;
    int fd;
    int in_use;
    int occupied;
    uint64_t created_ms;
    uint64_t last_used_ms;
} isurus_cp_entry_t;

typedef struct {
    isurus_conn_pool_config_t cfg;
    isurus_cp_entry_t *entries;
    size_t creating;
    size_t active_conns;
    size_t idle_conns;
    uint64_t total_created;
    uint64_t total_reused;
    uint64_t total_evicted;
    uint64_t wait_timeouts;
    int closed;
    int initialized;
#ifdef _WIN32
    CRITICAL_SECTION mu;
    CONDITION_VARIABLE cv;
#else
    pthread_mutex_t mu;
    pthread_cond_t cv;
#endif
} isurus_conn_pool_t;

/* ============================================================================
 * Monotonic Clock & Synchronization Helpers
 * ============================================================================ */

static inline uint64_t isurus_cp_now_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
#if defined(CLOCK_MONOTONIC)
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    }
#endif
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    }
    return 0ULL;
#endif
}

static inline void isurus_cp_lock(isurus_conn_pool_t *p) {
#ifdef _WIN32
    EnterCriticalSection(&p->mu);
#else
    (void)pthread_mutex_lock(&p->mu);
#endif
}

static inline void isurus_cp_unlock(isurus_conn_pool_t *p) {
#ifdef _WIN32
    LeaveCriticalSection(&p->mu);
#else
    (void)pthread_mutex_unlock(&p->mu);
#endif
}

static inline void isurus_cp_signal(isurus_conn_pool_t *p) {
#ifdef _WIN32
    WakeConditionVariable(&p->cv);
#else
    (void)pthread_cond_signal(&p->cv);
#endif
}

static inline void isurus_cp_broadcast(isurus_conn_pool_t *p) {
#ifdef _WIN32
    WakeAllConditionVariable(&p->cv);
#else
    (void)pthread_cond_broadcast(&p->cv);
#endif
}

/* Returns 0 if woken normally, ISURUS_CP_ERR_TIMEOUT on timeout. */
static inline int isurus_cp_wait_timeout(isurus_conn_pool_t *p, uint64_t remaining_ms) {
#ifdef _WIN32
    DWORD ms = (remaining_ms > 0xFFFFFFFEULL) ? 0xFFFFFFFEUL : (DWORD)remaining_ms;
    BOOL ok = SleepConditionVariableCS(&p->cv, &p->mu, ms);
    if (!ok && GetLastError() == ERROR_TIMEOUT) {
        return ISURUS_CP_ERR_TIMEOUT;
    }
    return ISURUS_CP_OK;
#else
    struct timespec abs_ts;
    if (clock_gettime(CLOCK_REALTIME, &abs_ts) != 0) {
        return ISURUS_CP_ERR_TIMEOUT;
    }
    abs_ts.tv_sec += (time_t)(remaining_ms / 1000ULL);
    long nsec = abs_ts.tv_nsec + (long)((remaining_ms % 1000ULL) * 1000000ULL);
    if (nsec >= 1000000000L) {
        abs_ts.tv_sec += 1;
        nsec -= 1000000000L;
    }
    abs_ts.tv_nsec = nsec;
    int rc = pthread_cond_timedwait(&p->cv, &p->mu, &abs_ts);
    if (rc == ETIMEDOUT) {
        return ISURUS_CP_ERR_TIMEOUT;
    }
    return ISURUS_CP_OK;
#endif
}

/* ============================================================================
 * Default Dead-Socket Health Check
 * ============================================================================ */

static inline int isurus_cp_default_health_check(void *user_ctx, void *conn, int fd) {
    char b = 0;
    (void)user_ctx;
    (void)conn;
    if (fd < 0) {
        return 1;
    }
#ifdef _WIN32
    {
        u_long mode = 1;
        SOCKET s = (SOCKET)fd;
        if (ioctlsocket(s, FIONBIO, &mode) != 0) return 0;
        int n = recv(s, &b, 1, MSG_PEEK);
        int werr = WSAGetLastError();
        mode = 0;
        (void)ioctlsocket(s, FIONBIO, &mode);
        if (n == 0) return 0;
        if (n < 0 && werr != WSAEWOULDBLOCK) return 0;
        return 1;
    }
#else
    {
        int flags = MSG_PEEK;
#ifdef MSG_DONTWAIT
        flags |= MSG_DONTWAIT;
#endif
        ssize_t n = recv(fd, &b, 1, flags);
        if (n == 0) {
            /* Peer closed the connection (EOF/FIN). */
            return 0;
        }
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                /* No data waiting, socket is still alive. */
                return 1;
            }
            return 0;
        }
        return 1;
    }
#endif
}

/* ============================================================================
 * Internal Slot Helpers (caller must hold p->mu)
 * ============================================================================ */

static inline int isurus_cp_is_lifetime_expired(
    const isurus_conn_pool_t *p,
    const isurus_cp_entry_t *e,
    uint64_t now_ms
) {
    if (p->cfg.max_lifetime_ms == 0ULL) return 0;
    return (now_ms >= e->created_ms) && ((now_ms - e->created_ms) >= p->cfg.max_lifetime_ms);
}

static inline int isurus_cp_is_idle_expired(
    const isurus_conn_pool_t *p,
    const isurus_cp_entry_t *e,
    uint64_t now_ms
) {
    if (p->cfg.idle_timeout_ms == 0ULL) return 0;
    return (now_ms >= e->last_used_ms) && ((now_ms - e->last_used_ms) >= p->cfg.idle_timeout_ms);
}

static inline size_t isurus_cp_total_occupied(const isurus_conn_pool_t *p) {
    return p->active_conns + p->idle_conns + p->creating;
}

static inline int isurus_cp_find_free_slot(const isurus_conn_pool_t *p) {
    for (size_t i = 0; i < p->cfg.max_conns; i++) {
        if (!p->entries[i].occupied) {
            return (int)i;
        }
    }
    return -1;
}

/* Pick the most-recently-used idle slot (keeps hot connections warm). */
static inline int isurus_cp_pick_idle_slot(const isurus_conn_pool_t *p) {
    int best = -1;
    uint64_t best_ts = 0ULL;
    for (size_t i = 0; i < p->cfg.max_conns; i++) {
        if (p->entries[i].occupied && !p->entries[i].in_use) {
            if (best < 0 || p->entries[i].last_used_ms >= best_ts) {
                best = (int)i;
                best_ts = p->entries[i].last_used_ms;
            }
        }
    }
    return best;
}

static inline int isurus_cp_find_active_conn(const isurus_conn_pool_t *p, void *conn) {
    for (size_t i = 0; i < p->cfg.max_conns; i++) {
        if (p->entries[i].occupied && p->entries[i].in_use && p->entries[i].conn == conn) {
            return (int)i;
        }
    }
    return -1;
}

/* ============================================================================
 * Public API
 * ============================================================================ */

static inline int isurus_conn_pool_init(
    isurus_conn_pool_t *p,
    const isurus_conn_pool_config_t *cfg
) {
    if (!p || !cfg || !cfg->connect_fn || !cfg->close_fn) {
        return ISURUS_CP_ERR_BAD_ARG;
    }
    memset(p, 0, sizeof(*p));
    p->cfg = *cfg;
    if (p->cfg.max_conns == 0u) {
        p->cfg.max_conns = 16u;
    }
    if (p->cfg.min_idle > p->cfg.max_conns) {
        p->cfg.min_idle = p->cfg.max_conns;
    }
    if (!p->cfg.health_check_fn) {
        p->cfg.health_check_fn = isurus_cp_default_health_check;
    }

    p->entries = (isurus_cp_entry_t *)calloc(p->cfg.max_conns, sizeof(isurus_cp_entry_t));
    if (!p->entries) {
        return ISURUS_CP_ERR_OOM;
    }

#ifdef _WIN32
    InitializeCriticalSection(&p->mu);
    InitializeConditionVariable(&p->cv);
#else
    if (pthread_mutex_init(&p->mu, NULL) != 0) {
        free(p->entries);
        p->entries = NULL;
        return ISURUS_CP_ERR_INIT;
    }
    if (pthread_cond_init(&p->cv, NULL) != 0) {
        (void)pthread_mutex_destroy(&p->mu);
        free(p->entries);
        p->entries = NULL;
        return ISURUS_CP_ERR_INIT;
    }
#endif

    p->initialized = 1;

    /* Best-effort pre-warm of min_idle connections. */
    for (size_t i = 0; i < p->cfg.min_idle; i++) {
        void *conn = NULL;
        int fd = -1;
        if (p->cfg.connect_fn(p->cfg.user_ctx, &conn, &fd) == 0 && conn != NULL) {
            uint64_t now = isurus_cp_now_ms();
            p->entries[i].conn = conn;
            p->entries[i].fd = fd;
            p->entries[i].in_use = 0;
            p->entries[i].occupied = 1;
            p->entries[i].created_ms = now;
            p->entries[i].last_used_ms = now;
            p->idle_conns++;
            p->total_created++;
        } else {
            break;
        }
    }

    return ISURUS_CP_OK;
}

static inline size_t isurus_conn_pool_reap(isurus_conn_pool_t *p) {
    size_t reaped = 0u;
    void **to_close = NULL;
    size_t n_close = 0u;
    uint64_t now;

    if (!p || !p->initialized) return 0u;

    to_close = (void **)malloc(p->cfg.max_conns * sizeof(void *));
    if (!to_close) return 0u;

    isurus_cp_lock(p);
    now = isurus_cp_now_ms();
    for (size_t i = 0; i < p->cfg.max_conns; i++) {
        if (!p->entries[i].occupied || p->entries[i].in_use) continue;
        int life_exp = isurus_cp_is_lifetime_expired(p, &p->entries[i], now);
        int idle_exp = (p->idle_conns > p->cfg.min_idle) &&
                       isurus_cp_is_idle_expired(p, &p->entries[i], now);
        if (life_exp || idle_exp) {
            to_close[n_close++] = p->entries[i].conn;
            memset(&p->entries[i], 0, sizeof(p->entries[i]));
            p->idle_conns--;
            p->total_evicted++;
            reaped++;
        }
    }
    if (reaped > 0u) {
        isurus_cp_broadcast(p);
    }
    isurus_cp_unlock(p);

    for (size_t i = 0; i < n_close; i++) {
        p->cfg.close_fn(p->cfg.user_ctx, to_close[i]);
    }
    free(to_close);
    return reaped;
}

static inline int isurus_conn_pool_acquire(
    isurus_conn_pool_t *p,
    void **out_conn
) {
    uint64_t start_ms;
    uint64_t deadline_ms;

    if (!p || !p->initialized || !out_conn) {
        return ISURUS_CP_ERR_BAD_ARG;
    }
    *out_conn = NULL;

    start_ms = isurus_cp_now_ms();
    deadline_ms = start_ms + p->cfg.acquire_timeout_ms;

    for (;;) {
        int idx;
        isurus_cp_lock(p);

        if (p->closed) {
            isurus_cp_unlock(p);
            return ISURUS_CP_ERR_CLOSED;
        }

        /* 1. Try to borrow an idle connection. */
        idx = isurus_cp_pick_idle_slot(p);
        if (idx >= 0) {
            uint64_t now = isurus_cp_now_ms();
            void *cand = p->entries[idx].conn;
            int cand_fd = p->entries[idx].fd;
            int life_exp = isurus_cp_is_lifetime_expired(p, &p->entries[idx], now);
            int idle_exp = (p->idle_conns > p->cfg.min_idle) &&
                           isurus_cp_is_idle_expired(p, &p->entries[idx], now);

            if (life_exp || idle_exp) {
                memset(&p->entries[idx], 0, sizeof(p->entries[idx]));
                p->idle_conns--;
                p->total_evicted++;
                isurus_cp_unlock(p);
                p->cfg.close_fn(p->cfg.user_ctx, cand);
                continue;
            }

            /* Reserve slot as in_use while running health check outside lock. */
            p->entries[idx].in_use = 1;
            p->idle_conns--;
            p->active_conns++;
            isurus_cp_unlock(p);

            if (p->cfg.health_check_fn &&
                !p->cfg.health_check_fn(p->cfg.user_ctx, cand, cand_fd)) {
                p->cfg.close_fn(p->cfg.user_ctx, cand);
                isurus_cp_lock(p);
                memset(&p->entries[idx], 0, sizeof(p->entries[idx]));
                p->active_conns--;
                p->total_evicted++;
                isurus_cp_signal(p);
                isurus_cp_unlock(p);
                continue;
            }

            isurus_cp_lock(p);
            p->entries[idx].last_used_ms = isurus_cp_now_ms();
            p->total_reused++;
            isurus_cp_unlock(p);
            *out_conn = cand;
            return ISURUS_CP_OK;
        }

        /* 2. If capacity permits, create a new connection outside the lock. */
        if (isurus_cp_total_occupied(p) < p->cfg.max_conns) {
            void *new_conn = NULL;
            int new_fd = -1;
            int rc;
            int slot;

            p->creating++;
            isurus_cp_unlock(p);

            rc = p->cfg.connect_fn(p->cfg.user_ctx, &new_conn, &new_fd);
            if (rc != 0 || new_conn == NULL) {
                isurus_cp_lock(p);
                p->creating--;
                isurus_cp_signal(p);
                isurus_cp_unlock(p);
                return ISURUS_CP_ERR_CONNECT;
            }

            isurus_cp_lock(p);
            p->creating--;
            if (p->closed) {
                isurus_cp_signal(p);
                isurus_cp_unlock(p);
                p->cfg.close_fn(p->cfg.user_ctx, new_conn);
                return ISURUS_CP_ERR_CLOSED;
            }
            slot = isurus_cp_find_free_slot(p);
            if (slot < 0) {
                isurus_cp_signal(p);
                isurus_cp_unlock(p);
                p->cfg.close_fn(p->cfg.user_ctx, new_conn);
                continue;
            }
            {
                uint64_t now = isurus_cp_now_ms();
                p->entries[slot].conn = new_conn;
                p->entries[slot].fd = new_fd;
                p->entries[slot].in_use = 1;
                p->entries[slot].occupied = 1;
                p->entries[slot].created_ms = now;
                p->entries[slot].last_used_ms = now;
                p->active_conns++;
                p->total_created++;
            }
            isurus_cp_unlock(p);
            *out_conn = new_conn;
            return ISURUS_CP_OK;
        }

        /* 3. Pool exhausted: wait with bounded timeout. */
        {
            uint64_t now = isurus_cp_now_ms();
            if (p->cfg.acquire_timeout_ms == 0ULL || now >= deadline_ms) {
                p->wait_timeouts++;
                isurus_cp_unlock(p);
                return ISURUS_CP_ERR_TIMEOUT;
            }
            if (isurus_cp_wait_timeout(p, deadline_ms - now) == ISURUS_CP_ERR_TIMEOUT) {
                p->wait_timeouts++;
                isurus_cp_unlock(p);
                return ISURUS_CP_ERR_TIMEOUT;
            }
            isurus_cp_unlock(p);
        }
    }
}

static inline void isurus_conn_pool_release(
    isurus_conn_pool_t *p,
    void *conn,
    int discard
) {
    int slot;
    int should_close = 0;

    if (!p || !p->initialized || !conn) return;

    isurus_cp_lock(p);
    slot = isurus_cp_find_active_conn(p, conn);
    if (slot < 0) {
        isurus_cp_unlock(p);
        return;
    }

    p->active_conns--;
    {
        uint64_t now = isurus_cp_now_ms();
        if (discard || p->closed || isurus_cp_is_lifetime_expired(p, &p->entries[slot], now)) {
            memset(&p->entries[slot], 0, sizeof(p->entries[slot]));
            p->total_evicted++;
            should_close = 1;
        } else {
            p->entries[slot].in_use = 0;
            p->entries[slot].last_used_ms = now;
            p->idle_conns++;
        }
    }
    isurus_cp_signal(p);
    isurus_cp_unlock(p);

    if (should_close) {
        p->cfg.close_fn(p->cfg.user_ctx, conn);
    }
}

static inline void isurus_conn_pool_get_stats(
    isurus_conn_pool_t *p,
    isurus_conn_pool_stats_t *out
) {
    if (!p || !p->initialized || !out) return;
    isurus_cp_lock(p);
    out->total_created = p->total_created;
    out->total_reused  = p->total_reused;
    out->total_evicted = p->total_evicted;
    out->active_conns  = p->active_conns;
    out->idle_conns    = p->idle_conns;
    out->wait_timeouts = p->wait_timeouts;
    isurus_cp_unlock(p);
}

static inline void isurus_conn_pool_destroy(isurus_conn_pool_t *p) {
    void **to_close = NULL;
    size_t n_close = 0u;

    if (!p || !p->initialized) return;

    isurus_cp_lock(p);
    p->closed = 1;
    isurus_cp_broadcast(p);
    if (p->entries && p->cfg.max_conns > 0u) {
        to_close = (void **)malloc(p->cfg.max_conns * sizeof(void *));
        if (to_close) {
            for (size_t i = 0; i < p->cfg.max_conns; i++) {
                if (p->entries[i].occupied && !p->entries[i].in_use) {
                    to_close[n_close++] = p->entries[i].conn;
                    memset(&p->entries[i], 0, sizeof(p->entries[i]));
                    p->idle_conns--;
                    p->total_evicted++;
                }
            }
        }
    }
    isurus_cp_unlock(p);

    if (to_close) {
        for (size_t i = 0; i < n_close; i++) {
            p->cfg.close_fn(p->cfg.user_ctx, to_close[i]);
        }
        free(to_close);
    }

#ifdef _WIN32
    DeleteCriticalSection(&p->mu);
#else
    (void)pthread_cond_destroy(&p->cv);
    (void)pthread_mutex_destroy(&p->mu);
#endif
    free(p->entries);
    p->entries = NULL;
    p->initialized = 0;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_CONN_POOL_H */
