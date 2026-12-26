#ifndef ISURUS_ASYNC_STRUCTURED_H
#define ISURUS_ASYNC_STRUCTURED_H

/*
 * Structured Async Concurrency Runtime — Strict ISO C99
 *
 * Part of benthica/isurus Wave 15 Track 5.
 * Integrates with runtime/isurus_async_runtime.h cross-OS POSIX/Win32 primitives.
 *
 * Features:
 *   - Hierarchical ref-counted cancellation token (isurus_sasync_cancel_t) with
 *     parent->descendant cascade, monotonic deadline (cancel_after_ms), and
 *     immediate condvar waiter wakeup (sub-millisecond cancellation latency).
 *   - Structured TaskGroup / nursery (isurus_task_group_t) with spawn,
 *     fail_and_cancel, wait_all (guarantees zero orphan threads), and destroy.
 *   - Cancellable timeout runner (isurus_async_timeout_ms).
 *   - Race / select combinators (isurus_async_race_2, isurus_async_select_any)
 *     that immediately cancel losing tasks and join all threads cleanly.
 *   - Bounded MPMC async channel (isurus_sasync_chan_t) with backpressure,
 *     graceful close draining, non-blocking try_send/try_recv, and immediate
 *     wakeup on cancellation or close.
 *   - Interruptible sleep (isurus_sasync_sleep_ms).
 *   - int64_t-handle-based C wrappers (isurus_sasync_*) for .isr codegen.
 *
 * Strict ISO C99, -O2 -Wall -Wextra -Werror -pthread, zero -lm,
 * all functions static inline, cross-OS POSIX/Win32.
 */

#include "isurus_async_runtime.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Cross-OS Thread Helpers
 * ============================================================================ */

typedef struct isurus_sasync_thread_ctx {
#ifdef _WIN32
    DWORD (WINAPI *win_fn)(LPVOID);
#else
    void* (*posix_fn)(void*);
#endif
    void* arg;
} isurus_sasync_thread_ctx_t;

#ifdef _WIN32
typedef DWORD (WINAPI *isurus_sasync_thread_entry_t)(LPVOID);
static inline int isurus_sasync_thread_spawn(
    isurus_async_thread_t* out_thread,
    isurus_sasync_thread_entry_t entry,
    void* arg
) {
    HANDLE h = CreateThread(NULL, 0, entry, arg, 0, NULL);
    if (!h) return ISURUS_ASYNC_ERR;
    *out_thread = h;
    return ISURUS_ASYNC_OK;
}
static inline void isurus_sasync_thread_join(isurus_async_thread_t thread) {
    (void)WaitForSingleObject(thread, INFINITE);
    (void)CloseHandle(thread);
}
#define ISURUS_SASYNC_THREAD_RET DWORD WINAPI
#define ISURUS_SASYNC_THREAD_RETURN return 0
#else
typedef void* (*isurus_sasync_thread_entry_t)(void*);
static inline int isurus_sasync_thread_spawn(
    isurus_async_thread_t* out_thread,
    isurus_sasync_thread_entry_t entry,
    void* arg
) {
    return pthread_create(out_thread, NULL, entry, arg) == 0
        ? ISURUS_ASYNC_OK
        : ISURUS_ASYNC_ERR;
}
static inline void isurus_sasync_thread_join(isurus_async_thread_t thread) {
    (void)pthread_join(thread, NULL);
}
#define ISURUS_SASYNC_THREAD_RET void*
#define ISURUS_SASYNC_THREAD_RETURN return NULL
#endif

/* ============================================================================
 * Hierarchical Ref-Counted Cancellation Token (isurus_sasync_cancel_t)
 *
 * Lock ordering (strict, deadlock-free):
 *   1. notify_mu  ->  waiter->mu  (during broadcast only)
 *   2. parent->mu ->  child->mu   (strict tree order: root -> leaf)
 *   3. chan->mu   ->  tok->mu     (inside chan_send / chan_recv)
 * tok->mu is ALWAYS a leaf lock when not acquiring child->mu.
 * notify_mu is NEVER acquired while holding chan->mu or tok->mu.
 * ============================================================================ */

typedef struct isurus_sasync_waiter {
    isurus_async_mutex_t* mu;
    isurus_async_cond_t*  cv;
} isurus_sasync_waiter_t;

typedef struct isurus_sasync_cancel {
    isurus_async_mutex_t          mu;
    isurus_async_mutex_t          notify_mu;
    isurus_async_cond_t           sleep_cv;
    int64_t                       ref_count;
    int                           cancelled;
    int64_t                       deadline_ms; /* 0 = unbounded */
    char                          reason[ISURUS_ASYNC_REASON_MAX];
    struct isurus_sasync_cancel*  parent;
    struct isurus_sasync_cancel** children;
    size_t                        child_count;
    size_t                        child_cap;
    isurus_sasync_waiter_t*       waiters;
    size_t                        waiter_count;
    size_t                        waiter_cap;
} isurus_sasync_cancel_t;

static inline isurus_sasync_cancel_t* isurus_sasync_cancel_create(void) {
    isurus_sasync_cancel_t* tok = (isurus_sasync_cancel_t*)calloc(1U, sizeof(*tok));
    if (!tok) return NULL;
    if (isurus_async_mutex_init(&tok->mu) != 0) {
        free(tok);
        return NULL;
    }
    if (isurus_async_mutex_init(&tok->notify_mu) != 0) {
        isurus_async_mutex_destroy(&tok->mu);
        free(tok);
        return NULL;
    }
    if (isurus_async_cond_init(&tok->sleep_cv) != 0) {
        isurus_async_mutex_destroy(&tok->notify_mu);
        isurus_async_mutex_destroy(&tok->mu);
        free(tok);
        return NULL;
    }
    tok->ref_count = 1;
    return tok;
}

static inline isurus_sasync_cancel_t* isurus_sasync_cancel_retain(isurus_sasync_cancel_t* tok) {
    if (!tok) return NULL;
    isurus_async_mutex_lock(&tok->mu);
    tok->ref_count++;
    isurus_async_mutex_unlock(&tok->mu);
    return tok;
}

static inline isurus_sasync_cancel_t* isurus_sasync_cancel_child(isurus_sasync_cancel_t* parent) {
    isurus_sasync_cancel_t* child = isurus_sasync_cancel_create();
    if (!child) return NULL;
    if (!parent) return child;

    /* Retain parent so parent stays alive for child's entire lifetime. */
    (void)isurus_sasync_cancel_retain(parent);

    isurus_async_mutex_lock(&parent->mu);
    if (parent->child_count == parent->child_cap) {
        size_t new_cap = (parent->child_cap == 0U) ? 4U : (parent->child_cap * 2U);
        isurus_sasync_cancel_t** nb = (isurus_sasync_cancel_t**)realloc(
            parent->children, new_cap * sizeof(isurus_sasync_cancel_t*)
        );
        if (!nb) {
            parent->ref_count--;
            isurus_async_mutex_unlock(&parent->mu);
            isurus_async_cond_destroy(&child->sleep_cv);
            isurus_async_mutex_destroy(&child->notify_mu);
            isurus_async_mutex_destroy(&child->mu);
            free(child);
            return NULL;
        }
        parent->children = nb;
        parent->child_cap = new_cap;
    }
    parent->children[parent->child_count++] = child;

    /* Inherit parent's cancellation state and tighter deadline immediately. */
    isurus_async_mutex_lock(&child->mu);
    child->parent = parent;
    child->deadline_ms = isurus_async_min_deadline(parent->deadline_ms, child->deadline_ms);
    if (parent->cancelled) {
        child->cancelled = 1;
        memcpy(child->reason, parent->reason, ISURUS_ASYNC_REASON_MAX);
    }
    isurus_async_mutex_unlock(&child->mu);
    isurus_async_mutex_unlock(&parent->mu);

    return child;
}

static inline void isurus_sasync_cancel_release(isurus_sasync_cancel_t* tok) {
    isurus_sasync_cancel_t* p;
    int last = 0;
    if (!tok) return;

    p = tok->parent;
    if (p) {
        /* Lock parent->mu before tok->mu so detach + ref_count==0 is atomic
         * with respect to cancel_trigger(parent) snapshotting children. */
        isurus_async_mutex_lock(&p->mu);
        isurus_async_mutex_lock(&tok->mu);
        tok->ref_count--;
        if (tok->ref_count == 0) {
            size_t i;
            for (i = 0U; i < p->child_count; i++) {
                if (p->children[i] == tok) {
                    p->children[i] = p->children[p->child_count - 1U];
                    p->child_count--;
                    break;
                }
            }
            last = 1;
        }
        isurus_async_mutex_unlock(&tok->mu);
        isurus_async_mutex_unlock(&p->mu);
    } else {
        isurus_async_mutex_lock(&tok->mu);
        tok->ref_count--;
        if (tok->ref_count == 0) {
            last = 1;
        }
        isurus_async_mutex_unlock(&tok->mu);
    }

    if (last) {
        free(tok->children);
        free(tok->waiters);
        isurus_async_cond_destroy(&tok->sleep_cv);
        isurus_async_mutex_destroy(&tok->notify_mu);
        isurus_async_mutex_destroy(&tok->mu);
        free(tok);
        if (p) {
            isurus_sasync_cancel_release(p);
        }
    }
}

static inline void isurus_sasync_cancel_destroy(isurus_sasync_cancel_t* tok) {
    isurus_sasync_cancel_release(tok);
}

static inline void isurus_sasync_cancel_register_waiter(
    isurus_sasync_cancel_t* tok,
    isurus_async_mutex_t* mu,
    isurus_async_cond_t* cv
) {
    if (!tok || !mu || !cv) return;
    isurus_async_mutex_lock(&tok->notify_mu);
    if (tok->waiter_count == tok->waiter_cap) {
        size_t new_cap = (tok->waiter_cap == 0U) ? 4U : (tok->waiter_cap * 2U);
        isurus_sasync_waiter_t* nb = (isurus_sasync_waiter_t*)realloc(
            tok->waiters, new_cap * sizeof(isurus_sasync_waiter_t)
        );
        if (nb) {
            tok->waiters = nb;
            tok->waiter_cap = new_cap;
        }
    }
    if (tok->waiter_count < tok->waiter_cap) {
        tok->waiters[tok->waiter_count].mu = mu;
        tok->waiters[tok->waiter_count].cv = cv;
        tok->waiter_count++;
    }
    isurus_async_mutex_unlock(&tok->notify_mu);
}

static inline void isurus_sasync_cancel_unregister_waiter(
    isurus_sasync_cancel_t* tok,
    isurus_async_mutex_t* mu,
    isurus_async_cond_t* cv
) {
    size_t i;
    if (!tok || !mu || !cv) return;
    isurus_async_mutex_lock(&tok->notify_mu);
    for (i = 0U; i < tok->waiter_count; i++) {
        if (tok->waiters[i].mu == mu && tok->waiters[i].cv == cv) {
            tok->waiters[i] = tok->waiters[tok->waiter_count - 1U];
            tok->waiter_count--;
            break;
        }
    }
    isurus_async_mutex_unlock(&tok->notify_mu);
}

static inline void isurus_sasync_cancel_trigger_reason(
    isurus_sasync_cancel_t* tok,
    const char* reason
) {
    isurus_sasync_cancel_t** snapshot = NULL;
    size_t n = 0U;
    size_t i;
    char reason_buf[ISURUS_ASYNC_REASON_MAX];

    if (!tok) return;
    memset(reason_buf, 0, sizeof(reason_buf));
    if (reason && reason[0] != '\0') {
        size_t rlen = strlen(reason);
        if (rlen >= ISURUS_ASYNC_REASON_MAX) rlen = ISURUS_ASYNC_REASON_MAX - 1U;
        memcpy(reason_buf, reason, rlen);
    } else {
        memcpy(reason_buf, "cancelled", 9U);
    }

    isurus_async_mutex_lock(&tok->mu);
    if (!tok->cancelled) {
        tok->cancelled = 1;
        memcpy(tok->reason, reason_buf, ISURUS_ASYNC_REASON_MAX);
    } else {
        memcpy(reason_buf, tok->reason, ISURUS_ASYNC_REASON_MAX);
    }
    isurus_async_cond_broadcast(&tok->sleep_cv);

    if (tok->child_count > 0U) {
        n = tok->child_count;
        snapshot = (isurus_sasync_cancel_t**)malloc(n * sizeof(isurus_sasync_cancel_t*));
        if (snapshot) {
            for (i = 0U; i < n; i++) {
                isurus_sasync_cancel_t* c = tok->children[i];
                isurus_async_mutex_lock(&c->mu);
                c->ref_count++;
                isurus_async_mutex_unlock(&c->mu);
                snapshot[i] = c;
            }
        } else {
            n = 0U;
        }
    }
    isurus_async_mutex_unlock(&tok->mu);

    /* Broadcast all registered waiters immediately (outside tok->mu). */
    isurus_async_mutex_lock(&tok->notify_mu);
    for (i = 0U; i < tok->waiter_count; i++) {
        isurus_async_mutex_t* wmu = tok->waiters[i].mu;
        isurus_async_cond_t*  wcv = tok->waiters[i].cv;
        isurus_async_mutex_lock(wmu);
        isurus_async_cond_broadcast(wcv);
        isurus_async_mutex_unlock(wmu);
    }
    isurus_async_mutex_unlock(&tok->notify_mu);

    /* Cascade cancellation to all retained descendant snapshots. */
    if (snapshot) {
        for (i = 0U; i < n; i++) {
            isurus_sasync_cancel_trigger_reason(snapshot[i], reason_buf);
            isurus_sasync_cancel_release(snapshot[i]);
        }
        free(snapshot);
    }
}

static inline void isurus_sasync_cancel_trigger(isurus_sasync_cancel_t* tok) {
    isurus_sasync_cancel_trigger_reason(tok, "cancelled");
}

static inline void isurus_sasync_cancel_after_ms(isurus_sasync_cancel_t* tok, int64_t delay_ms) {
    int64_t dl;
    if (!tok) return;
    if (delay_ms <= 0) {
        isurus_sasync_cancel_trigger_reason(tok, "deadline_exceeded");
        return;
    }
    dl = isurus_async_deadline_from_timeout(delay_ms);
    isurus_async_mutex_lock(&tok->mu);
    tok->deadline_ms = isurus_async_min_deadline(tok->deadline_ms, dl);
    isurus_async_cond_broadcast(&tok->sleep_cv);
    isurus_async_mutex_unlock(&tok->mu);
}

static inline int64_t isurus_sasync_cancel_deadline_ms(const isurus_sasync_cancel_t* tok) {
    int64_t dl = 0;
    const isurus_sasync_cancel_t* cur = tok;
    while (cur) {
        int64_t cdl;
        isurus_async_mutex_t* mu = (isurus_async_mutex_t*)&cur->mu;
        isurus_async_mutex_lock(mu);
        cdl = cur->deadline_ms;
        cur = cur->parent;
        isurus_async_mutex_unlock(mu);
        dl = isurus_async_min_deadline(dl, cdl);
    }
    return dl;
}

static inline bool isurus_sasync_cancel_is_cancelled(const isurus_sasync_cancel_t* tok) {
    int64_t now;
    const isurus_sasync_cancel_t* cur = tok;
    if (!tok) return false;
    now = isurus_async_now_ms();
    while (cur) {
        int c = 0;
        int64_t dl = 0;
        const isurus_sasync_cancel_t* parent;
        isurus_async_mutex_t* mu = (isurus_async_mutex_t*)&cur->mu;
        isurus_async_mutex_lock(mu);
        c = cur->cancelled;
        dl = cur->deadline_ms;
        parent = cur->parent;
        isurus_async_mutex_unlock(mu);
        if (c) return true;
        if (dl > 0 && now >= dl) return true;
        cur = parent;
    }
    return false;
}

static inline void isurus_sasync_cancel_get_reason(
    const isurus_sasync_cancel_t* tok,
    char* out,
    size_t out_cap
) {
    isurus_async_mutex_t* mu;
    if (!out || out_cap == 0U) return;
    out[0] = '\0';
    if (!tok) return;
    mu = (isurus_async_mutex_t*)&tok->mu;
    isurus_async_mutex_lock(mu);
    if (tok->reason[0] != '\0') {
        size_t len = strlen(tok->reason);
        if (len >= out_cap) len = out_cap - 1U;
        memcpy(out, tok->reason, len);
        out[len] = '\0';
    } else if (tok->deadline_ms > 0 && isurus_async_now_ms() >= tok->deadline_ms) {
        const char* msg = "deadline_exceeded";
        size_t len = strlen(msg);
        if (len >= out_cap) len = out_cap - 1U;
        memcpy(out, msg, len);
        out[len] = '\0';
    }
    isurus_async_mutex_unlock(mu);
}

/* ============================================================================
 * Interruptible Sleep (isurus_sasync_sleep_ms)
 * ============================================================================ */

static inline int isurus_sasync_sleep_ms(int64_t ms, isurus_sasync_cancel_t* cancel) {
    int64_t target;
    if (ms <= 0) {
        return isurus_sasync_cancel_is_cancelled(cancel)
            ? ISURUS_ASYNC_CANCELLED
            : ISURUS_ASYNC_OK;
    }
    if (!cancel) {
        uint32_t chunk;
        while (ms > 0) {
            chunk = (ms > 1000000LL) ? 1000000U : (uint32_t)ms;
            isurus_async_sleep_ms(chunk);
            ms -= (int64_t)chunk;
        }
        return ISURUS_ASYNC_OK;
    }

    target = isurus_async_deadline_from_timeout(ms);
    isurus_async_mutex_lock(&cancel->mu);
    for (;;) {
        int64_t now;
        int64_t eff_dl;
        int64_t rem;
        int64_t wait_ms;

        if (cancel->cancelled) {
            isurus_async_mutex_unlock(&cancel->mu);
            return ISURUS_ASYNC_CANCELLED;
        }
        now = isurus_async_now_ms();
        if (cancel->deadline_ms > 0 && now >= cancel->deadline_ms) {
            isurus_async_mutex_unlock(&cancel->mu);
            return ISURUS_ASYNC_CANCELLED;
        }
        /* Check ancestor cancellation without holding cancel->mu while walking. */
        if (cancel->parent) {
            isurus_sasync_cancel_t* p = cancel->parent;
            isurus_async_mutex_unlock(&cancel->mu);
            if (isurus_sasync_cancel_is_cancelled(p)) {
                return ISURUS_ASYNC_CANCELLED;
            }
            isurus_async_mutex_lock(&cancel->mu);
            if (cancel->cancelled) {
                isurus_async_mutex_unlock(&cancel->mu);
                return ISURUS_ASYNC_CANCELLED;
            }
            now = isurus_async_now_ms();
        }
        rem = target - now;
        if (rem <= 0) {
            isurus_async_mutex_unlock(&cancel->mu);
            return ISURUS_ASYNC_OK;
        }
        eff_dl = isurus_async_min_deadline(target, cancel->deadline_ms);
        wait_ms = eff_dl - now;
        if (wait_ms <= 0) {
            isurus_async_mutex_unlock(&cancel->mu);
            return (cancel->deadline_ms > 0 && eff_dl == cancel->deadline_ms)
                ? ISURUS_ASYNC_CANCELLED
                : ISURUS_ASYNC_OK;
        }
        if (wait_ms > ISURUS_ASYNC_CANCEL_SLICE_MS && cancel->parent) {
            wait_ms = ISURUS_ASYNC_CANCEL_SLICE_MS;
        }
        (void)isurus_async_cond_timedwait_ms(&cancel->sleep_cv, &cancel->mu, wait_ms);
    }
}

/* ============================================================================
 * Structured Task Function Type & TaskGroup (Nursery)
 * ============================================================================ */

typedef int64_t (*isurus_sasync_fn)(void* arg, isurus_sasync_cancel_t* cancel);

typedef struct {
    isurus_sasync_fn        fn;
    void*                   arg;
    isurus_sasync_cancel_t* cancel;
    isurus_async_thread_t   thread;
    int64_t                 result;
    int                     started;
    int                     joined;
} isurus_sasync_task_slot_t;

typedef struct {
    isurus_sasync_cancel_t*     root_cancel;
    isurus_sasync_task_slot_t** tasks;
    size_t                      task_count;
    size_t                      task_cap;
    int64_t                     first_err;
    isurus_async_mutex_t        mu;
} isurus_task_group_t;

static inline ISURUS_SASYNC_THREAD_RET isurus_sasync_group_worker(void* raw) {
    isurus_sasync_task_slot_t* slot = (isurus_sasync_task_slot_t*)raw;
    if (slot && slot->fn) {
        slot->result = slot->fn(slot->arg, slot->cancel);
    }
    ISURUS_SASYNC_THREAD_RETURN;
}

static inline isurus_task_group_t* isurus_task_group_create(isurus_sasync_cancel_t* parent) {
    isurus_task_group_t* g = (isurus_task_group_t*)calloc(1U, sizeof(*g));
    if (!g) return NULL;
    if (isurus_async_mutex_init(&g->mu) != 0) {
        free(g);
        return NULL;
    }
    g->root_cancel = parent
        ? isurus_sasync_cancel_child(parent)
        : isurus_sasync_cancel_create();
    if (!g->root_cancel) {
        isurus_async_mutex_destroy(&g->mu);
        free(g);
        return NULL;
    }
    return g;
}

static inline isurus_sasync_cancel_t* isurus_task_group_cancel_token(isurus_task_group_t* g) {
    return g ? g->root_cancel : NULL;
}

static inline int isurus_task_group_spawn(
    isurus_task_group_t* g,
    isurus_sasync_fn fn,
    void* arg,
    isurus_sasync_cancel_t* cancel_token
) {
    isurus_sasync_task_slot_t* slot;
    if (!g || !fn) return ISURUS_ASYNC_ERR;

    slot = (isurus_sasync_task_slot_t*)calloc(1U, sizeof(*slot));
    if (!slot) return ISURUS_ASYNC_ERR;
    slot->fn = fn;
    slot->arg = arg;
    slot->cancel = cancel_token
        ? isurus_sasync_cancel_retain(cancel_token)
        : isurus_sasync_cancel_child(g->root_cancel);
    if (!slot->cancel) {
        free(slot);
        return ISURUS_ASYNC_ERR;
    }

    isurus_async_mutex_lock(&g->mu);
    if (g->task_count == g->task_cap) {
        size_t new_cap = (g->task_cap == 0U) ? 8U : (g->task_cap * 2U);
        isurus_sasync_task_slot_t** nb = (isurus_sasync_task_slot_t**)realloc(
            g->tasks, new_cap * sizeof(isurus_sasync_task_slot_t*)
        );
        if (!nb) {
            isurus_async_mutex_unlock(&g->mu);
            isurus_sasync_cancel_release(slot->cancel);
            free(slot);
            return ISURUS_ASYNC_ERR;
        }
        g->tasks = nb;
        g->task_cap = new_cap;
    }
    g->tasks[g->task_count++] = slot;
    isurus_async_mutex_unlock(&g->mu);

    if (isurus_sasync_thread_spawn(&slot->thread, isurus_sasync_group_worker, slot) != ISURUS_ASYNC_OK) {
        slot->started = 0;
        slot->joined = 1;
        return ISURUS_ASYNC_ERR;
    }
    slot->started = 1;
    return ISURUS_ASYNC_OK;
}

static inline void isurus_task_group_fail_and_cancel(isurus_task_group_t* g, int64_t err_code) {
    if (!g) return;
    isurus_async_mutex_lock(&g->mu);
    if (g->first_err == 0 && err_code != 0) {
        g->first_err = err_code;
    }
    isurus_async_mutex_unlock(&g->mu);
    isurus_sasync_cancel_trigger_reason(g->root_cancel, "group_failed");
}

static inline int64_t isurus_task_group_first_error(const isurus_task_group_t* g) {
    int64_t err;
    isurus_async_mutex_t* mu;
    if (!g) return 0;
    mu = (isurus_async_mutex_t*)&g->mu;
    isurus_async_mutex_lock(mu);
    err = g->first_err;
    isurus_async_mutex_unlock(mu);
    return err;
}

static inline size_t isurus_task_group_task_count(const isurus_task_group_t* g) {
    size_t n;
    isurus_async_mutex_t* mu;
    if (!g) return 0U;
    mu = (isurus_async_mutex_t*)&g->mu;
    isurus_async_mutex_lock(mu);
    n = g->task_count;
    isurus_async_mutex_unlock(mu);
    return n;
}

static inline int64_t isurus_task_group_result_at(const isurus_task_group_t* g, size_t idx) {
    int64_t res = 0;
    isurus_async_mutex_t* mu;
    if (!g) return 0;
    mu = (isurus_async_mutex_t*)&g->mu;
    isurus_async_mutex_lock(mu);
    if (idx < g->task_count && g->tasks[idx]) {
        res = g->tasks[idx]->result;
    }
    isurus_async_mutex_unlock(mu);
    return res;
}

static inline int64_t isurus_task_group_wait_all(isurus_task_group_t* g) {
    size_t i = 0U;
    if (!g) return 0;

    for (;;) {
        isurus_sasync_task_slot_t* slot = NULL;
        isurus_async_mutex_lock(&g->mu);
        if (i < g->task_count) {
            slot = g->tasks[i++];
        }
        isurus_async_mutex_unlock(&g->mu);
        if (!slot) break;
        if (slot->started && !slot->joined) {
            isurus_sasync_thread_join(slot->thread);
            slot->joined = 1;
        }
    }
    return isurus_task_group_first_error(g);
}

static inline void isurus_task_group_destroy(isurus_task_group_t* g) {
    size_t i;
    if (!g) return;
    /* Structured concurrency invariant: never leave orphan threads. */
    (void)isurus_task_group_wait_all(g);
    for (i = 0U; i < g->task_count; i++) {
        if (g->tasks[i]) {
            isurus_sasync_cancel_release(g->tasks[i]->cancel);
            free(g->tasks[i]);
        }
    }
    free(g->tasks);
    isurus_sasync_cancel_release(g->root_cancel);
    isurus_async_mutex_destroy(&g->mu);
    free(g);
}

/* ============================================================================
 * Timeout Wrapper (isurus_async_timeout_ms)
 * ============================================================================ */

typedef struct {
    bool    completed;
    bool    timed_out;
    bool    cancelled;
    int64_t result;
} isurus_async_timeout_result_t;

typedef struct {
    isurus_sasync_fn        fn;
    void*                   arg;
    isurus_sasync_cancel_t* cancel;
    isurus_async_mutex_t    mu;
    isurus_async_cond_t     done_cv;
    int                     done;
    int64_t                 result;
} isurus_sasync_timeout_ctx_t;

static inline ISURUS_SASYNC_THREAD_RET isurus_sasync_timeout_worker(void* raw) {
    isurus_sasync_timeout_ctx_t* ctx = (isurus_sasync_timeout_ctx_t*)raw;
    int64_t res = 0;
    if (ctx->fn) {
        res = ctx->fn(ctx->arg, ctx->cancel);
    }
    isurus_async_mutex_lock(&ctx->mu);
    ctx->result = res;
    ctx->done = 1;
    isurus_async_cond_broadcast(&ctx->done_cv);
    isurus_async_mutex_unlock(&ctx->mu);
    ISURUS_SASYNC_THREAD_RETURN;
}

static inline isurus_async_timeout_result_t isurus_async_timeout_ms(
    isurus_sasync_fn fn,
    void* arg,
    int64_t timeout_ms,
    isurus_sasync_cancel_t* parent_cancel
) {
    isurus_async_timeout_result_t out;
    isurus_sasync_timeout_ctx_t ctx;
    isurus_async_thread_t thread;
    int64_t deadline;

    memset(&out, 0, sizeof(out));
    if (!fn) return out;

    memset(&ctx, 0, sizeof(ctx));
    ctx.fn = fn;
    ctx.arg = arg;
    ctx.cancel = parent_cancel
        ? isurus_sasync_cancel_child(parent_cancel)
        : isurus_sasync_cancel_create();
    if (!ctx.cancel) return out;

    if (isurus_async_mutex_init(&ctx.mu) != 0) {
        isurus_sasync_cancel_release(ctx.cancel);
        return out;
    }
    if (isurus_async_cond_init(&ctx.done_cv) != 0) {
        isurus_async_mutex_destroy(&ctx.mu);
        isurus_sasync_cancel_release(ctx.cancel);
        return out;
    }

    if (timeout_ms <= 0) {
        out.timed_out = true;
        isurus_sasync_cancel_trigger_reason(ctx.cancel, "timeout");
        isurus_async_cond_destroy(&ctx.done_cv);
        isurus_async_mutex_destroy(&ctx.mu);
        isurus_sasync_cancel_release(ctx.cancel);
        return out;
    }

    deadline = isurus_async_deadline_from_timeout(timeout_ms);
    if (isurus_sasync_thread_spawn(&thread, isurus_sasync_timeout_worker, &ctx) != ISURUS_ASYNC_OK) {
        isurus_async_cond_destroy(&ctx.done_cv);
        isurus_async_mutex_destroy(&ctx.mu);
        isurus_sasync_cancel_release(ctx.cancel);
        return out;
    }

    if (parent_cancel) {
        isurus_sasync_cancel_register_waiter(parent_cancel, &ctx.mu, &ctx.done_cv);
    }

    isurus_async_mutex_lock(&ctx.mu);
    while (!ctx.done) {
        int64_t rem = deadline - isurus_async_now_ms();
        if (rem <= 0) {
            out.timed_out = true;
            break;
        }
        if (parent_cancel && isurus_sasync_cancel_is_cancelled(parent_cancel)) {
            out.cancelled = true;
            break;
        }
        (void)isurus_async_cond_timedwait_ms(&ctx.done_cv, &ctx.mu, rem);
    }
    isurus_async_mutex_unlock(&ctx.mu);

    if (parent_cancel) {
        isurus_sasync_cancel_unregister_waiter(parent_cancel, &ctx.mu, &ctx.done_cv);
    }

    if (out.timed_out) {
        isurus_sasync_cancel_trigger_reason(ctx.cancel, "timeout");
    } else if (out.cancelled) {
        isurus_sasync_cancel_trigger_reason(ctx.cancel, "parent_cancelled");
    }

    /* Always join worker cleanly before returning. */
    isurus_sasync_thread_join(thread);

    if (!out.timed_out && !out.cancelled) {
        out.completed = true;
        out.result = ctx.result;
    }

    isurus_async_cond_destroy(&ctx.done_cv);
    isurus_async_mutex_destroy(&ctx.mu);
    isurus_sasync_cancel_release(ctx.cancel);
    return out;
}

/* ============================================================================
 * Race / Select Combinators (isurus_async_race_2, isurus_async_select_any)
 * ============================================================================ */

typedef struct {
    int64_t winner_index; /* -1 on error or empty task list */
    bool    completed;
    int64_t result;
} isurus_async_select_result_t;

typedef struct {
    isurus_sasync_fn fn;
    void*            arg;
} isurus_async_task_spec_t;

typedef struct {
    isurus_async_mutex_t    mu;
    isurus_async_cond_t     done_cv;
    int                     has_winner;
    int64_t                 winner_index;
    int64_t                 winner_result;
    size_t                  finished_count;
} isurus_sasync_race_shared_t;

typedef struct {
    isurus_sasync_race_shared_t* shared;
    isurus_sasync_fn             fn;
    void*                        arg;
    isurus_sasync_cancel_t*      cancel;
    size_t                       index;
    isurus_async_thread_t        thread;
    int                          started;
} isurus_sasync_race_slot_t;

static inline ISURUS_SASYNC_THREAD_RET isurus_sasync_race_worker(void* raw) {
    isurus_sasync_race_slot_t* slot = (isurus_sasync_race_slot_t*)raw;
    int64_t res = 0;
    if (slot->fn) {
        res = slot->fn(slot->arg, slot->cancel);
    }
    isurus_async_mutex_lock(&slot->shared->mu);
    if (!slot->shared->has_winner) {
        slot->shared->has_winner = 1;
        slot->shared->winner_index = (int64_t)slot->index;
        slot->shared->winner_result = res;
        isurus_async_cond_broadcast(&slot->shared->done_cv);
    }
    slot->shared->finished_count++;
    isurus_async_mutex_unlock(&slot->shared->mu);
    ISURUS_SASYNC_THREAD_RETURN;
}

static inline isurus_async_select_result_t isurus_async_select_any(
    const isurus_async_task_spec_t* tasks,
    size_t count,
    isurus_sasync_cancel_t* parent_cancel
) {
    isurus_async_select_result_t out;
    isurus_sasync_race_shared_t shared;
    isurus_sasync_race_slot_t* slots;
    isurus_sasync_cancel_t* race_cancel;
    size_t i;

    out.winner_index = -1;
    out.completed = false;
    out.result = 0;
    if (!tasks || count == 0U) return out;

    memset(&shared, 0, sizeof(shared));
    shared.winner_index = -1;
    if (isurus_async_mutex_init(&shared.mu) != 0) return out;
    if (isurus_async_cond_init(&shared.done_cv) != 0) {
        isurus_async_mutex_destroy(&shared.mu);
        return out;
    }

    race_cancel = parent_cancel
        ? isurus_sasync_cancel_child(parent_cancel)
        : isurus_sasync_cancel_create();
    slots = (isurus_sasync_race_slot_t*)calloc(count, sizeof(isurus_sasync_race_slot_t));
    if (!race_cancel || !slots) {
        free(slots);
        isurus_sasync_cancel_release(race_cancel);
        isurus_async_cond_destroy(&shared.done_cv);
        isurus_async_mutex_destroy(&shared.mu);
        return out;
    }

    for (i = 0U; i < count; i++) {
        slots[i].shared = &shared;
        slots[i].fn = tasks[i].fn;
        slots[i].arg = tasks[i].arg;
        slots[i].index = i;
        slots[i].cancel = isurus_sasync_cancel_child(race_cancel);
        if (!slots[i].cancel) {
            isurus_sasync_cancel_trigger_reason(race_cancel, "spawn_failed");
            break;
        }
        if (isurus_sasync_thread_spawn(&slots[i].thread, isurus_sasync_race_worker, &slots[i]) != ISURUS_ASYNC_OK) {
            isurus_sasync_cancel_trigger_reason(race_cancel, "spawn_failed");
            break;
        }
        slots[i].started = 1;
    }

    isurus_async_mutex_lock(&shared.mu);
    while (!shared.has_winner && shared.finished_count < count) {
        int any_running = 0;
        for (i = 0U; i < count; i++) {
            if (slots[i].started) any_running = 1;
        }
        if (!any_running) break;
        isurus_async_cond_wait(&shared.done_cv, &shared.mu);
    }
    if (shared.has_winner) {
        out.completed = true;
        out.winner_index = shared.winner_index;
        out.result = shared.winner_result;
    }
    isurus_async_mutex_unlock(&shared.mu);

    /* Immediately cancel all losing tasks. */
    for (i = 0U; i < count; i++) {
        if ((int64_t)i != out.winner_index && slots[i].cancel) {
            isurus_sasync_cancel_trigger_reason(slots[i].cancel, "lost_race");
        }
    }

    /* Join every spawned thread cleanly (0 orphans, 0 leaks). */
    for (i = 0U; i < count; i++) {
        if (slots[i].started) {
            isurus_sasync_thread_join(slots[i].thread);
        }
        isurus_sasync_cancel_release(slots[i].cancel);
    }

    free(slots);
    isurus_sasync_cancel_release(race_cancel);
    isurus_async_cond_destroy(&shared.done_cv);
    isurus_async_mutex_destroy(&shared.mu);
    return out;
}

static inline isurus_async_select_result_t isurus_async_race_2(
    isurus_sasync_fn fn_a,
    void* arg_a,
    isurus_sasync_fn fn_b,
    void* arg_b,
    isurus_sasync_cancel_t* parent_cancel
) {
    isurus_async_task_spec_t specs[2];
    specs[0].fn = fn_a;
    specs[0].arg = arg_a;
    specs[1].fn = fn_b;
    specs[1].arg = arg_b;
    return isurus_async_select_any(specs, 2U, parent_cancel);
}

/* ============================================================================
 * Bounded Async MPMC Channel (isurus_sasync_chan_t)
 *
 * Uses cancel waiter registration for immediate wakeup on cancellation
 * or close, with backpressure and graceful close draining.
 * ============================================================================ */

typedef struct {
    int64_t*             buf;
    size_t               cap;
    size_t               head;
    size_t               tail;
    size_t               count;
    int                  closed;
    isurus_async_mutex_t mu;
    isurus_async_cond_t  not_empty;
    isurus_async_cond_t  not_full;
} isurus_sasync_chan_t;

static inline isurus_sasync_chan_t* isurus_sasync_chan_create(size_t cap) {
    isurus_sasync_chan_t* ch;
    if (cap == 0U || cap > SIZE_MAX / sizeof(int64_t)) return NULL;
    ch = (isurus_sasync_chan_t*)calloc(1U, sizeof(*ch));
    if (!ch) return NULL;
    ch->buf = (int64_t*)malloc(cap * sizeof(int64_t));
    if (!ch->buf) {
        free(ch);
        return NULL;
    }
    if (isurus_async_mutex_init(&ch->mu) != 0) {
        free(ch->buf);
        free(ch);
        return NULL;
    }
    if (isurus_async_cond_init(&ch->not_empty) != 0) {
        isurus_async_mutex_destroy(&ch->mu);
        free(ch->buf);
        free(ch);
        return NULL;
    }
    if (isurus_async_cond_init(&ch->not_full) != 0) {
        isurus_async_cond_destroy(&ch->not_empty);
        isurus_async_mutex_destroy(&ch->mu);
        free(ch->buf);
        free(ch);
        return NULL;
    }
    ch->cap = cap;
    return ch;
}

static inline void isurus_sasync_chan_close(isurus_sasync_chan_t* ch) {
    if (!ch) return;
    isurus_async_mutex_lock(&ch->mu);
    ch->closed = 1;
    isurus_async_cond_broadcast(&ch->not_empty);
    isurus_async_cond_broadcast(&ch->not_full);
    isurus_async_mutex_unlock(&ch->mu);
}

static inline bool isurus_sasync_chan_is_closed(const isurus_sasync_chan_t* ch) {
    int c;
    isurus_async_mutex_t* mu;
    if (!ch) return true;
    mu = (isurus_async_mutex_t*)&ch->mu;
    isurus_async_mutex_lock(mu);
    c = ch->closed;
    isurus_async_mutex_unlock(mu);
    return c != 0;
}

static inline size_t isurus_sasync_chan_len(const isurus_sasync_chan_t* ch) {
    size_t n;
    isurus_async_mutex_t* mu;
    if (!ch) return 0U;
    mu = (isurus_async_mutex_t*)&ch->mu;
    isurus_async_mutex_lock(mu);
    n = ch->count;
    isurus_async_mutex_unlock(mu);
    return n;
}

static inline void isurus_sasync_chan_destroy(isurus_sasync_chan_t* ch) {
    if (!ch) return;
    free(ch->buf);
    isurus_async_cond_destroy(&ch->not_full);
    isurus_async_cond_destroy(&ch->not_empty);
    isurus_async_mutex_destroy(&ch->mu);
    free(ch);
}

static inline int isurus_sasync_chan_try_send(isurus_sasync_chan_t* ch, int64_t val) {
    if (!ch || !ch->buf) return ISURUS_ASYNC_ERR;
    isurus_async_mutex_lock(&ch->mu);
    if (ch->closed) {
        isurus_async_mutex_unlock(&ch->mu);
        return ISURUS_ASYNC_CLOSED;
    }
    if (ch->count == ch->cap) {
        isurus_async_mutex_unlock(&ch->mu);
        return ISURUS_ASYNC_FULL;
    }
    ch->buf[ch->tail] = val;
    ch->tail = (ch->tail + 1U) % ch->cap;
    ch->count++;
    isurus_async_cond_signal(&ch->not_empty);
    isurus_async_mutex_unlock(&ch->mu);
    return ISURUS_ASYNC_OK;
}

static inline int isurus_sasync_chan_try_recv(isurus_sasync_chan_t* ch, int64_t* out_val) {
    if (!ch || !out_val || !ch->buf) return ISURUS_ASYNC_ERR;
    isurus_async_mutex_lock(&ch->mu);
    if (ch->count == 0U) {
        int closed = ch->closed;
        isurus_async_mutex_unlock(&ch->mu);
        return closed ? ISURUS_ASYNC_CLOSED : ISURUS_ASYNC_EMPTY;
    }
    *out_val = ch->buf[ch->head];
    ch->head = (ch->head + 1U) % ch->cap;
    ch->count--;
    isurus_async_cond_signal(&ch->not_full);
    isurus_async_mutex_unlock(&ch->mu);
    return ISURUS_ASYNC_OK;
}

static inline int isurus_sasync_chan_send(
    isurus_sasync_chan_t* ch,
    int64_t val,
    isurus_sasync_cancel_t* cancel
) {
    int rc = ISURUS_ASYNC_OK;
    if (!ch || !ch->buf) return ISURUS_ASYNC_ERR;
    if (cancel) {
        isurus_sasync_cancel_register_waiter(cancel, &ch->mu, &ch->not_full);
    }

    isurus_async_mutex_lock(&ch->mu);
    while (ch->count == ch->cap && !ch->closed) {
        if (cancel && isurus_sasync_cancel_is_cancelled(cancel)) {
            rc = ISURUS_ASYNC_CANCELLED;
            break;
        }
        if (cancel) {
            int64_t dl = isurus_sasync_cancel_deadline_ms(cancel);
            if (dl > 0) {
                int64_t rem = dl - isurus_async_now_ms();
                if (rem <= 0) {
                    rc = ISURUS_ASYNC_CANCELLED;
                    break;
                }
                (void)isurus_async_cond_timedwait_ms(&ch->not_full, &ch->mu, rem);
                continue;
            }
        }
        isurus_async_cond_wait(&ch->not_full, &ch->mu);
    }
    if (rc == ISURUS_ASYNC_OK) {
        if (ch->closed) {
            rc = ISURUS_ASYNC_CLOSED;
        } else {
            ch->buf[ch->tail] = val;
            ch->tail = (ch->tail + 1U) % ch->cap;
            ch->count++;
            isurus_async_cond_signal(&ch->not_empty);
        }
    }
    isurus_async_mutex_unlock(&ch->mu);

    if (cancel) {
        isurus_sasync_cancel_unregister_waiter(cancel, &ch->mu, &ch->not_full);
    }
    return rc;
}

static inline int isurus_sasync_chan_recv(
    isurus_sasync_chan_t* ch,
    int64_t* out_val,
    isurus_sasync_cancel_t* cancel
) {
    int rc = ISURUS_ASYNC_OK;
    if (!ch || !out_val || !ch->buf) return ISURUS_ASYNC_ERR;
    if (cancel) {
        isurus_sasync_cancel_register_waiter(cancel, &ch->mu, &ch->not_empty);
    }

    isurus_async_mutex_lock(&ch->mu);
    while (ch->count == 0U && !ch->closed) {
        if (cancel && isurus_sasync_cancel_is_cancelled(cancel)) {
            rc = ISURUS_ASYNC_CANCELLED;
            break;
        }
        if (cancel) {
            int64_t dl = isurus_sasync_cancel_deadline_ms(cancel);
            if (dl > 0) {
                int64_t rem = dl - isurus_async_now_ms();
                if (rem <= 0) {
                    rc = ISURUS_ASYNC_CANCELLED;
                    break;
                }
                (void)isurus_async_cond_timedwait_ms(&ch->not_empty, &ch->mu, rem);
                continue;
            }
        }
        isurus_async_cond_wait(&ch->not_empty, &ch->mu);
    }
    if (rc == ISURUS_ASYNC_OK) {
        if (ch->count == 0U) {
            rc = ISURUS_ASYNC_CLOSED;
        } else {
            *out_val = ch->buf[ch->head];
            ch->head = (ch->head + 1U) % ch->cap;
            ch->count--;
            isurus_async_cond_signal(&ch->not_full);
        }
    }
    isurus_async_mutex_unlock(&ch->mu);

    if (cancel) {
        isurus_sasync_cancel_unregister_waiter(cancel, &ch->mu, &ch->not_empty);
    }
    return rc;
}

/* ============================================================================
 * int64_t-Handle C Wrappers (isurus_sasync_*) for .isr Codegen
 * ============================================================================ */

/* Cancel token handles */
static inline int64_t isurus_sasync_cancel_new(void) {
    return (int64_t)(uintptr_t)isurus_sasync_cancel_create();
}

static inline int64_t isurus_sasync_cancel_new_child(int64_t parent_handle) {
    return (int64_t)(uintptr_t)isurus_sasync_cancel_child(
        (isurus_sasync_cancel_t*)(uintptr_t)parent_handle
    );
}

static inline void isurus_sasync_cancel_fire(int64_t handle) {
    isurus_sasync_cancel_trigger((isurus_sasync_cancel_t*)(uintptr_t)handle);
}

static inline void isurus_sasync_cancel_set_timeout_ms(int64_t handle, int64_t delay_ms) {
    isurus_sasync_cancel_after_ms((isurus_sasync_cancel_t*)(uintptr_t)handle, delay_ms);
}

static inline int64_t isurus_sasync_cancel_check(int64_t handle) {
    return isurus_sasync_cancel_is_cancelled((const isurus_sasync_cancel_t*)(uintptr_t)handle)
        ? 1
        : 0;
}

static inline void isurus_sasync_cancel_free(int64_t handle) {
    isurus_sasync_cancel_release((isurus_sasync_cancel_t*)(uintptr_t)handle);
}

/* Interruptible sleep handle wrapper */
static inline int64_t isurus_sasync_sleep(int64_t ms, int64_t cancel_handle) {
    return (int64_t)isurus_sasync_sleep_ms(
        ms,
        (isurus_sasync_cancel_t*)(uintptr_t)cancel_handle
    );
}

/* TaskGroup handles */
static inline int64_t isurus_sasync_group_new(int64_t parent_cancel_handle) {
    return (int64_t)(uintptr_t)isurus_task_group_create(
        (isurus_sasync_cancel_t*)(uintptr_t)parent_cancel_handle
    );
}

static inline int64_t isurus_sasync_group_cancel_token(int64_t group_handle) {
    return (int64_t)(uintptr_t)isurus_task_group_cancel_token(
        (isurus_task_group_t*)(uintptr_t)group_handle
    );
}

static inline int64_t isurus_sasync_group_spawn(
    int64_t group_handle,
    isurus_sasync_fn fn,
    void* arg,
    int64_t cancel_handle
) {
    return (int64_t)isurus_task_group_spawn(
        (isurus_task_group_t*)(uintptr_t)group_handle,
        fn,
        arg,
        (isurus_sasync_cancel_t*)(uintptr_t)cancel_handle
    );
}

static inline void isurus_sasync_group_fail(int64_t group_handle, int64_t err_code) {
    isurus_task_group_fail_and_cancel((isurus_task_group_t*)(uintptr_t)group_handle, err_code);
}

static inline int64_t isurus_sasync_group_wait_all(int64_t group_handle) {
    return isurus_task_group_wait_all((isurus_task_group_t*)(uintptr_t)group_handle);
}

static inline int64_t isurus_sasync_group_result_at(int64_t group_handle, int64_t idx) {
    if (idx < 0) return 0;
    return isurus_task_group_result_at(
        (const isurus_task_group_t*)(uintptr_t)group_handle,
        (size_t)idx
    );
}

static inline int64_t isurus_sasync_group_count(int64_t group_handle) {
    return (int64_t)isurus_task_group_task_count(
        (const isurus_task_group_t*)(uintptr_t)group_handle
    );
}

static inline void isurus_sasync_group_free(int64_t group_handle) {
    isurus_task_group_destroy((isurus_task_group_t*)(uintptr_t)group_handle);
}

/* Channel handles */
static inline int64_t isurus_sasync_chan_new(int64_t cap) {
    if (cap <= 0) return 0;
    return (int64_t)(uintptr_t)isurus_sasync_chan_create((size_t)cap);
}

static inline int64_t isurus_sasync_chan_send_h(
    int64_t chan_handle,
    int64_t val,
    int64_t cancel_handle
) {
    return (int64_t)isurus_sasync_chan_send(
        (isurus_sasync_chan_t*)(uintptr_t)chan_handle,
        val,
        (isurus_sasync_cancel_t*)(uintptr_t)cancel_handle
    );
}

static inline int64_t isurus_sasync_chan_recv_h(
    int64_t chan_handle,
    int64_t* out_val,
    int64_t cancel_handle
) {
    return (int64_t)isurus_sasync_chan_recv(
        (isurus_sasync_chan_t*)(uintptr_t)chan_handle,
        out_val,
        (isurus_sasync_cancel_t*)(uintptr_t)cancel_handle
    );
}

static inline int64_t isurus_sasync_chan_try_send_h(int64_t chan_handle, int64_t val) {
    return (int64_t)isurus_sasync_chan_try_send(
        (isurus_sasync_chan_t*)(uintptr_t)chan_handle,
        val
    );
}

static inline int64_t isurus_sasync_chan_try_recv_h(int64_t chan_handle, int64_t* out_val) {
    return (int64_t)isurus_sasync_chan_try_recv(
        (isurus_sasync_chan_t*)(uintptr_t)chan_handle,
        out_val
    );
}

static inline void isurus_sasync_chan_close_h(int64_t chan_handle) {
    isurus_sasync_chan_close((isurus_sasync_chan_t*)(uintptr_t)chan_handle);
}

static inline int64_t isurus_sasync_chan_len_h(int64_t chan_handle) {
    return (int64_t)isurus_sasync_chan_len((const isurus_sasync_chan_t*)(uintptr_t)chan_handle);
}

static inline void isurus_sasync_chan_free(int64_t chan_handle) {
    isurus_sasync_chan_destroy((isurus_sasync_chan_t*)(uintptr_t)chan_handle);
}

/* Timeout & Race handles */
static inline int64_t isurus_sasync_timeout_call(
    isurus_sasync_fn fn,
    void* arg,
    int64_t timeout_ms,
    int64_t parent_cancel_handle,
    int64_t* out_timed_out
) {
    isurus_async_timeout_result_t r = isurus_async_timeout_ms(
        fn,
        arg,
        timeout_ms,
        (isurus_sasync_cancel_t*)(uintptr_t)parent_cancel_handle
    );
    if (out_timed_out) *out_timed_out = r.timed_out ? 1 : 0;
    return r.completed ? r.result : 0;
}

static inline int64_t isurus_sasync_race2_call(
    isurus_sasync_fn fn_a,
    void* arg_a,
    isurus_sasync_fn fn_b,
    void* arg_b,
    int64_t parent_cancel_handle,
    int64_t* out_winner_idx
) {
    isurus_async_select_result_t r = isurus_async_race_2(
        fn_a, arg_a,
        fn_b, arg_b,
        (isurus_sasync_cancel_t*)(uintptr_t)parent_cancel_handle
    );
    if (out_winner_idx) *out_winner_idx = r.winner_index;
    return r.completed ? r.result : 0;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_ASYNC_STRUCTURED_H */
