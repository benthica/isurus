/*
 * Standalone strict ISO C99 ASan+UBSan test suite for runtime/isurus_scheduler.h.
 *
 * Build & run (from repo root):
 *   cc -std=c99 -Wall -Wextra -Werror -pthread -fsanitize=address,undefined \
 *       -Iruntime tests/test_worker_scheduler.c -o /tmp/test_worker_scheduler \
 *       && /tmp/test_worker_scheduler
 */
#include "isurus_scheduler.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

static int g_pass = 0;
static int g_fail = 0;

static void check_true(const char* name, int cond) {
    if (cond) {
        printf("[PASS] %s\n", name);
        g_pass++;
    } else {
        printf("[FAIL] %s\n", name);
        g_fail++;
    }
}

static void check_eq_i64(const char* name, int64_t got, int64_t expected) {
    if (got == expected) {
        printf("[PASS] %s (got=%lld)\n", name, (long long)got);
        g_pass++;
    } else {
        printf("[FAIL] %s (got=%lld, expected=%lld)\n",
               name, (long long)got, (long long)expected);
        g_fail++;
    }
}

static void sleep_ms_exact(long ms) {
    struct timespec req;
    struct timespec rem;
    req.tv_sec = ms / 1000;
    req.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&req, &rem) == -1 && errno == EINTR) {
        req = rem;
    }
}

/* ---- Shared synchronization gate for deterministic worker blocking ---- */

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    int             entered;
    int             release;
} test_gate;

static void gate_init(test_gate* g) {
    pthread_mutex_init(&g->mu, NULL);
    pthread_cond_init(&g->cv, NULL);
    g->entered = 0;
    g->release = 0;
}

static void gate_destroy(test_gate* g) {
    pthread_cond_destroy(&g->cv);
    pthread_mutex_destroy(&g->mu);
}

static void gate_wait_entered(test_gate* g) {
    pthread_mutex_lock(&g->mu);
    while (!g->entered) {
        pthread_cond_wait(&g->cv, &g->mu);
    }
    pthread_mutex_unlock(&g->mu);
}

static void gate_release(test_gate* g) {
    pthread_mutex_lock(&g->mu);
    g->release = 1;
    pthread_cond_broadcast(&g->cv);
    pthread_mutex_unlock(&g->mu);
}

static void task_block_on_gate(void* arg, const isurus_cancel_token* tok) {
    test_gate* g = (test_gate*)arg;
    (void)tok;
    pthread_mutex_lock(&g->mu);
    g->entered = 1;
    pthread_cond_broadcast(&g->cv);
    while (!g->release) {
        pthread_cond_wait(&g->cv, &g->mu);
    }
    pthread_mutex_unlock(&g->mu);
}

/* ---- Counter task ---- */

typedef struct {
    pthread_mutex_t mu;
    int64_t         count;
    int64_t         sum;
} counter_ctx;

typedef struct {
    counter_ctx* ctx;
    int64_t      val;
} counter_item;

static void task_increment(void* arg, const isurus_cancel_token* tok) {
    counter_item* item = (counter_item*)arg;
    if (tok && isurus_cancel_is_cancelled(tok)) {
        return;
    }
    pthread_mutex_lock(&item->ctx->mu);
    item->ctx->count++;
    item->ctx->sum += item->val;
    pthread_mutex_unlock(&item->ctx->mu);
}

/* ---- Deadline observation task ---- */

typedef struct {
    int64_t seen_deadline_ms;
    int     ran;
    int     initially_cancelled;
    int     expired_after_wait;
} deadline_ctx;

static void task_check_deadline(void* arg, const isurus_cancel_token* tok) {
    deadline_ctx* d = (deadline_ctx*)arg;
    d->ran = 1;
    if (tok) {
        d->seen_deadline_ms = tok->deadline_ms;
        d->initially_cancelled = isurus_cancel_is_cancelled(tok);
        sleep_ms_exact(60);
        d->expired_after_wait = isurus_cancel_is_cancelled(tok);
    }
}

static void task_noop(void* arg, const isurus_cancel_token* tok) {
    int* flag = (int*)arg;
    (void)tok;
    if (flag) {
        *flag = 1;
    }
}

/* ---- Tests ---- */

static void test_null_and_invalid_args(void) {
    isurus_sched_stats st;
    int dummy = 0;

    check_true("create(0, 4) returns NULL", isurus_sched_create(0, 4) == NULL);
    check_true("create(2, 0) returns NULL", isurus_sched_create(2, 0) == NULL);
    check_eq_i64("submit(NULL) returns ERR",
                 isurus_sched_submit(NULL, task_noop, &dummy), ISURUS_SCHED_ERR);
    check_eq_i64("drain(NULL) returns ERR",
                 isurus_sched_drain(NULL, 10), ISURUS_SCHED_ERR);
    check_eq_i64("shutdown(NULL) returns ERR",
                 isurus_sched_shutdown(NULL), ISURUS_SCHED_ERR);
    check_eq_i64("get_stats(NULL, &st) returns ERR",
                 isurus_sched_get_stats(NULL, &st), ISURUS_SCHED_ERR);
    isurus_sched_destroy(NULL);
    check_true("destroy(NULL) is safe", 1);

    isurus_scheduler* s = isurus_sched_create(1, 2);
    check_true("create(1, 2) succeeds", s != NULL);
    if (s) {
        check_eq_i64("submit(s, NULL, ...) returns ERR",
                     isurus_sched_submit(s, NULL, NULL), ISURUS_SCHED_ERR);
        check_eq_i64("get_stats(s, NULL) returns ERR",
                     isurus_sched_get_stats(s, NULL), ISURUS_SCHED_ERR);
        isurus_sched_destroy(s);
    }
}

static void test_concurrency_and_drain(void) {
    enum { N = 200 };
    isurus_scheduler* s = isurus_sched_create(4, N);
    check_true("create(4, 200) succeeds", s != NULL);
    if (!s) return;

    counter_ctx cctx;
    pthread_mutex_init(&cctx.mu, NULL);
    cctx.count = 0;
    cctx.sum = 0;

    counter_item items[N];
    int ok_count = 0;
    for (int i = 0; i < N; i++) {
        items[i].ctx = &cctx;
        items[i].val = (int64_t)(i + 1);
        if (isurus_sched_submit(s, task_increment, &items[i]) == ISURUS_SCHED_OK) {
            ok_count++;
        }
    }
    check_eq_i64("all 200 concurrent tasks accepted", ok_count, N);

    check_eq_i64("drain completes OK", isurus_sched_drain(s, 5000), ISURUS_SCHED_OK);
    check_eq_i64("all 200 tasks executed", cctx.count, N);
    check_eq_i64("sum 1..200 matches exact formula", cctx.sum, (int64_t)(N * (N + 1) / 2));

    isurus_sched_stats st;
    check_eq_i64("get_stats succeeds", isurus_sched_get_stats(s, &st), ISURUS_SCHED_OK);
    check_eq_i64("stats.submitted == 200", (int64_t)st.submitted, N);
    check_eq_i64("stats.executed == 200", (int64_t)st.executed, N);
    check_eq_i64("stats.queue_depth == 0", (int64_t)st.queue_depth, 0);
    check_eq_i64("stats.active_workers == 0", (int64_t)st.active_workers, 0);
    check_eq_i64("stats.rejected_full == 0", (int64_t)st.rejected_full, 0);

    pthread_mutex_destroy(&cctx.mu);
    isurus_sched_destroy(s);
}

static void test_backpressure_load_shedding(void) {
    isurus_scheduler* s = isurus_sched_create(1, 3);
    check_true("create(1, 3) for backpressure test", s != NULL);
    if (!s) return;

    test_gate gate;
    gate_init(&gate);

    /* Occupy the single worker so subsequent tasks stay in the queue. */
    check_eq_i64("submit blocker task", isurus_sched_submit(s, task_block_on_gate, &gate),
                 ISURUS_SCHED_OK);
    gate_wait_entered(&gate);

    /* Fill queue to max_queue = 3. */
    int ran[3] = {0, 0, 0};
    check_eq_i64("queue fill 1/3", isurus_sched_submit(s, task_noop, &ran[0]), ISURUS_SCHED_OK);
    check_eq_i64("queue fill 2/3", isurus_sched_submit(s, task_noop, &ran[1]), ISURUS_SCHED_OK);
    check_eq_i64("queue fill 3/3", isurus_sched_submit(s, task_noop, &ran[2]), ISURUS_SCHED_OK);

    /* Overflow must shed load with ISURUS_SCHED_FULL. */
    int rejected = 0;
    for (int i = 0; i < 5; i++) {
        if (isurus_sched_submit(s, task_noop, NULL) == ISURUS_SCHED_FULL) {
            rejected++;
        }
    }
    check_eq_i64("5 overflow submissions return ISURUS_SCHED_FULL", rejected, 5);

    /* Short drain while blocked must time out with ISURUS_SCHED_EXPIRED. */
    check_eq_i64("drain times out while worker blocked",
                 isurus_sched_drain(s, 20), ISURUS_SCHED_EXPIRED);

    /* Release worker and drain remaining tasks. */
    gate_release(&gate);
    check_eq_i64("drain succeeds after release", isurus_sched_drain(s, 5000), ISURUS_SCHED_OK);
    check_true("all 3 queued tasks ran after backpressure release",
               ran[0] && ran[1] && ran[2]);

    isurus_sched_stats st;
    (void)isurus_sched_get_stats(s, &st);
    check_eq_i64("stats.rejected_full == 5", (int64_t)st.rejected_full, 5);
    check_eq_i64("stats.executed == 4 (1 blocker + 3 queued)", (int64_t)st.executed, 4);

    isurus_sched_destroy(s);
    gate_destroy(&gate);
}

static void test_deadline_and_cancel_propagation(void) {
    isurus_scheduler* s = isurus_sched_create(1, 4);
    check_true("create(1, 4) for deadline test", s != NULL);
    if (!s) return;

    /* 1. Already-expired deadline rejected at submit time. */
    int ran_past = 0;
    int64_t past = isurus_mono_ms() - 10;
    check_eq_i64("past deadline rejected with EXPIRED",
                 isurus_sched_submit_deadline(s, task_noop, &ran_past, past, NULL),
                 ISURUS_SCHED_EXPIRED);
    check_eq_i64("past deadline task did not run", ran_past, 0);

    /* 2. Already-cancelled parent token rejected at submit time. */
    isurus_cancel_token parent;
    isurus_cancel_init(&parent);
    isurus_cancel_trigger(&parent);
    int ran_cancelled = 0;
    check_eq_i64("cancelled parent token rejected with EXPIRED",
                 isurus_sched_submit_deadline(s, task_noop, &ran_cancelled, 0, &parent),
                 ISURUS_SCHED_EXPIRED);
    check_eq_i64("cancelled parent task did not run", ran_cancelled, 0);

    /* 3. Deadline expires while sitting in queue before dispatch. */
    test_gate gate;
    gate_init(&gate);
    check_eq_i64("submit blocker for queue-expiry test",
                 isurus_sched_submit(s, task_block_on_gate, &gate), ISURUS_SCHED_OK);
    gate_wait_entered(&gate);

    int ran_queued_expired = 0;
    check_eq_i64("submit task with 25ms timeout",
                 isurus_sched_submit_timeout_ms(s, task_noop, &ran_queued_expired, 25, NULL),
                 ISURUS_SCHED_OK);
    sleep_ms_exact(50);
    gate_release(&gate);
    check_eq_i64("drain after queue expiry", isurus_sched_drain(s, 5000), ISURUS_SCHED_OK);
    check_eq_i64("queued task expired before dispatch", ran_queued_expired, 0);

    /* 4. Minimum deadline propagation to worker's cancel_tok. */
    isurus_cancel_token p_tok;
    isurus_cancel_init(&p_tok);
    p_tok.deadline_ms = isurus_mono_ms() + 40;
    int64_t later_task_deadline = isurus_mono_ms() + 5000;

    deadline_ctx dctx;
    dctx.seen_deadline_ms = 0;
    dctx.ran = 0;
    dctx.initially_cancelled = 0;
    dctx.expired_after_wait = 0;

    check_eq_i64("submit deadline propagation task",
                 isurus_sched_submit_deadline(s, task_check_deadline, &dctx,
                                              later_task_deadline, &p_tok),
                 ISURUS_SCHED_OK);
    check_eq_i64("drain propagation task", isurus_sched_drain(s, 5000), ISURUS_SCHED_OK);
    check_eq_i64("propagation task ran", dctx.ran, 1);
    check_eq_i64("propagated deadline is min(task, parent)",
                 dctx.seen_deadline_ms, p_tok.deadline_ms);
    check_eq_i64("token not initially cancelled", dctx.initially_cancelled, 0);
    check_eq_i64("token expires after waiting past deadline", dctx.expired_after_wait, 1);

    isurus_sched_stats st;
    (void)isurus_sched_get_stats(s, &st);
    check_eq_i64("stats.expired == 3 (past + parent + queued)", (int64_t)st.expired, 3);

    isurus_sched_destroy(s);
    gate_destroy(&gate);
}

static void test_graceful_shutdown_and_shutdown_now(void) {
    /* Graceful shutdown drains queued tasks and rejects new submits. */
    isurus_scheduler* s1 = isurus_sched_create(1, 4);
    check_true("create(1, 4) for graceful shutdown", s1 != NULL);
    if (s1) {
        test_gate g;
        gate_init(&g);
        check_eq_i64("submit blocker for graceful shutdown",
                     isurus_sched_submit(s1, task_block_on_gate, &g), ISURUS_SCHED_OK);
        gate_wait_entered(&g);

        int ran1 = 0, ran2 = 0;
        check_eq_i64("queue task 1 before shutdown",
                     isurus_sched_submit(s1, task_noop, &ran1), ISURUS_SCHED_OK);
        check_eq_i64("queue task 2 before shutdown",
                     isurus_sched_submit(s1, task_noop, &ran2), ISURUS_SCHED_OK);

        gate_release(&g);
        check_eq_i64("graceful shutdown returns OK", isurus_sched_shutdown(s1), ISURUS_SCHED_OK);
        check_eq_i64("idempotent second shutdown returns OK",
                     isurus_sched_shutdown(s1), ISURUS_SCHED_OK);
        check_true("graceful shutdown executed queued tasks", ran1 && ran2);
        check_eq_i64("submit after shutdown returns ISURUS_SCHED_SHUTDOWN",
                     isurus_sched_submit(s1, task_noop, NULL), ISURUS_SCHED_SHUTDOWN);

        isurus_sched_stats st;
        (void)isurus_sched_get_stats(s1, &st);
        check_eq_i64("stats.rejected_shutdown == 1", (int64_t)st.rejected_shutdown, 1);

        isurus_sched_destroy(s1);
        gate_destroy(&g);
    }

    /* Immediate shutdown_now drops unstarted queued tasks. */
    isurus_scheduler* s2 = isurus_sched_create(1, 4);
    check_true("create(1, 4) for shutdown_now", s2 != NULL);
    if (s2) {
        test_gate g;
        gate_init(&g);
        check_eq_i64("submit blocker for shutdown_now",
                     isurus_sched_submit(s2, task_block_on_gate, &g), ISURUS_SCHED_OK);
        gate_wait_entered(&g);

        int ran_a = 0, ran_b = 0;
        check_eq_i64("queue task A before shutdown_now",
                     isurus_sched_submit(s2, task_noop, &ran_a), ISURUS_SCHED_OK);
        check_eq_i64("queue task B before shutdown_now",
                     isurus_sched_submit(s2, task_noop, &ran_b), ISURUS_SCHED_OK);

        gate_release(&g);
        check_eq_i64("shutdown_now returns OK", isurus_sched_shutdown_now(s2), ISURUS_SCHED_OK);
        isurus_sched_stats st;
        (void)isurus_sched_get_stats(s2, &st);
        check_true("shutdown_now accounted for all 3 submitted tasks",
                   (st.executed + st.expired) == st.submitted);
        check_eq_i64("submit after shutdown_now returns ISURUS_SCHED_SHUTDOWN",
                     isurus_sched_submit(s2, task_noop, NULL), ISURUS_SCHED_SHUTDOWN);

        isurus_sched_destroy(s2);
        gate_destroy(&g);
    }
}

int main(void) {
    test_null_and_invalid_args();
    test_concurrency_and_drain();
    test_backpressure_load_shedding();
    test_deadline_and_cancel_propagation();
    test_graceful_shutdown_and_shutdown_now();

    printf("\nSUMMARY: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
