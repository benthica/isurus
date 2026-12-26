#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "isurus_db_pool.h"

static int tests_passed = 0;

#define RUN_TEST(fn)                                    \
    do {                                                \
        fn();                                           \
        tests_passed++;                                 \
        printf("[PASS] %s\n", #fn);                     \
    } while (0)

static void sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

typedef struct {
    int  id;
    bool stale;
    bool dirty;
    int  reset_calls;
    int  ping_calls;
    bool fail_next_reset;
} mock_conn_t;

typedef struct {
    pthread_mutex_t mu;
    int next_id;
    int opened;
    int closed;
    int active_now;
    int peak_active;
    int ping_count;
    int failed_ping_count;
    int reset_count;
    int fail_open_remaining;
    int fail_first_n_pings;
    bool fail_reset_on_dirty;
} mock_backend_t;

static void mock_backend_init(mock_backend_t* b) {
    memset(b, 0, sizeof(*b));
    assert(pthread_mutex_init(&b->mu, NULL) == 0);
}

static void mock_backend_destroy(mock_backend_t* b) {
    pthread_mutex_destroy(&b->mu);
}

static int mock_open(void* ctx, void** out_conn) {
    mock_backend_t* b = (mock_backend_t*)ctx;
    pthread_mutex_lock(&b->mu);
    if (b->fail_open_remaining > 0) {
        b->fail_open_remaining--;
        pthread_mutex_unlock(&b->mu);
        return -1;
    }
    mock_conn_t* c = (mock_conn_t*)calloc(1, sizeof(mock_conn_t));
    assert(c != NULL);
    c->id = ++b->next_id;
    b->opened++;
    b->active_now++;
    if (b->active_now > b->peak_active) {
        b->peak_active = b->active_now;
    }
    pthread_mutex_unlock(&b->mu);
    *out_conn = c;
    return 0;
}

static void mock_close(void* ctx, void* conn) {
    mock_backend_t* b = (mock_backend_t*)ctx;
    mock_conn_t* c = (mock_conn_t*)conn;
    pthread_mutex_lock(&b->mu);
    b->closed++;
    b->active_now--;
    assert(b->active_now >= 0);
    pthread_mutex_unlock(&b->mu);
    free(c);
}

static int mock_ping(void* ctx, void* conn) {
    mock_backend_t* b = (mock_backend_t*)ctx;
    mock_conn_t* c = (mock_conn_t*)conn;
    pthread_mutex_lock(&b->mu);
    b->ping_count++;
    c->ping_calls++;
    if (c->stale || b->fail_first_n_pings > 0) {
        if (b->fail_first_n_pings > 0) {
            b->fail_first_n_pings--;
        }
        b->failed_ping_count++;
        pthread_mutex_unlock(&b->mu);
        return -1;
    }
    pthread_mutex_unlock(&b->mu);
    return 0;
}

static int mock_reset(void* ctx, void* conn) {
    mock_backend_t* b = (mock_backend_t*)ctx;
    mock_conn_t* c = (mock_conn_t*)conn;
    pthread_mutex_lock(&b->mu);
    b->reset_count++;
    c->reset_calls++;
    bool should_fail = c->fail_next_reset || (b->fail_reset_on_dirty && c->dirty);
    c->dirty = false;
    c->fail_next_reset = false;
    pthread_mutex_unlock(&b->mu);
    return should_fail ? -1 : 0;
}

static void test_null_and_invalid_args(void) {
    isurus_db_pool_t p;
    isurus_db_pool_config_t cfg;
    isurus_db_pool_stats_t st;
    void* conn = NULL;

    memset(&cfg, 0, sizeof(cfg));
    assert(isurus_db_pool_init(NULL, &cfg) == -1);
    assert(isurus_db_pool_init(&p, NULL) == -1);
    assert(isurus_db_pool_init(&p, &cfg) == -1); /* missing open_fn and max_open */

    cfg.open_fn = mock_open;
    cfg.max_open = 0;
    assert(isurus_db_pool_init(&p, &cfg) == -1);

    cfg.max_open = 2;
    cfg.max_lifetime_ms = -1;
    assert(isurus_db_pool_init(&p, &cfg) == -1);

    assert(isurus_db_pool_acquire(NULL, 10, &conn) == ISURUS_POOL_ERR_OPEN);
    isurus_db_pool_release(NULL, NULL);
    assert(isurus_db_pool_reap(NULL) == 0);
    assert(isurus_db_pool_close_timeout(NULL, 10) == false);
    isurus_db_pool_close(NULL);
    isurus_db_pool_destroy(NULL);

    memset(&st, 0xAA, sizeof(st));
    isurus_db_pool_get_stats(NULL, &st);
    assert(st.open == 0 && st.in_use == 0 && st.idle == 0);
}

static void test_min_idle_prewarm_and_open_error_recovery(void) {
    mock_backend_t b;
    isurus_db_pool_t p;
    isurus_db_pool_stats_t st;
    void* c1 = NULL;
    void* c2 = NULL;

    mock_backend_init(&b);
    isurus_db_pool_config_t cfg = {
        .open_fn = mock_open,
        .close_fn = mock_close,
        .ping_fn = mock_ping,
        .reset_fn = mock_reset,
        .user_ctx = &b,
        .min_idle = 2,
        .max_open = 4,
        .acquire_timeout_ms = 50,
        .max_lifetime_ms = 0,
        .idle_timeout_ms = 0
    };
    assert(isurus_db_pool_init(&p, &cfg) == 0);
    isurus_db_pool_get_stats(&p, &st);
    assert(st.open == 2 && st.idle == 2 && st.in_use == 0);

    /* Borrow both pre-warmed connections. */
    assert(isurus_db_pool_acquire(&p, -1, &c1) == ISURUS_POOL_OK);
    assert(isurus_db_pool_acquire(&p, -1, &c2) == ISURUS_POOL_OK);
    isurus_db_pool_get_stats(&p, &st);
    assert(st.open == 2 && st.in_use == 2 && st.idle == 0);

    /* Next open fails cleanly and does not leak a reserved slot. */
    pthread_mutex_lock(&b.mu);
    b.fail_open_remaining = 1;
    pthread_mutex_unlock(&b.mu);

    void* c3 = NULL;
    assert(isurus_db_pool_acquire(&p, 50, &c3) == ISURUS_POOL_ERR_OPEN);
    assert(c3 == NULL);
    assert(isurus_db_pool_acquire(&p, 50, &c3) == ISURUS_POOL_OK);
    assert(c3 != NULL);

    isurus_db_pool_release(&p, c1);
    isurus_db_pool_release(&p, c2);
    isurus_db_pool_release(&p, c3);

    isurus_db_pool_destroy(&p);
    assert(b.opened == b.closed);
    assert(b.active_now == 0);
    mock_backend_destroy(&b);
}

typedef struct {
    isurus_db_pool_t* pool;
    int iterations;
    pthread_mutex_t* stat_mu;
    int* current_borrowed;
    int* peak_borrowed;
    int* ok_count;
} worker_ctx_t;

static void* contention_worker(void* arg) {
    worker_ctx_t* w = (worker_ctx_t*)arg;
    for (int i = 0; i < w->iterations; i++) {
        void* conn = NULL;
        isurus_pool_status_t st = isurus_db_pool_acquire(w->pool, 2000, &conn);
        assert(st == ISURUS_POOL_OK);
        assert(conn != NULL);

        pthread_mutex_lock(w->stat_mu);
        (*w->current_borrowed)++;
        if (*w->current_borrowed > *w->peak_borrowed) {
            *w->peak_borrowed = *w->current_borrowed;
        }
        (*w->ok_count)++;
        pthread_mutex_unlock(w->stat_mu);

        sleep_ms(3);

        pthread_mutex_lock(w->stat_mu);
        (*w->current_borrowed)--;
        pthread_mutex_unlock(w->stat_mu);

        isurus_db_pool_release(w->pool, conn);
    }
    return NULL;
}

static void test_concurrency_8_threads_max_open_3(void) {
    mock_backend_t b;
    isurus_db_pool_t p;
    pthread_mutex_t stat_mu;
    int current_borrowed = 0;
    int peak_borrowed = 0;
    int ok_count = 0;

    mock_backend_init(&b);
    assert(pthread_mutex_init(&stat_mu, NULL) == 0);

    isurus_db_pool_config_t cfg = {
        .open_fn = mock_open,
        .close_fn = mock_close,
        .ping_fn = mock_ping,
        .reset_fn = mock_reset,
        .user_ctx = &b,
        .min_idle = 1,
        .max_open = 3,
        .acquire_timeout_ms = 2000,
        .max_lifetime_ms = 0,
        .idle_timeout_ms = 0
    };
    assert(isurus_db_pool_init(&p, &cfg) == 0);

    pthread_t threads[8];
    worker_ctx_t w = {
        .pool = &p,
        .iterations = 20,
        .stat_mu = &stat_mu,
        .current_borrowed = &current_borrowed,
        .peak_borrowed = &peak_borrowed,
        .ok_count = &ok_count
    };
    for (int i = 0; i < 8; i++) {
        assert(pthread_create(&threads[i], NULL, contention_worker, &w) == 0);
    }
    for (int i = 0; i < 8; i++) {
        assert(pthread_join(threads[i], NULL) == 0);
    }

    isurus_db_pool_stats_t st;
    isurus_db_pool_get_stats(&p, &st);
    assert(ok_count == 8 * 20);
    assert(current_borrowed == 0);
    assert(peak_borrowed <= 3);
    assert(b.peak_active <= 3);
    assert(st.in_use == 0);
    assert(st.open <= 3);
    assert(st.wait_count > 0);
    assert(st.timeouts == 0);

    isurus_db_pool_destroy(&p);
    assert(b.opened == b.closed);
    assert(b.active_now == 0);
    pthread_mutex_destroy(&stat_mu);
    mock_backend_destroy(&b);
}

static void test_acquire_timeout_backpressure(void) {
    mock_backend_t b;
    isurus_db_pool_t p;
    isurus_db_pool_stats_t st;
    void* c1 = NULL;
    void* c2 = NULL;

    mock_backend_init(&b);
    isurus_db_pool_config_t cfg = {
        .open_fn = mock_open,
        .close_fn = mock_close,
        .ping_fn = NULL,
        .reset_fn = NULL,
        .user_ctx = &b,
        .min_idle = 0,
        .max_open = 1,
        .acquire_timeout_ms = 35,
        .max_lifetime_ms = 0,
        .idle_timeout_ms = 0
    };
    assert(isurus_db_pool_init(&p, &cfg) == 0);
    assert(isurus_db_pool_acquire(&p, 0, &c1) == ISURUS_POOL_OK);

    /* Non-blocking acquire immediately times out. */
    assert(isurus_db_pool_acquire(&p, 0, &c2) == ISURUS_POOL_TIMEOUT);

    /* Negative timeout uses default acquire_timeout_ms (35ms). */
    int64_t t0 = isurus_db_pool_mono_ms();
    assert(isurus_db_pool_acquire(&p, -1, &c2) == ISURUS_POOL_TIMEOUT);
    int64_t elapsed = isurus_db_pool_mono_ms() - t0;
    assert(elapsed >= 25);

    isurus_db_pool_get_stats(&p, &st);
    assert(st.timeouts == 2);
    assert(st.wait_count >= 1);

    isurus_db_pool_release(&p, c1);
    isurus_db_pool_destroy(&p);
    assert(b.opened == b.closed);
    mock_backend_destroy(&b);
}

static void test_failed_ping_replacement(void) {
    mock_backend_t b;
    isurus_db_pool_t p;
    isurus_db_pool_stats_t st;
    void* c1 = NULL;
    void* c2 = NULL;

    mock_backend_init(&b);
    isurus_db_pool_config_t cfg = {
        .open_fn = mock_open,
        .close_fn = mock_close,
        .ping_fn = mock_ping,
        .reset_fn = mock_reset,
        .user_ctx = &b,
        .min_idle = 0,
        .max_open = 2,
        .acquire_timeout_ms = 100,
        .max_lifetime_ms = 0,
        .idle_timeout_ms = 0
    };
    assert(isurus_db_pool_init(&p, &cfg) == 0);
    assert(isurus_db_pool_acquire(&p, 100, &c1) == ISURUS_POOL_OK);
    int first_id = ((mock_conn_t*)c1)->id;
    ((mock_conn_t*)c1)->stale = true;
    isurus_db_pool_release(&p, c1);

    /* Next borrow pings stale conn, closes it, opens a replacement. */
    assert(isurus_db_pool_acquire(&p, 100, &c2) == ISURUS_POOL_OK);
    int second_id = ((mock_conn_t*)c2)->id;
    assert(second_id != first_id);

    isurus_db_pool_get_stats(&p, &st);
    assert(st.failed_pings == 1);
    assert(b.opened == 2);
    assert(b.closed == 1);

    isurus_db_pool_release(&p, c2);
    isurus_db_pool_destroy(&p);
    assert(b.opened == b.closed);
    mock_backend_destroy(&b);
}

static void test_reset_on_release(void) {
    mock_backend_t b;
    isurus_db_pool_t p;
    void* c1 = NULL;
    void* c2 = NULL;

    mock_backend_init(&b);
    isurus_db_pool_config_t cfg = {
        .open_fn = mock_open,
        .close_fn = mock_close,
        .ping_fn = NULL,
        .reset_fn = mock_reset,
        .user_ctx = &b,
        .min_idle = 0,
        .max_open = 2,
        .acquire_timeout_ms = 100,
        .max_lifetime_ms = 0,
        .idle_timeout_ms = 0
    };
    assert(isurus_db_pool_init(&p, &cfg) == 0);
    assert(isurus_db_pool_acquire(&p, 100, &c1) == ISURUS_POOL_OK);
    ((mock_conn_t*)c1)->dirty = true;
    int first_id = ((mock_conn_t*)c1)->id;
    isurus_db_pool_release(&p, c1);

    /* Re-borrowed conn must have been reset (dirty == false). */
    assert(isurus_db_pool_acquire(&p, 100, &c2) == ISURUS_POOL_OK);
    assert(((mock_conn_t*)c2)->id == first_id);
    assert(((mock_conn_t*)c2)->dirty == false);
    assert(((mock_conn_t*)c2)->reset_calls == 1);

    /* If reset_fn returns non-zero, connection is discarded and closed. */
    ((mock_conn_t*)c2)->fail_next_reset = true;
    isurus_db_pool_release(&p, c2);
    assert(b.closed == 1);

    isurus_db_pool_stats_t st;
    isurus_db_pool_get_stats(&p, &st);
    assert(st.open == 0 && st.idle == 0 && st.in_use == 0);

    isurus_db_pool_destroy(&p);
    assert(b.opened == b.closed);
    mock_backend_destroy(&b);
}

static void test_max_lifetime_and_idle_eviction(void) {
    mock_backend_t b;
    isurus_db_pool_t p;
    isurus_db_pool_stats_t st;
    void* c1 = NULL;
    void* c2 = NULL;

    /* Part A: idle_timeout_ms eviction via reap() respecting min_idle. */
    mock_backend_init(&b);
    isurus_db_pool_config_t idle_cfg = {
        .open_fn = mock_open,
        .close_fn = mock_close,
        .ping_fn = NULL,
        .reset_fn = NULL,
        .user_ctx = &b,
        .min_idle = 1,
        .max_open = 4,
        .acquire_timeout_ms = 100,
        .max_lifetime_ms = 0,
        .idle_timeout_ms = 30
    };
    assert(isurus_db_pool_init(&p, &idle_cfg) == 0);
    assert(isurus_db_pool_acquire(&p, 100, &c1) == ISURUS_POOL_OK);
    assert(isurus_db_pool_acquire(&p, 100, &c2) == ISURUS_POOL_OK);
    isurus_db_pool_release(&p, c1);
    isurus_db_pool_release(&p, c2);

    sleep_ms(45);
    size_t reaped = isurus_db_pool_reap(&p);
    assert(reaped == 1); /* 1 evicted, 1 kept for min_idle=1 */
    isurus_db_pool_get_stats(&p, &st);
    assert(st.idle == 1 && st.evicted == 1);
    isurus_db_pool_destroy(&p);
    assert(b.opened == b.closed);
    mock_backend_destroy(&b);

    /* Part B: max_lifetime_ms evicts even when min_idle > 0. */
    mock_backend_init(&b);
    isurus_db_pool_config_t life_cfg = {
        .open_fn = mock_open,
        .close_fn = mock_close,
        .ping_fn = NULL,
        .reset_fn = NULL,
        .user_ctx = &b,
        .min_idle = 1,
        .max_open = 2,
        .acquire_timeout_ms = 100,
        .max_lifetime_ms = 30,
        .idle_timeout_ms = 0
    };
    assert(isurus_db_pool_init(&p, &life_cfg) == 0);
    sleep_ms(45);
    reaped = isurus_db_pool_reap(&p);
    assert(reaped == 1);
    isurus_db_pool_get_stats(&p, &st);
    assert(st.idle == 0 && st.open == 0 && st.evicted == 1);
    isurus_db_pool_destroy(&p);
    assert(b.opened == b.closed);
    mock_backend_destroy(&b);
}

typedef struct {
    isurus_db_pool_t* pool;
    void* conn;
    int hold_ms;
} drain_holder_t;

static void* release_after_delay(void* arg) {
    drain_holder_t* h = (drain_holder_t*)arg;
    sleep_ms(h->hold_ms);
    isurus_db_pool_release(h->pool, h->conn);
    return NULL;
}

static void test_graceful_close_drain(void) {
    mock_backend_t b;
    isurus_db_pool_t p;
    void* c1 = NULL;
    void* c2 = NULL;

    mock_backend_init(&b);
    isurus_db_pool_config_t cfg = {
        .open_fn = mock_open,
        .close_fn = mock_close,
        .ping_fn = mock_ping,
        .reset_fn = mock_reset,
        .user_ctx = &b,
        .min_idle = 1,
        .max_open = 2,
        .acquire_timeout_ms = 100,
        .max_lifetime_ms = 0,
        .idle_timeout_ms = 0
    };
    assert(isurus_db_pool_init(&p, &cfg) == 0);
    assert(isurus_db_pool_acquire(&p, 100, &c1) == ISURUS_POOL_OK);

    drain_holder_t h = { .pool = &p, .conn = c1, .hold_ms = 70 };
    pthread_t th;
    assert(pthread_create(&th, NULL, release_after_delay, &h) == 0);

    /* Short timeout fails to finish drain while conn is checked out. */
    assert(isurus_db_pool_close_timeout(&p, 15) == false);

    /* Pool is now closed: new acquires return ISURUS_POOL_CLOSED. */
    assert(isurus_db_pool_acquire(&p, 100, &c2) == ISURUS_POOL_CLOSED);

    /* Blocking close waits until the worker releases c1, then closes it. */
    isurus_db_pool_close(&p);
    assert(pthread_join(th, NULL) == 0);

    isurus_db_pool_stats_t st;
    isurus_db_pool_get_stats(&p, &st);
    assert(st.open == 0 && st.in_use == 0 && st.idle == 0);
    assert(b.opened == b.closed);
    assert(b.active_now == 0);

    isurus_db_pool_destroy(&p);
    mock_backend_destroy(&b);
}

int main(void) {
    RUN_TEST(test_null_and_invalid_args);
    RUN_TEST(test_min_idle_prewarm_and_open_error_recovery);
    RUN_TEST(test_concurrency_8_threads_max_open_3);
    RUN_TEST(test_acquire_timeout_backpressure);
    RUN_TEST(test_failed_ping_replacement);
    RUN_TEST(test_reset_on_release);
    RUN_TEST(test_max_lifetime_and_idle_eviction);
    RUN_TEST(test_graceful_close_drain);
    printf("All %d db_pool tests passed.\n", tests_passed);
    return 0;
}
