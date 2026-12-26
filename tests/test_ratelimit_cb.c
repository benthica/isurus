#include "isurus_rt.h"
#include "isurus_ratelimit_cb.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <process.h>
#else
#include <pthread.h>
#endif

static int tests_run = 0;

#define RUN_TEST(fn) do { \
    printf("  [RUN ] %s\n", #fn); \
    fn(); \
    tests_run++; \
    printf("  [PASS] %s\n", #fn); \
} while (0)

static int approx_eq(double a, double b, double eps) {
    double d = a - b;
    if (d < 0.0) d = -d;
    return d <= eps;
}

/* -------------------------------------------------------------------------- */
/* 1. Token Bucket tests                                                      */
/* -------------------------------------------------------------------------- */

static void test_tb_burst_and_fractional_refill(void) {
    isurus_token_bucket* tb;
    isurus_tb_result res;
    isurus_tb_stats st;

    /* 2.5 tokens/sec, burst 5.0 */
    tb = isurus_tb_create(16, 2.5, 5.0);
    assert(tb != NULL);

    /* Consume burst of 5 at t=1000ms */
    assert(isurus_tb_allow(tb, "client:1", 1.0, 1000, &res) == ISURUS_RLCB_OK);
    assert(res.allowed == 1 && approx_eq(res.remaining, 4.0, 1e-9) && res.retry_after_ms == 0);
    assert(isurus_tb_allow(tb, "client:1", 4.0, 1000, &res) == ISURUS_RLCB_OK);
    assert(res.allowed == 1 && approx_eq(res.remaining, 0.0, 1e-9));

    /* Next request denied; need 1.0 token at 2.5 tok/s = 400ms */
    assert(isurus_tb_allow(tb, "client:1", 1.0, 1000, &res) == ISURUS_RLCB_DENIED);
    assert(res.allowed == 0 && res.retry_after_ms == 400);

    /* Advance 200ms -> +0.5 fractional token */
    assert(isurus_tb_allow(tb, "client:1", 1.0, 1200, &res) == ISURUS_RLCB_DENIED);
    assert(approx_eq(res.remaining, 0.5, 1e-9));
    assert(res.retry_after_ms == 200);

    /* Fractional cost 0.5 allowed at t=1200ms */
    assert(isurus_tb_allow(tb, "client:1", 0.5, 1200, &res) == ISURUS_RLCB_OK);
    assert(approx_eq(res.remaining, 0.0, 1e-9));

    /* Advance 10s -> capped at burst 5.0 */
    assert(isurus_tb_allow(tb, "client:1", 1.0, 11200, &res) == ISURUS_RLCB_OK);
    assert(approx_eq(res.remaining, 4.0, 1e-9));

    /* Backward clock does not remove tokens */
    assert(isurus_tb_allow(tb, "client:1", 1.0, 5000, &res) == ISURUS_RLCB_OK);
    assert(approx_eq(res.remaining, 3.0, 1e-9));

    /* Cost exceeding burst is impossible */
    assert(isurus_tb_allow(tb, "client:1", 6.0, 11200, &res) == ISURUS_RLCB_DENIED);
    assert(res.retry_after_ms == -1);

    /* Invalid cost */
    assert(isurus_tb_allow(tb, "client:1", 0.0, 11200, &res) == ISURUS_RLCB_ERR);

    assert(isurus_tb_get_stats(tb, &st) == ISURUS_RLCB_OK);
    assert(st.allowed == 5);
    assert(st.denied == 3);
    assert(st.active_keys == 1);
    assert(st.evictions == 0);

    isurus_tb_destroy(tb);
}

static void test_tb_lru_eviction(void) {
    isurus_token_bucket* tb;
    isurus_tb_result res;
    isurus_tb_stats st;

    tb = isurus_tb_create(3, 0.0, 2.0); /* no refill so state reveals eviction */
    assert(tb != NULL);

    /* Insert A, B, C and drain each to 1 token remaining */
    assert(isurus_tb_allow(tb, "A", 1.0, 100, &res) == ISURUS_RLCB_OK && res.evicted == 0);
    assert(isurus_tb_allow(tb, "B", 1.0, 100, &res) == ISURUS_RLCB_OK && res.evicted == 0);
    assert(isurus_tb_allow(tb, "C", 1.0, 100, &res) == ISURUS_RLCB_OK && res.evicted == 0);

    /* Touch A so LRU order becomes (MRU) A, C, B (LRU) */
    assert(isurus_tb_allow(tb, "A", 1.0, 100, &res) == ISURUS_RLCB_OK && res.evicted == 0);
    assert(approx_eq(res.remaining, 0.0, 1e-9));

    /* Insert D -> must evict B */
    assert(isurus_tb_allow(tb, "D", 1.0, 100, &res) == ISURUS_RLCB_OK && res.evicted == 1);

    /* A should still be present with 0 tokens */
    assert(isurus_tb_allow(tb, "A", 1.0, 100, &res) == ISURUS_RLCB_DENIED && res.evicted == 0);

    /* C should still be present with 1 token -> allowed, now 0 */
    assert(isurus_tb_allow(tb, "C", 1.0, 100, &res) == ISURUS_RLCB_OK && res.evicted == 0);
    assert(approx_eq(res.remaining, 0.0, 1e-9));

    /* Re-inserting B evicts D (order before re-insert was C, A, D) */
    assert(isurus_tb_allow(tb, "B", 1.0, 100, &res) == ISURUS_RLCB_OK && res.evicted == 1);
    assert(approx_eq(res.remaining, 1.0, 1e-9)); /* fresh bucket: 2.0 - 1.0 */

    assert(isurus_tb_get_stats(tb, &st) == ISURUS_RLCB_OK);
    assert(st.active_keys == 3);
    assert(st.evictions == 2);

    isurus_tb_destroy(tb);
}

/* -------------------------------------------------------------------------- */
/* 2. Sliding Window Counter tests                                            */
/* -------------------------------------------------------------------------- */

static void test_sw_weighting_and_headers(void) {
    isurus_sliding_window* sw;
    isurus_sw_result res;
    isurus_sw_stats st;
    int i;

    /* limit=10 per 1000ms window */
    sw = isurus_sw_create(16, 10, 1000);
    assert(sw != NULL);

    /* Fill window [0, 1000) with 10 requests */
    for (i = 0; i < 10; i++) {
        assert(isurus_sw_allow(sw, "user:42", 100 + i * 10, &res) == ISURUS_RLCB_OK);
        assert(res.allowed == 1);
        assert(res.limit == 10);
        assert(res.remaining == (uint64_t)(9 - i));
        assert(res.reset_ms == 1000 - (100 + i * 10));
    }

    /* 11th request in same window denied */
    assert(isurus_sw_allow(sw, "user:42", 500, &res) == ISURUS_RLCB_DENIED);
    assert(res.allowed == 0 && res.remaining == 0 && res.reset_ms == 500);
    assert(res.retry_after_ms == 500);

    /* At t=1500 (50% into window 1): prev_weight = 0.5, prev_count = 10 -> est = 5.0 */
    for (i = 0; i < 5; i++) {
        assert(isurus_sw_allow(sw, "user:42", 1500, &res) == ISURUS_RLCB_OK);
        assert(res.allowed == 1);
        assert(res.reset_ms == 500);
        assert(res.remaining == (uint64_t)(4 - i));
    }

    /* 6th request at t=1500 would make est = 11.0 > 10.0 -> denied */
    assert(isurus_sw_allow(sw, "user:42", 1500, &res) == ISURUS_RLCB_DENIED);
    assert(res.remaining == 0 && res.retry_after_ms > 0 && res.retry_after_ms <= 500);

    /* Jump past 2 windows (t=4000): completely reset */
    assert(isurus_sw_allow(sw, "user:42", 4000, &res) == ISURUS_RLCB_OK);
    assert(res.remaining == 9 && res.reset_ms == 1000);

    assert(isurus_sw_get_stats(sw, &st) == ISURUS_RLCB_OK);
    assert(st.allowed == 16);
    assert(st.denied == 2);
    assert(st.active_keys == 1);

    isurus_sw_destroy(sw);
}

/* -------------------------------------------------------------------------- */
/* 3. Circuit Breaker tests                                                   */
/* -------------------------------------------------------------------------- */

static void test_cb_full_state_transitions(void) {
    isurus_cb_config cfg;
    isurus_circuit_breaker* cb;
    isurus_cb_stats st;

    memset(&cfg, 0, sizeof(cfg));
    cfg.failure_threshold = 3;
    cfg.failure_rate_threshold = 0.0;
    cfg.window_ms = 10000;
    cfg.cooldown_ms = 5000;
    cfg.half_open_max_probes = 2;
    cfg.half_open_success_threshold = 2;

    cb = isurus_cb_create(&cfg);
    assert(cb != NULL);
    assert(isurus_cb_state(cb, 0) == ISURUS_CB_CLOSED);

    /* 2 failures: still CLOSED */
    assert(isurus_cb_allow(cb, 100) == 1);
    isurus_cb_record_failure(cb, 100);
    assert(isurus_cb_allow(cb, 200) == 1);
    isurus_cb_record_failure(cb, 200);
    assert(isurus_cb_state(cb, 300) == ISURUS_CB_CLOSED);

    /* 3rd failure trips CLOSED -> OPEN */
    assert(isurus_cb_allow(cb, 300) == 1);
    isurus_cb_record_failure(cb, 300);
    assert(isurus_cb_state(cb, 300) == ISURUS_CB_OPEN);

    /* Rejected while in cooldown */
    assert(isurus_cb_allow(cb, 5299) == 0);
    assert(isurus_cb_state(cb, 5299) == ISURUS_CB_OPEN);

    /* After cooldown (300 + 5000 = 5300): OPEN -> HALF_OPEN */
    assert(isurus_cb_allow(cb, 5300) == 1);
    assert(isurus_cb_state(cb, 5300) == ISURUS_CB_HALF_OPEN);
    assert(isurus_cb_allow(cb, 5301) == 1);
    /* Probe cap reached (2) */
    assert(isurus_cb_allow(cb, 5302) == 0);

    /* Failure in HALF_OPEN -> back to OPEN */
    isurus_cb_record_failure(cb, 5310);
    assert(isurus_cb_state(cb, 5310) == ISURUS_CB_OPEN);
    assert(isurus_cb_allow(cb, 10309) == 0);

    /* Second cooldown: HALF_OPEN -> 2 consecutive successes -> CLOSED */
    assert(isurus_cb_allow(cb, 10310) == 1);
    assert(isurus_cb_allow(cb, 10311) == 1);
    isurus_cb_record_success(cb, 10320);
    assert(isurus_cb_state(cb, 10320) == ISURUS_CB_HALF_OPEN);
    isurus_cb_record_success(cb, 10321);
    assert(isurus_cb_state(cb, 10321) == ISURUS_CB_CLOSED);

    assert(isurus_cb_get_stats(cb, &st) == ISURUS_RLCB_OK);
    assert(st.state == ISURUS_CB_CLOSED);
    assert(st.trips == 2);
    assert(st.transitions == 5); /* C->O, O->HO, HO->O, O->HO, HO->C */

    isurus_cb_destroy(cb);
}

static void test_cb_failure_rate_and_window_expiry(void) {
    isurus_cb_config cfg;
    isurus_circuit_breaker* cb;
    int i;

    memset(&cfg, 0, sizeof(cfg));
    cfg.failure_threshold = 0;
    cfg.failure_rate_threshold = 0.5; /* >= 50% */
    cfg.min_requests = 4;
    cfg.window_ms = 1600;
    cfg.cooldown_ms = 1000;
    cfg.half_open_max_probes = 1;
    cfg.half_open_success_threshold = 1;

    cb = isurus_cb_create(&cfg);
    assert(cb != NULL);

    /* 1 failure early at t=0, expires after 1600ms */
    isurus_cb_record_failure(cb, 0);
    assert(isurus_cb_state(cb, 0) == ISURUS_CB_CLOSED);

    /* At t=2000, early failure has expired. 3 successes + 1 failure = 25% -> CLOSED */
    for (i = 0; i < 3; i++) {
        isurus_cb_record_success(cb, 2000);
    }
    isurus_cb_record_failure(cb, 2000);
    assert(isurus_cb_state(cb, 2000) == ISURUS_CB_CLOSED);

    /* 2 more failures -> 3/6 = 50% >= 0.5 with total 6 >= 4 -> OPEN */
    isurus_cb_record_failure(cb, 2100);
    assert(isurus_cb_state(cb, 2100) == ISURUS_CB_CLOSED); /* 2/5 = 40% */
    isurus_cb_record_failure(cb, 2100);
    assert(isurus_cb_state(cb, 2100) == ISURUS_CB_OPEN);   /* 3/6 = 50% */

    isurus_cb_destroy(cb);
}

/* -------------------------------------------------------------------------- */
/* 4. Bulkhead tests                                                          */
/* -------------------------------------------------------------------------- */

static void test_bulkhead_cap_and_release(void) {
    isurus_bulkhead* bh;
    isurus_bulkhead_stats st;

    bh = isurus_bulkhead_create(3);
    assert(bh != NULL);

    assert(isurus_bulkhead_try_acquire(bh) == 1);
    assert(isurus_bulkhead_try_acquire(bh) == 1);
    assert(isurus_bulkhead_try_acquire(bh) == 1);
    assert(isurus_bulkhead_try_acquire(bh) == 0); /* rejected */
    assert(isurus_bulkhead_try_acquire(bh) == 0); /* rejected */

    assert(isurus_bulkhead_release(bh) == ISURUS_RLCB_OK);
    assert(isurus_bulkhead_try_acquire(bh) == 1);

    assert(isurus_bulkhead_release(bh) == ISURUS_RLCB_OK);
    assert(isurus_bulkhead_release(bh) == ISURUS_RLCB_OK);
    assert(isurus_bulkhead_release(bh) == ISURUS_RLCB_OK);
    assert(isurus_bulkhead_release(bh) == ISURUS_RLCB_ERR); /* underflow */

    assert(isurus_bulkhead_get_stats(bh, &st) == ISURUS_RLCB_OK);
    assert(st.max_in_flight == 3);
    assert(st.in_flight == 0);
    assert(st.high_watermark == 3);
    assert(st.acquired_total == 4);
    assert(st.released_total == 4);
    assert(st.rejected_total == 2);

    isurus_bulkhead_destroy(bh);
}

/* -------------------------------------------------------------------------- */
/* 5. 8-thread stress test                                                    */
/* -------------------------------------------------------------------------- */

#define STRESS_THREADS 8
#define STRESS_ITERS   1000

typedef struct {
    int                     tid;
    isurus_token_bucket*    tb;
    isurus_sliding_window*  sw;
    isurus_circuit_breaker* cb;
    isurus_bulkhead*        bh;
    uint64_t                tb_ok;
    uint64_t                tb_deny;
    uint64_t                sw_ok;
    uint64_t                sw_deny;
    uint64_t                bh_ok;
    uint64_t                bh_deny;
} stress_ctx;

static void run_stress_worker(stress_ctx* ctx) {
    char key[32];
    int i;
    for (i = 0; i < STRESS_ITERS; i++) {
        isurus_tb_result tbr;
        isurus_sw_result swr;
        int rc;

        snprintf(key, sizeof(key), "k:%d", (ctx->tid * 3 + i) % 12);

        rc = isurus_tb_allow(ctx->tb, key, 1.0, (int64_t)(1000 + i), &tbr);
        assert(rc == ISURUS_RLCB_OK || rc == ISURUS_RLCB_DENIED);
        if (rc == ISURUS_RLCB_OK) ctx->tb_ok++;
        else ctx->tb_deny++;

        rc = isurus_sw_allow(ctx->sw, key, (int64_t)(1000 + i), &swr);
        assert(rc == ISURUS_RLCB_OK || rc == ISURUS_RLCB_DENIED);
        if (rc == ISURUS_RLCB_OK) ctx->sw_ok++;
        else ctx->sw_deny++;

        if (isurus_cb_allow(ctx->cb, (int64_t)(1000 + i))) {
            if ((i + ctx->tid) % 5 == 0) {
                isurus_cb_record_failure(ctx->cb, (int64_t)(1000 + i));
            } else {
                isurus_cb_record_success(ctx->cb, (int64_t)(1000 + i));
            }
        }

        if (isurus_bulkhead_try_acquire(ctx->bh)) {
            ctx->bh_ok++;
            assert(isurus_bulkhead_release(ctx->bh) == ISURUS_RLCB_OK);
        } else {
            ctx->bh_deny++;
        }
    }
}

#ifdef _WIN32
static unsigned __stdcall stress_thread_entry(void* arg) {
    run_stress_worker((stress_ctx*)arg);
    return 0;
}
#else
static void* stress_thread_entry(void* arg) {
    run_stress_worker((stress_ctx*)arg);
    return NULL;
}
#endif

static void test_8_thread_stress(void) {
    isurus_cb_config cfg;
    isurus_token_bucket* tb;
    isurus_sliding_window* sw;
    isurus_circuit_breaker* cb;
    isurus_bulkhead* bh;
    isurus_tb_stats tbs;
    isurus_sw_stats sws;
    isurus_bulkhead_stats bhs;
    stress_ctx ctx[STRESS_THREADS];
    uint64_t total_tb_ok = 0, total_tb_deny = 0;
    uint64_t total_sw_ok = 0, total_sw_deny = 0;
    uint64_t total_bh_ok = 0, total_bh_deny = 0;
    int i;
#ifdef _WIN32
    HANDLE threads[STRESS_THREADS];
#else
    pthread_t threads[STRESS_THREADS];
#endif

    tb = isurus_tb_create(8, 50.0, 20.0); /* forces LRU eviction across 12 keys */
    sw = isurus_sw_create(8, 10, 500);
    memset(&cfg, 0, sizeof(cfg));
    cfg.failure_threshold = 5;
    cfg.window_ms = 500;
    cfg.cooldown_ms = 50;
    cfg.half_open_max_probes = 2;
    cfg.half_open_success_threshold = 2;
    cb = isurus_cb_create(&cfg);
    bh = isurus_bulkhead_create(4);

    assert(tb && sw && cb && bh);

    for (i = 0; i < STRESS_THREADS; i++) {
        memset(&ctx[i], 0, sizeof(ctx[i]));
        ctx[i].tid = i;
        ctx[i].tb = tb;
        ctx[i].sw = sw;
        ctx[i].cb = cb;
        ctx[i].bh = bh;
#ifdef _WIN32
        threads[i] = (HANDLE)_beginthreadex(NULL, 0, stress_thread_entry, &ctx[i], 0, NULL);
        assert(threads[i] != NULL);
#else
        assert(pthread_create(&threads[i], NULL, stress_thread_entry, &ctx[i]) == 0);
#endif
    }

    for (i = 0; i < STRESS_THREADS; i++) {
#ifdef _WIN32
        WaitForSingleObject(threads[i], INFINITE);
        CloseHandle(threads[i]);
#else
        pthread_join(threads[i], NULL);
#endif
        total_tb_ok += ctx[i].tb_ok;
        total_tb_deny += ctx[i].tb_deny;
        total_sw_ok += ctx[i].sw_ok;
        total_sw_deny += ctx[i].sw_deny;
        total_bh_ok += ctx[i].bh_ok;
        total_bh_deny += ctx[i].bh_deny;
    }

    assert(isurus_tb_get_stats(tb, &tbs) == ISURUS_RLCB_OK);
    assert(tbs.allowed == total_tb_ok);
    assert(tbs.denied == total_tb_deny);
    assert(tbs.allowed + tbs.denied == (uint64_t)STRESS_THREADS * STRESS_ITERS);
    assert(tbs.active_keys <= 8);

    assert(isurus_sw_get_stats(sw, &sws) == ISURUS_RLCB_OK);
    assert(sws.allowed == total_sw_ok);
    assert(sws.denied == total_sw_deny);
    assert(sws.allowed + sws.denied == (uint64_t)STRESS_THREADS * STRESS_ITERS);
    assert(sws.active_keys <= 8);

    assert(isurus_bulkhead_get_stats(bh, &bhs) == ISURUS_RLCB_OK);
    assert(bhs.in_flight == 0);
    assert(bhs.high_watermark <= 4);
    assert(bhs.acquired_total == total_bh_ok);
    assert(bhs.released_total == total_bh_ok);
    assert(bhs.rejected_total == total_bh_deny);
    assert(bhs.acquired_total + bhs.rejected_total == (uint64_t)STRESS_THREADS * STRESS_ITERS);

    isurus_bulkhead_destroy(bh);
    isurus_cb_destroy(cb);
    isurus_sw_destroy(sw);
    isurus_tb_destroy(tb);
}

int main(void) {
    printf("Running isurus_ratelimit_cb tests (co-included with isurus_rt.h)...\n");
    /* Verify isurus_rt.h co-inclusion works at runtime too */
    assert(isurus_mono_ms() >= 0);

    RUN_TEST(test_tb_burst_and_fractional_refill);
    RUN_TEST(test_tb_lru_eviction);
    RUN_TEST(test_sw_weighting_and_headers);
    RUN_TEST(test_cb_full_state_transitions);
    RUN_TEST(test_cb_failure_rate_and_window_expiry);
    RUN_TEST(test_bulkhead_cap_and_release);
    RUN_TEST(test_8_thread_stress);

    printf("ALL %d test suites PASSED.\n", tests_run);
    return 0;
}
