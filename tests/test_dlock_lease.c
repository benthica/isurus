#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

/* Verify co-inclusion with runtime/isurus_rt.h */
#include "isurus_rt.h"
#include "isurus_dlock_lease.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

#define ASSERT_TRUE(expr)                                                     \
    do {                                                                      \
        if (!(expr)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr);  \
            return 1;                                                         \
        }                                                                     \
    } while (0)

#define ASSERT_EQ_INT(a, b) ASSERT_TRUE((long long)(a) == (long long)(b))
#define ASSERT_EQ_U64(a, b) ASSERT_TRUE((uint64_t)(a) == (uint64_t)(b))

static int test_acquire_contention_release(void) {
    isurus_dlock_mgr_t mgr;
    isurus_dlock_lease_t l1, l2, peek;
    isurus_dlock_stats_t st;

    ASSERT_EQ_INT(isurus_dlock_mgr_init(&mgr, NULL), ISURUS_DLOCK_OK);

    /* First acquire succeeds with fencing token 1. */
    ASSERT_EQ_INT(
        isurus_dlock_try_acquire(&mgr, "db/primary", "node-a", 5000, 1000, &l1),
        ISURUS_DLOCK_OK);
    ASSERT_EQ_U64(l1.fencing_token, 1ULL);
    ASSERT_EQ_INT(l1.acquired_at_ms, 1000);
    ASSERT_EQ_INT(l1.expires_at_ms, 6000);
    ASSERT_TRUE(strcmp(l1.key, "db/primary") == 0);
    ASSERT_TRUE(strcmp(l1.owner_id, "node-a") == 0);

    /* Contention from another owner and from same owner while unexpired. */
    ASSERT_EQ_INT(
        isurus_dlock_try_acquire(&mgr, "db/primary", "node-b", 5000, 1001, &l2),
        ISURUS_DLOCK_HELD);
    ASSERT_EQ_INT(
        isurus_dlock_try_acquire(&mgr, "db/primary", "node-a", 5000, 5999, &l2),
        ISURUS_DLOCK_HELD);

    /* Peek shows active lease. */
    ASSERT_EQ_INT(isurus_dlock_peek(&mgr, "db/primary", 5999, &peek),
                  ISURUS_DLOCK_OK);
    ASSERT_EQ_U64(peek.fencing_token, 1ULL);
    ASSERT_TRUE(strcmp(peek.owner_id, "node-a") == 0);

    /* Release with matching owner + token succeeds. */
    ASSERT_EQ_INT(
        isurus_dlock_release(&mgr, "db/primary", "node-a", l1.fencing_token, 2000),
        ISURUS_DLOCK_OK);
    ASSERT_EQ_INT(isurus_dlock_peek(&mgr, "db/primary", 2000, &peek),
                  ISURUS_DLOCK_NOT_FOUND);

    /* Second release fails with NOT_FOUND. */
    ASSERT_EQ_INT(
        isurus_dlock_release(&mgr, "db/primary", "node-a", l1.fencing_token, 2001),
        ISURUS_DLOCK_NOT_FOUND);

    /* Re-acquire after release issues strictly higher token 2. */
    ASSERT_EQ_INT(
        isurus_dlock_try_acquire(&mgr, "db/primary", "node-b", 5000, 2002, &l2),
        ISURUS_DLOCK_OK);
    ASSERT_EQ_U64(l2.fencing_token, 2ULL);

    /* Separate key has its own independent monotonic sequence starting at 1. */
    ASSERT_EQ_INT(
        isurus_dlock_try_acquire(&mgr, "cache/leader", "node-c", 5000, 2002, &peek),
        ISURUS_DLOCK_OK);
    ASSERT_EQ_U64(peek.fencing_token, 1ULL);

    ASSERT_EQ_INT(isurus_dlock_get_stats(&mgr, 2002, &st), ISURUS_DLOCK_OK);
    ASSERT_EQ_U64(st.total_keys, 2ULL);
    ASSERT_EQ_U64(st.active_leases, 2ULL);
    ASSERT_EQ_U64(st.acquires, 3ULL);
    ASSERT_EQ_U64(st.contentions, 2ULL);
    ASSERT_EQ_U64(st.releases, 1ULL);

    isurus_dlock_mgr_destroy(&mgr);
    return 0;
}

static int test_ttl_expiry_takeover_and_monotonicity(void) {
    isurus_dlock_mgr_t mgr;
    isurus_dlock_lease_t l1, l2, l3, peek;
    isurus_dlock_stats_t st;

    ASSERT_EQ_INT(isurus_dlock_mgr_init(&mgr, NULL), ISURUS_DLOCK_OK);

    ASSERT_EQ_INT(
        isurus_dlock_try_acquire(&mgr, "job/compaction", "worker-1", 1000, 10000, &l1),
        ISURUS_DLOCK_OK);
    ASSERT_EQ_U64(l1.fencing_token, 1ULL);

    /* Still held 1 ms before expiry. */
    ASSERT_EQ_INT(
        isurus_dlock_try_acquire(&mgr, "job/compaction", "worker-2", 1000, 10999, &l2),
        ISURUS_DLOCK_HELD);

    /* Taken over at exact expiry boundary now_ms == expires_at_ms. */
    ASSERT_EQ_INT(
        isurus_dlock_try_acquire(&mgr, "job/compaction", "worker-2", 2000, 11000, &l2),
        ISURUS_DLOCK_OK);
    ASSERT_EQ_U64(l2.fencing_token, 2ULL);
    ASSERT_TRUE(l2.fencing_token > l1.fencing_token);
    ASSERT_EQ_INT(l2.expires_at_ms, 13000);

    /* Worker-1 cannot renew with stale token. */
    ASSERT_EQ_INT(
        isurus_dlock_renew(&mgr, "job/compaction", "worker-1", l1.fencing_token, 5000, 11100),
        ISURUS_DLOCK_STALE_TOKEN);

    /* Worker-1 cannot release worker-2's active lock. */
    ASSERT_EQ_INT(
        isurus_dlock_release(&mgr, "job/compaction", "worker-1", l1.fencing_token, 11100),
        ISURUS_DLOCK_STALE_TOKEN);

    /* Wrong owner_id with matching token is also rejected on renew & release. */
    ASSERT_EQ_INT(
        isurus_dlock_renew(&mgr, "job/compaction", "worker-1", l2.fencing_token, 5000, 11100),
        ISURUS_DLOCK_OWNER_MISMATCH);
    ASSERT_EQ_INT(
        isurus_dlock_release(&mgr, "job/compaction", "worker-1", l2.fencing_token, 11100),
        ISURUS_DLOCK_OWNER_MISMATCH);

    /* Worker-2's lease is untouched. */
    ASSERT_EQ_INT(isurus_dlock_peek(&mgr, "job/compaction", 11100, &peek),
                  ISURUS_DLOCK_OK);
    ASSERT_EQ_U64(peek.fencing_token, 2ULL);
    ASSERT_TRUE(strcmp(peek.owner_id, "worker-2") == 0);

    /* Worker-2 renews before expiry -> extends TTL. */
    ASSERT_EQ_INT(
        isurus_dlock_renew(&mgr, "job/compaction", "worker-2", l2.fencing_token, 4000, 12500),
        ISURUS_DLOCK_OK);
    ASSERT_EQ_INT(isurus_dlock_peek(&mgr, "job/compaction", 16499, &peek),
                  ISURUS_DLOCK_OK);
    ASSERT_EQ_INT(peek.expires_at_ms, 16500);

    /* Worker-2 tries to renew after expiry -> EXPIRED, does not revive. */
    ASSERT_EQ_INT(
        isurus_dlock_renew(&mgr, "job/compaction", "worker-2", l2.fencing_token, 4000, 16500),
        ISURUS_DLOCK_EXPIRED);
    ASSERT_EQ_INT(isurus_dlock_peek(&mgr, "job/compaction", 16500, &peek),
                  ISURUS_DLOCK_EXPIRED);

    /* Worker-3 takes over expired lease -> strictly higher token 3. */
    ASSERT_EQ_INT(
        isurus_dlock_try_acquire(&mgr, "job/compaction", "worker-3", 1000, 16500, &l3),
        ISURUS_DLOCK_OK);
    ASSERT_EQ_U64(l3.fencing_token, 3ULL);
    ASSERT_TRUE(l3.fencing_token > l2.fencing_token);

    /* Release across multiple takeovers stays strictly monotonic. */
    {
        uint64_t prev = l3.fencing_token;
        int i;
        for (i = 0; i < 10; i++) {
            isurus_dlock_lease_t lx;
            int64_t t = 20000 + (int64_t)i * 2000;
            ASSERT_EQ_INT(
                isurus_dlock_try_acquire(&mgr, "job/compaction", "worker-n", 500, t, &lx),
                ISURUS_DLOCK_OK);
            ASSERT_TRUE(lx.fencing_token > prev);
            prev = lx.fencing_token;
        }
    }

    ASSERT_EQ_INT(isurus_dlock_get_stats(&mgr, 40000, &st), ISURUS_DLOCK_OK);
    ASSERT_EQ_U64(st.takeovers, 12ULL);
    ASSERT_EQ_U64(st.renew_rejected, 3ULL);
    ASSERT_EQ_U64(st.release_rejected, 2ULL);

    isurus_dlock_mgr_destroy(&mgr);
    return 0;
}

static int test_fencing_guard_split_brain(void) {
    isurus_dlock_mgr_t mgr;
    isurus_dlock_lease_t old_leader, new_leader;
    uint64_t storage_last_token = 0ULL;

    ASSERT_EQ_INT(isurus_dlock_mgr_init(&mgr, NULL), ISURUS_DLOCK_OK);

    /* Token 0 is always rejected. */
    ASSERT_TRUE(!isurus_fencing_guard_check(0ULL, 0ULL));
    ASSERT_EQ_INT(isurus_fencing_guard_apply(&storage_last_token, 0ULL),
                  ISURUS_DLOCK_STALE_TOKEN);

    /* Simulate classic Kleppmann split-brain: old_leader pauses past TTL. */
    ASSERT_EQ_INT(
        isurus_dlock_try_acquire(&mgr, "ledger/write", "leader-old", 1000, 0, &old_leader),
        ISURUS_DLOCK_OK);
    ASSERT_EQ_INT(
        isurus_dlock_try_acquire(&mgr, "ledger/write", "leader-new", 1000, 1500, &new_leader),
        ISURUS_DLOCK_OK);
    ASSERT_TRUE(new_leader.fencing_token > old_leader.fencing_token);

    /* New leader writes first -> storage advances last_token to 2. */
    ASSERT_TRUE(isurus_fencing_guard_check(storage_last_token, new_leader.fencing_token));
    ASSERT_EQ_INT(isurus_fencing_guard_apply(&storage_last_token, new_leader.fencing_token),
                  ISURUS_DLOCK_OK);
    ASSERT_EQ_U64(storage_last_token, 2ULL);

    /* Same active token is allowed for subsequent writes by new leader. */
    ASSERT_TRUE(isurus_fencing_guard_check(storage_last_token, new_leader.fencing_token));
    ASSERT_EQ_INT(isurus_fencing_guard_apply(&storage_last_token, new_leader.fencing_token),
                  ISURUS_DLOCK_OK);

    /* Old leader wakes up from GC pause and tries to write with stale token 1. */
    ASSERT_TRUE(!isurus_fencing_guard_check(storage_last_token, old_leader.fencing_token));
    ASSERT_EQ_INT(isurus_fencing_guard_apply(&storage_last_token, old_leader.fencing_token),
                  ISURUS_DLOCK_STALE_TOKEN);
    ASSERT_EQ_U64(storage_last_token, 2ULL);

    /* NULL pointer guard. */
    ASSERT_EQ_INT(isurus_fencing_guard_apply(NULL, 5ULL), ISURUS_DLOCK_ERR);

    isurus_dlock_mgr_destroy(&mgr);
    return 0;
}

static int test_validation_and_limits(void) {
    isurus_dlock_config_t cfg;
    isurus_dlock_mgr_t mgr;
    isurus_dlock_lease_t lease;
    char long_buf[ISURUS_DLOCK_MAX_KEY_LEN + 8U];

    cfg = isurus_dlock_default_config();
    cfg.max_keys = 2U;
    ASSERT_EQ_INT(isurus_dlock_mgr_init(&mgr, &cfg), ISURUS_DLOCK_OK);

    memset(long_buf, 'a', sizeof(long_buf) - 1U);
    long_buf[sizeof(long_buf) - 1U] = '\0';

    /* Reject bad inputs. */
    ASSERT_EQ_INT(isurus_dlock_try_acquire(NULL, "k", "o", 100, 0, &lease), ISURUS_DLOCK_ERR);
    ASSERT_EQ_INT(isurus_dlock_try_acquire(&mgr, NULL, "o", 100, 0, &lease), ISURUS_DLOCK_ERR);
    ASSERT_EQ_INT(isurus_dlock_try_acquire(&mgr, "", "o", 100, 0, &lease), ISURUS_DLOCK_ERR);
    ASSERT_EQ_INT(isurus_dlock_try_acquire(&mgr, "k", "", 100, 0, &lease), ISURUS_DLOCK_ERR);
    ASSERT_EQ_INT(isurus_dlock_try_acquire(&mgr, long_buf, "o", 100, 0, &lease), ISURUS_DLOCK_ERR);
    ASSERT_EQ_INT(isurus_dlock_try_acquire(&mgr, "k", long_buf, 100, 0, &lease), ISURUS_DLOCK_ERR);
    ASSERT_EQ_INT(isurus_dlock_try_acquire(&mgr, "k", "o", 0, 0, &lease), ISURUS_DLOCK_ERR);
    ASSERT_EQ_INT(isurus_dlock_try_acquire(&mgr, "k", "o", -5, 0, &lease), ISURUS_DLOCK_ERR);
    ASSERT_EQ_INT(isurus_dlock_renew(&mgr, "k", "o", 0, 100, 0), ISURUS_DLOCK_ERR);
    ASSERT_EQ_INT(isurus_dlock_release(&mgr, "k", "o", 0, 0), ISURUS_DLOCK_ERR);

    /* Respect max_keys. */
    ASSERT_EQ_INT(isurus_dlock_try_acquire(&mgr, "k1", "o1", 100, 0, &lease), ISURUS_DLOCK_OK);
    ASSERT_EQ_INT(isurus_dlock_try_acquire(&mgr, "k2", "o1", 100, 0, &lease), ISURUS_DLOCK_OK);
    ASSERT_EQ_INT(isurus_dlock_try_acquire(&mgr, "k3", "o1", 100, 0, &lease), ISURUS_DLOCK_FULL);

    /* Saturating addition avoids signed overflow UB. */
    ASSERT_EQ_INT(isurus_dlock_try_acquire(&mgr, "k1", "o2", 5000, INT64_MAX - 10, &lease),
                  ISURUS_DLOCK_OK);
    ASSERT_EQ_INT(lease.expires_at_ms, INT64_MAX);

    isurus_dlock_mgr_destroy(&mgr);
    return 0;
}

/* --- 8-Thread Concurrent Lock Stress Test --- */

#define STRESS_THREADS 8
#define STRESS_ACQUIRES_PER_THREAD 200

typedef struct {
    isurus_dlock_mgr_t* mgr;
    volatile int        in_cs;
    volatile int        violations;
    uint64_t            last_token;
    uint64_t            total_grants;
    int                 failed;
} stress_ctx_t;

typedef struct {
    stress_ctx_t* ctx;
    int           tid;
} worker_arg_t;

static void* stress_worker(void* arg) {
    worker_arg_t* wa = (worker_arg_t*)arg;
    stress_ctx_t* ctx = wa->ctx;
    char owner[32];
    int done = 0;

    snprintf(owner, sizeof(owner), "thr-%d", wa->tid);

    while (done < STRESS_ACQUIRES_PER_THREAD) {
        isurus_dlock_lease_t lease;
        int64_t now = isurus_dlock_mono_ms();
        isurus_dlock_status_t st = isurus_dlock_try_acquire(
            ctx->mgr, "stress/shared", owner, 60000, now, &lease);
        if (st == ISURUS_DLOCK_OK) {
            /* Mutual exclusion + strict token monotonicity while inside CS. */
            if (ctx->in_cs != 0) {
                ctx->violations++;
            }
            ctx->in_cs = 1;
            if (lease.fencing_token <= ctx->last_token) {
                ctx->violations++;
            }
            ctx->last_token = lease.fencing_token;
            ctx->total_grants++;
            ctx->in_cs = 0;

            st = isurus_dlock_release(
                ctx->mgr, "stress/shared", owner, lease.fencing_token, now);
            if (st != ISURUS_DLOCK_OK) {
                ctx->failed = 1;
                return NULL;
            }
            done++;
        } else if (st != ISURUS_DLOCK_HELD) {
            ctx->failed = 1;
            return NULL;
        }
    }
    return NULL;
}

static int test_concurrent_8_threads(void) {
    isurus_dlock_mgr_t mgr;
    stress_ctx_t ctx;
    worker_arg_t args[STRESS_THREADS];
    pthread_t threads[STRESS_THREADS];
    isurus_dlock_stats_t st;
    int i;

    ASSERT_EQ_INT(isurus_dlock_mgr_init(&mgr, NULL), ISURUS_DLOCK_OK);
    memset(&ctx, 0, sizeof(ctx));
    ctx.mgr = &mgr;

    for (i = 0; i < STRESS_THREADS; i++) {
        args[i].ctx = &ctx;
        args[i].tid = i;
        ASSERT_EQ_INT(pthread_create(&threads[i], NULL, stress_worker, &args[i]), 0);
    }
    for (i = 0; i < STRESS_THREADS; i++) {
        ASSERT_EQ_INT(pthread_join(threads[i], NULL), 0);
    }

    ASSERT_EQ_INT(ctx.failed, 0);
    ASSERT_EQ_INT(ctx.violations, 0);
    ASSERT_EQ_U64(ctx.total_grants,
                  (uint64_t)(STRESS_THREADS * STRESS_ACQUIRES_PER_THREAD));
    ASSERT_EQ_U64(ctx.last_token,
                  (uint64_t)(STRESS_THREADS * STRESS_ACQUIRES_PER_THREAD));

    ASSERT_EQ_INT(isurus_dlock_get_stats(&mgr, isurus_dlock_mono_ms(), &st),
                  ISURUS_DLOCK_OK);
    ASSERT_EQ_U64(st.active_leases, 0ULL);
    ASSERT_EQ_U64(st.acquires, ctx.total_grants);
    ASSERT_EQ_U64(st.releases, ctx.total_grants);

    isurus_dlock_mgr_destroy(&mgr);
    return 0;
}

int main(void) {
    if (test_acquire_contention_release() != 0) return 1;
    if (test_ttl_expiry_takeover_and_monotonicity() != 0) return 1;
    if (test_fencing_guard_split_brain() != 0) return 1;
    if (test_validation_and_limits() != 0) return 1;
    if (test_concurrent_8_threads() != 0) return 1;
    printf("PASS: test_dlock_lease (all 5 suites, 8-thread stress OK)\n");
    return 0;
}
