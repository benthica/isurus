#include "isurus_jobs.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

static int g_passed = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    fn(); \
    g_passed++; \
    printf("PASS %s\n", #fn); \
} while (0)

static int64_t utc_epoch(int64_t y, int m, int d, int hh, int mm, int ss) {
    int64_t days = isurus_cron_days_from_civil(y, (unsigned)m, (unsigned)d);
    return days * 86400LL + (int64_t)hh * 3600LL + (int64_t)mm * 60LL + (int64_t)ss;
}

static void test_priority_and_fifo(void) {
    isurus_jobq_t q;
    isurus_jobq_config_t cfg = isurus_jobq_default_config();
    uint64_t id_low = 0, id_hi1 = 0, id_mid = 0, id_hi2 = 0;
    isurus_job_lease_t lease;

    CHECK(isurus_jobq_init(&q, &cfg) == ISURUS_JOB_OK);

    CHECK(isurus_jobq_enqueue(&q, 1, NULL, "low", 3, 0, 1000, &id_low) == ISURUS_JOB_OK);
    CHECK(isurus_jobq_enqueue(&q, 10, NULL, "hi1", 3, 0, 1000, &id_hi1) == ISURUS_JOB_OK);
    CHECK(isurus_jobq_enqueue(&q, 5, NULL, "mid", 3, 0, 1000, &id_mid) == ISURUS_JOB_OK);
    CHECK(isurus_jobq_enqueue(&q, 10, NULL, "hi2", 3, 0, 1000, &id_hi2) == ISURUS_JOB_OK);

    /* Not yet available before 1000 ms. */
    CHECK(isurus_jobq_dequeue(&q, 999, 500, &lease) == ISURUS_JOB_EMPTY);

    /* Order: hi1, hi2 (FIFO tie-break), mid, low. */
    CHECK(isurus_jobq_dequeue(&q, 1000, 500, &lease) == ISURUS_JOB_OK);
    CHECK(lease.id == id_hi1 && lease.payload_len == 3 && memcmp(lease.payload, "hi1", 3) == 0);
    CHECK(isurus_jobq_ack(&q, lease.id, lease.lease_id) == ISURUS_JOB_OK);
    isurus_job_lease_free(&lease);

    CHECK(isurus_jobq_dequeue(&q, 1000, 500, &lease) == ISURUS_JOB_OK);
    CHECK(lease.id == id_hi2 && memcmp(lease.payload, "hi2", 3) == 0);
    CHECK(isurus_jobq_ack(&q, lease.id, lease.lease_id) == ISURUS_JOB_OK);
    isurus_job_lease_free(&lease);

    CHECK(isurus_jobq_dequeue(&q, 1000, 500, &lease) == ISURUS_JOB_OK);
    CHECK(lease.id == id_mid && memcmp(lease.payload, "mid", 3) == 0);
    CHECK(isurus_jobq_ack(&q, lease.id, lease.lease_id) == ISURUS_JOB_OK);
    isurus_job_lease_free(&lease);

    CHECK(isurus_jobq_dequeue(&q, 1000, 500, &lease) == ISURUS_JOB_OK);
    CHECK(lease.id == id_low && memcmp(lease.payload, "low", 3) == 0);
    CHECK(isurus_jobq_ack(&q, lease.id, lease.lease_id) == ISURUS_JOB_OK);
    isurus_job_lease_free(&lease);

    CHECK(isurus_jobq_dequeue(&q, 1000, 500, &lease) == ISURUS_JOB_EMPTY);
    isurus_jobq_destroy(&q);
}

static void test_idempotency_dedup(void) {
    isurus_jobq_t q;
    isurus_jobq_config_t cfg = isurus_jobq_default_config();
    isurus_jobq_stats_t st;
    uint64_t id1 = 0, id2 = 0;
    isurus_job_lease_t lease;

    cfg.dedup_completed = true;
    CHECK(isurus_jobq_init(&q, &cfg) == ISURUS_JOB_OK);

    CHECK(isurus_jobq_enqueue(&q, 0, "order-42", "a", 1, 1, 0, &id1) == ISURUS_JOB_OK);
    /* Duplicate while pending. */
    CHECK(isurus_jobq_enqueue(&q, 5, "order-42", "b", 1, 1, 0, &id2) == ISURUS_JOB_DUP);

    CHECK(isurus_jobq_dequeue(&q, 0, 1000, &lease) == ISURUS_JOB_OK);
    /* Duplicate while leased. */
    CHECK(isurus_jobq_enqueue(&q, 5, "order-42", "c", 1, 1, 0, &id2) == ISURUS_JOB_DUP);

    CHECK(isurus_jobq_ack(&q, lease.id, lease.lease_id) == ISURUS_JOB_OK);
    isurus_job_lease_free(&lease);

    /* Duplicate after completion (dedup_completed = true). */
    CHECK(isurus_jobq_enqueue(&q, 5, "order-42", "d", 1, 1, 0, &id2) == ISURUS_JOB_DUP);

    /* Different key succeeds. */
    CHECK(isurus_jobq_enqueue(&q, 5, "order-43", "e", 1, 1, 0, &id2) == ISURUS_JOB_OK);
    CHECK(id2 != id1);

    isurus_jobq_stats(&q, &st);
    CHECK(st.enqueued == 2);
    CHECK(st.deduped == 3);
    CHECK(st.completed == 1);
    isurus_jobq_destroy(&q);
}

static void test_lease_extend_and_expiration(void) {
    isurus_jobq_t q;
    isurus_jobq_config_t cfg = isurus_jobq_default_config();
    uint64_t jid = 0, old_lease = 0;
    int64_t new_exp = 0;
    isurus_job_lease_t lease;

    CHECK(isurus_jobq_init(&q, &cfg) == ISURUS_JOB_OK);
    CHECK(isurus_jobq_enqueue(&q, 0, "lease-key", "work", 4, 3, 0, &jid) == ISURUS_JOB_OK);

    CHECK(isurus_jobq_dequeue(&q, 1000, 500, &lease) == ISURUS_JOB_OK);
    CHECK(lease.lease_expires_at_ms == 1500);
    old_lease = lease.lease_id;
    isurus_job_lease_free(&lease);

    /* Extend by 700 ms -> expires at 2200. */
    CHECK(isurus_jobq_extend_lease(&q, jid, old_lease, 1200, 700, &new_exp) == ISURUS_JOB_OK);
    CHECK(new_exp == 2200);

    /* Wrong lease token rejected. */
    CHECK(isurus_jobq_ack(&q, jid, old_lease + 99) == ISURUS_JOB_BAD_LEASE);

    /* Not expired at 2199. */
    CHECK(isurus_jobq_requeue_expired_leases(&q, 2199) == 0);
    /* Expired at 2200 -> requeued. */
    CHECK(isurus_jobq_requeue_expired_leases(&q, 2200) == 1);

    /* Stale ack fails now that job is pending again. */
    CHECK(isurus_jobq_ack(&q, jid, old_lease) == ISURUS_JOB_BAD_STATE);

    /* Re-dequeue gets new lease_id and incremented attempt. */
    CHECK(isurus_jobq_dequeue(&q, 2200, 500, &lease) == ISURUS_JOB_OK);
    CHECK(lease.id == jid);
    CHECK(lease.lease_id != old_lease);
    CHECK(lease.attempts == 2);
    CHECK(isurus_jobq_ack(&q, lease.id, lease.lease_id) == ISURUS_JOB_OK);
    isurus_job_lease_free(&lease);

    isurus_jobq_destroy(&q);
}

static void test_backoff_dlq_and_requeue(void) {
    isurus_jobq_t q;
    isurus_jobq_config_t cfg = isurus_jobq_default_config();
    uint64_t jid = 0;
    uint64_t dlq_ids[4];
    int64_t b1 = 0, b2 = 0, b3 = 0;
    int64_t now = 10000;
    isurus_job_lease_t lease;
    isurus_jobq_stats_t st;

    /* Verify determinism of backoff helper with same seed. */
    {
        uint64_t s1 = 0x123456789ABCDEF0ULL;
        uint64_t s2 = 0x123456789ABCDEF0ULL;
        int64_t x1 = isurus_job_backoff_ms(100, 500, 1, &s1);
        int64_t x2 = isurus_job_backoff_ms(100, 500, 1, &s2);
        int64_t y1 = isurus_job_backoff_ms(100, 500, 10, &s1);
        CHECK(x1 == x2 && x1 >= 0 && x1 <= 100);
        CHECK(y1 >= 0 && y1 <= 500);
    }

    cfg.base_backoff_ms = 200;
    cfg.max_backoff_ms = 500;
    cfg.default_max_attempts = 3;
    cfg.jitter_seed = 42ULL;
    CHECK(isurus_jobq_init(&q, &cfg) == ISURUS_JOB_OK);

    CHECK(isurus_jobq_enqueue(&q, 1, "flaky", "payload", 7, 3, now, &jid) == ISURUS_JOB_OK);

    /* Attempt 1 -> nack with capped backoff in [0, 200]. */
    CHECK(isurus_jobq_dequeue(&q, now, 1000, &lease) == ISURUS_JOB_OK);
    CHECK(lease.attempts == 1);
    CHECK(isurus_jobq_nack(&q, lease.id, lease.lease_id, now, &b1) == ISURUS_JOB_OK);
    isurus_job_lease_free(&lease);
    CHECK(b1 >= 0 && b1 <= 200);
    if (b1 > 0) {
        CHECK(isurus_jobq_dequeue(&q, now + b1 - 1, 1000, &lease) == ISURUS_JOB_EMPTY);
    }

    /* Attempt 2 -> nack with backoff in [0, 400]. */
    now += b1;
    CHECK(isurus_jobq_dequeue(&q, now, 1000, &lease) == ISURUS_JOB_OK);
    CHECK(lease.attempts == 2);
    CHECK(isurus_jobq_nack(&q, lease.id, lease.lease_id, now, &b2) == ISURUS_JOB_OK);
    isurus_job_lease_free(&lease);
    CHECK(b2 >= 0 && b2 <= 400);

    /* Attempt 3 -> nack hits max_attempts -> DLQ. */
    now += b2;
    CHECK(isurus_jobq_dequeue(&q, now, 1000, &lease) == ISURUS_JOB_OK);
    CHECK(lease.attempts == 3);
    CHECK(isurus_jobq_nack(&q, lease.id, lease.lease_id, now, &b3) == ISURUS_JOB_DLQ);
    isurus_job_lease_free(&lease);
    CHECK(b3 == 0);

    CHECK(isurus_jobq_dlq_count(&q) == 1);
    CHECK(isurus_jobq_dlq_list(&q, dlq_ids, 4) == 1);
    CHECK(dlq_ids[0] == jid);
    CHECK(isurus_jobq_dequeue(&q, now + 10000, 1000, &lease) == ISURUS_JOB_EMPTY);

    /* Requeue from DLQ resets attempts and makes job pending immediately. */
    CHECK(isurus_jobq_dlq_requeue(&q, jid, now + 1000) == ISURUS_JOB_OK);
    CHECK(isurus_jobq_dlq_count(&q) == 0);
    CHECK(isurus_jobq_dlq_requeue(&q, jid, now + 1000) == ISURUS_JOB_BAD_STATE);

    CHECK(isurus_jobq_dequeue(&q, now + 1000, 1000, &lease) == ISURUS_JOB_OK);
    CHECK(lease.id == jid && lease.attempts == 1);
    CHECK(isurus_jobq_ack(&q, lease.id, lease.lease_id) == ISURUS_JOB_OK);
    isurus_job_lease_free(&lease);

    isurus_jobq_stats(&q, &st);
    CHECK(st.nacked == 3);
    CHECK(st.dlq_moved == 1);
    CHECK(st.dlq_requeued == 1);
    CHECK(st.completed == 1);
    isurus_jobq_destroy(&q);
}

/* --- Multi-threaded Producer/Consumer Test --- */

#define MT_PRODUCERS 4
#define MT_CONSUMERS 4
#define MT_PER_PROD  200
#define MT_TOTAL     (MT_PRODUCERS * MT_PER_PROD)

typedef struct {
    isurus_jobq_t* q;
    int prod_id;
} mt_prod_arg_t;

typedef struct {
    isurus_jobq_t* q;
    uint64_t consumed;
    uint64_t sum;
} mt_cons_arg_t;

static void* mt_producer(void* arg) {
    mt_prod_arg_t* p = (mt_prod_arg_t*)arg;
    int i;
    for (i = 0; i < MT_PER_PROD; i++) {
        uint64_t val = (uint64_t)(p->prod_id * MT_PER_PROD + i + 1);
        char key[64];
        snprintf(key, sizeof(key), "job-%" PRIu64, val);
        CHECK(isurus_jobq_enqueue(
                  p->q, (int32_t)(i % 5), key, &val, sizeof(val), 2, 0, NULL) == ISURUS_JOB_OK);
    }
    return NULL;
}

static void* mt_consumer(void* arg) {
    mt_cons_arg_t* c = (mt_cons_arg_t*)arg;
    isurus_job_lease_t lease;
    for (;;) {
        isurus_job_status_t st = isurus_jobq_dequeue_wait(c->q, 5000, 50, &lease);
        if (st == ISURUS_JOB_OK) {
            uint64_t val = 0;
            CHECK(lease.payload_len == sizeof(val));
            memcpy(&val, lease.payload, sizeof(val));
            c->consumed++;
            c->sum += val;
            CHECK(isurus_jobq_ack(c->q, lease.id, lease.lease_id) == ISURUS_JOB_OK);
            isurus_job_lease_free(&lease);
        } else if (st == ISURUS_JOB_SHUTDOWN) {
            break;
        } else if (st == ISURUS_JOB_EMPTY) {
            continue;
        } else {
            CHECK(0);
        }
    }
    return NULL;
}

static void test_multithreaded_prod_cons(void) {
    isurus_jobq_t q;
    isurus_jobq_config_t cfg = isurus_jobq_default_config();
    mt_prod_arg_t pargs[MT_PRODUCERS];
    mt_cons_arg_t cargs[MT_CONSUMERS];
    pthread_t prods[MT_PRODUCERS];
    pthread_t cons[MT_CONSUMERS];
    isurus_jobq_stats_t st;
    uint64_t total_consumed = 0;
    uint64_t total_sum = 0;
    uint64_t expected_sum = (uint64_t)MT_TOTAL * (uint64_t)(MT_TOTAL + 1) / 2ULL;
    int i;

    CHECK(isurus_jobq_init(&q, &cfg) == ISURUS_JOB_OK);

    for (i = 0; i < MT_CONSUMERS; i++) {
        cargs[i].q = &q;
        cargs[i].consumed = 0;
        cargs[i].sum = 0;
        CHECK(pthread_create(&cons[i], NULL, mt_consumer, &cargs[i]) == 0);
    }
    for (i = 0; i < MT_PRODUCERS; i++) {
        pargs[i].q = &q;
        pargs[i].prod_id = i;
        CHECK(pthread_create(&prods[i], NULL, mt_producer, &pargs[i]) == 0);
    }
    for (i = 0; i < MT_PRODUCERS; i++) {
        CHECK(pthread_join(prods[i], NULL) == 0);
    }

    /* Wait until all jobs are completed. */
    for (;;) {
        isurus_jobq_stats(&q, &st);
        if (st.completed == MT_TOTAL && st.pending == 0 && st.leased == 0) break;
        {
            struct timespec ts = { 0, 2000000L };
            nanosleep(&ts, NULL);
        }
    }
    isurus_jobq_shutdown(&q);
    for (i = 0; i < MT_CONSUMERS; i++) {
        CHECK(pthread_join(cons[i], NULL) == 0);
        total_consumed += cargs[i].consumed;
        total_sum += cargs[i].sum;
    }

    CHECK(total_consumed == MT_TOTAL);
    CHECK(total_sum == expected_sum);
    isurus_jobq_destroy(&q);
}

/* --- Cron Scheduler Tests --- */

static void test_cron_hourly_and_step(void) {
    isurus_cron_t c;
    int64_t next = 0;

    CHECK(isurus_cron_parse("0 * * * *", &c) == 0);
    CHECK(isurus_cron_next_utc(&c, utc_epoch(2026, 5, 10, 14, 0, 0), &next) == 0);
    CHECK(next == utc_epoch(2026, 5, 10, 15, 0, 0));

    CHECK(isurus_cron_next_utc(&c, utc_epoch(2026, 5, 10, 14, 30, 59), &next) == 0);
    CHECK(next == utc_epoch(2026, 5, 10, 15, 0, 0));

    /* Step + range + comma list. */
    CHECK(isurus_cron_parse("*/15 8-10/2 * * *", &c) == 0);
    CHECK(isurus_cron_next_utc(&c, utc_epoch(2026, 5, 10, 8, 15, 0), &next) == 0);
    CHECK(next == utc_epoch(2026, 5, 10, 8, 30, 0));
    CHECK(isurus_cron_next_utc(&c, utc_epoch(2026, 5, 10, 8, 59, 0), &next) == 0);
    CHECK(next == utc_epoch(2026, 5, 10, 10, 0, 0));
}

static void test_cron_weekday(void) {
    isurus_cron_t c;
    int64_t next = 0;

    /* 2026-12-25 is Friday; next weekday 09:30 is Monday 2026-12-28. */
    CHECK(isurus_cron_parse("30 9 * * 1-5", &c) == 0);
    CHECK(isurus_cron_next_utc(&c, utc_epoch(2026, 12, 25, 10, 0, 0), &next) == 0);
    CHECK(next == utc_epoch(2026, 12, 28, 9, 30, 0));

    /* dow = 7 means Sunday (2026-12-27). */
    CHECK(isurus_cron_parse("0 12 * * 7", &c) == 0);
    CHECK(isurus_cron_next_utc(&c, utc_epoch(2026, 12, 25, 12, 0, 0), &next) == 0);
    CHECK(next == utc_epoch(2026, 12, 27, 12, 0, 0));
}

static void test_cron_feb29_leap_year(void) {
    isurus_cron_t c;
    int64_t next = 0;

    CHECK(isurus_cron_parse("0 0 29 2 *", &c) == 0);
    /* From 2024-02-28 -> 2024-02-29 (leap year). */
    CHECK(isurus_cron_next_utc(&c, utc_epoch(2024, 2, 28, 23, 59, 0), &next) == 0);
    CHECK(next == utc_epoch(2024, 2, 29, 0, 0, 0));

    /* From 2024-02-29 -> 2028-02-29 (skips 2025, 2026, 2027). */
    CHECK(isurus_cron_next_utc(&c, utc_epoch(2024, 2, 29, 0, 0, 0), &next) == 0);
    CHECK(next == utc_epoch(2028, 2, 29, 0, 0, 0));

    /* Century non-leap year: 2096-02-29 -> 2104-02-29 (skips 2100!). */
    CHECK(isurus_cron_next_utc(&c, utc_epoch(2096, 2, 29, 0, 0, 0), &next) == 0);
    CHECK(next == utc_epoch(2104, 2, 29, 0, 0, 0));
}

static void test_cron_invalid_expressions(void) {
    static const char* bad[] = {
        "",
        "   ",
        "* * * *",
        "* * * * * *",
        "60 * * * *",
        "* 24 * * *",
        "* * 0 * *",
        "* * 32 * *",
        "* * * 0 *",
        "* * * 13 *",
        "* * * * 8",
        "*/0 * * * *",
        "10-5 * * * *",
        "1, * * * *",
        ",1 * * * *",
        "1,,2 * * * *",
        "*-5 * * * *",
        "abc * * * *"
    };
    isurus_cron_t c;
    size_t i;
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        CHECK(isurus_cron_parse(bad[i], &c) != 0);
    }
}

int main(void) {
    RUN_TEST(test_priority_and_fifo);
    RUN_TEST(test_idempotency_dedup);
    RUN_TEST(test_lease_extend_and_expiration);
    RUN_TEST(test_backoff_dlq_and_requeue);
    RUN_TEST(test_multithreaded_prod_cons);
    RUN_TEST(test_cron_hourly_and_step);
    RUN_TEST(test_cron_weekday);
    RUN_TEST(test_cron_feb29_leap_year);
    RUN_TEST(test_cron_invalid_expressions);
    printf("ALL %d TESTS PASSED\n", g_passed);
    return 0;
}
