/*
 * test_saga_outbox.c — Unit tests for runtime/isurus_saga_outbox.h
 * (Saga Workflow Orchestrator & Transactional Outbox Engine).
 *
 * Also verifies clean co-inclusion with runtime/isurus_rt.h under strict C99.
 */

#include "isurus_rt.h"
#include "isurus_saga_outbox.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

/* ── Saga Test Fixtures ────────────────────────────────────────────────────── */

typedef struct {
    int log[16];
    int log_len;
    int fail_step;       /* -1 = none */
    int fail_comp_step;  /* -1 = none */
} saga_trace_t;

static void trace_push(saga_trace_t *t, int code) {
    CHECK(t->log_len < 16);
    t->log[t->log_len++] = code;
}

static int saga_action_impl(saga_trace_t *t, int idx) {
    trace_push(t, idx + 1); /* positive = forward action */
    if (t->fail_step == idx) {
        return -10 - idx;
    }
    return 0;
}

static int saga_comp_impl(saga_trace_t *t, int idx) {
    trace_push(t, -(idx + 1)); /* negative = compensation */
    if (t->fail_comp_step == idx) {
        return -100 - idx;
    }
    return 0;
}

static int act0(void *ctx) { return saga_action_impl((saga_trace_t *)ctx, 0); }
static int act1(void *ctx) { return saga_action_impl((saga_trace_t *)ctx, 1); }
static int act2(void *ctx) { return saga_action_impl((saga_trace_t *)ctx, 2); }
static int act3(void *ctx) { return saga_action_impl((saga_trace_t *)ctx, 3); }

static int cmp0(void *ctx) { return saga_comp_impl((saga_trace_t *)ctx, 0); }
static int cmp1(void *ctx) { return saga_comp_impl((saga_trace_t *)ctx, 1); }
static int cmp2(void *ctx) { return saga_comp_impl((saga_trace_t *)ctx, 2); }
static int cmp3(void *ctx) { return saga_comp_impl((saga_trace_t *)ctx, 3); }

static void test_rt_co_inclusion(void) {
    isurus_saga_t saga;
    isurus_outbox_t ob;
    isurus_outbox_config_t cfg = isurus_outbox_default_config(4);

    isurus_saga_init(&saga);
    CHECK(isurus_outbox_init(&ob, &cfg) == ISURUS_OUTBOX_OK);
    CHECK(strcmp(isurus_saga_outcome_str(saga.outcome), "PENDING") == 0);
    CHECK(strcmp(isurus_outbox_state_str(ISURUS_OUTBOX_STATE_PENDING), "PENDING") == 0);
    /* Touch a symbol from isurus_rt.h to confirm both coexist cleanly. */
    CHECK(isurus_str_len("ok") == 2);
    isurus_outbox_destroy(&ob);
}

static void test_saga_full_success(void) {
    isurus_saga_t saga;
    saga_trace_t tr;
    isurus_saga_outcome_t out;

    memset(&tr, 0, sizeof(tr));
    tr.fail_step = -1;
    tr.fail_comp_step = -1;

    isurus_saga_init(&saga);
    CHECK(isurus_saga_add_step(&saga, "reserve_inventory", act0, cmp0) == ISURUS_SAGA_OK);
    CHECK(isurus_saga_add_step(&saga, "charge_card", act1, cmp1) == ISURUS_SAGA_OK);
    CHECK(isurus_saga_add_step(&saga, "create_shipment", act2, cmp2) == ISURUS_SAGA_OK);
    CHECK(isurus_saga_add_step(&saga, "notify_user", act3, NULL) == ISURUS_SAGA_OK);

    out = isurus_saga_execute(&saga, &tr);
    CHECK(out == ISURUS_SAGA_OUTCOME_SUCCEEDED);
    CHECK(saga.completed_count == 4);
    CHECK(saga.compensated_count == 0);
    CHECK(saga.compensation_failed_count == 0);
    CHECK(tr.log_len == 4);
    CHECK(tr.log[0] == 1 && tr.log[1] == 2 && tr.log[2] == 3 && tr.log[3] == 4);
    CHECK(isurus_saga_step_status(&saga, 0) == ISURUS_SAGA_STEP_COMPLETED);
    CHECK(isurus_saga_step_status(&saga, 1) == ISURUS_SAGA_STEP_COMPLETED);
    CHECK(isurus_saga_step_status(&saga, 2) == ISURUS_SAGA_STEP_COMPLETED);
    CHECK(isurus_saga_step_status(&saga, 3) == ISURUS_SAGA_STEP_COMPLETED);

    /* Adding steps or re-executing without reset is safe/guarded. */
    CHECK(isurus_saga_add_step(&saga, "extra", act0, cmp0) == ISURUS_SAGA_ERR_ALREADY_EXECUTED);
    CHECK(isurus_saga_execute(&saga, &tr) == ISURUS_SAGA_OUTCOME_SUCCEEDED);
    CHECK(tr.log_len == 4);
}

static void test_saga_mid_failure_reverse_compensation(void) {
    isurus_saga_t saga;
    saga_trace_t tr;
    isurus_saga_outcome_t out;

    memset(&tr, 0, sizeof(tr));
    tr.fail_step = 2; /* step 2 fails after 0 and 1 succeed */
    tr.fail_comp_step = -1;

    isurus_saga_init(&saga);
    CHECK(isurus_saga_add_step(&saga, "step0", act0, cmp0) == ISURUS_SAGA_OK);
    CHECK(isurus_saga_add_step(&saga, "step1", act1, cmp1) == ISURUS_SAGA_OK);
    CHECK(isurus_saga_add_step(&saga, "step2", act2, cmp2) == ISURUS_SAGA_OK);
    CHECK(isurus_saga_add_step(&saga, "step3", act3, cmp3) == ISURUS_SAGA_OK);

    out = isurus_saga_execute(&saga, &tr);
    CHECK(out == ISURUS_SAGA_OUTCOME_ROLLED_BACK);
    CHECK(saga.failed_step_index == 2);
    CHECK(saga.completed_count == 2);
    CHECK(saga.compensated_count == 2);
    CHECK(saga.compensation_failed_count == 0);

    /* Forward 0, 1, 2(fail), then reverse compensate 1, 0. Step 3 never runs. */
    CHECK(tr.log_len == 5);
    CHECK(tr.log[0] == 1);
    CHECK(tr.log[1] == 2);
    CHECK(tr.log[2] == 3);
    CHECK(tr.log[3] == -2);
    CHECK(tr.log[4] == -1);

    CHECK(isurus_saga_step_status(&saga, 0) == ISURUS_SAGA_STEP_COMPENSATED);
    CHECK(isurus_saga_step_status(&saga, 1) == ISURUS_SAGA_STEP_COMPENSATED);
    CHECK(isurus_saga_step_status(&saga, 2) == ISURUS_SAGA_STEP_FAILED);
    CHECK(isurus_saga_step_status(&saga, 3) == ISURUS_SAGA_STEP_PENDING);
    CHECK(saga.steps[2].action_rc == -12);
}

static void test_saga_compensation_failure_tracking(void) {
    isurus_saga_t saga;
    saga_trace_t tr;
    isurus_saga_outcome_t out;

    memset(&tr, 0, sizeof(tr));
    tr.fail_step = 3;       /* step 3 fails after 0, 1, 2 succeed */
    tr.fail_comp_step = 1;  /* compensation for step 1 fails */

    isurus_saga_init(&saga);
    CHECK(isurus_saga_add_step(&saga, "s0", act0, cmp0) == ISURUS_SAGA_OK);
    CHECK(isurus_saga_add_step(&saga, "s1", act1, cmp1) == ISURUS_SAGA_OK);
    CHECK(isurus_saga_add_step(&saga, "s2", act2, cmp2) == ISURUS_SAGA_OK);
    CHECK(isurus_saga_add_step(&saga, "s3", act3, cmp3) == ISURUS_SAGA_OK);

    out = isurus_saga_execute(&saga, &tr);
    CHECK(out == ISURUS_SAGA_OUTCOME_PARTIAL_ROLLBACK_ERROR);
    CHECK(saga.failed_step_index == 3);
    CHECK(saga.completed_count == 3);
    CHECK(saga.compensated_count == 2);
    CHECK(saga.compensation_failed_count == 1);

    /* Reverse order 2, 1(fail), 0 — continues compensating remaining steps. */
    CHECK(tr.log_len == 7);
    CHECK(tr.log[0] == 1 && tr.log[1] == 2 && tr.log[2] == 3 && tr.log[3] == 4);
    CHECK(tr.log[4] == -3);
    CHECK(tr.log[5] == -2);
    CHECK(tr.log[6] == -1);

    CHECK(isurus_saga_step_status(&saga, 0) == ISURUS_SAGA_STEP_COMPENSATED);
    CHECK(isurus_saga_step_status(&saga, 1) == ISURUS_SAGA_STEP_COMPENSATION_FAILED);
    CHECK(isurus_saga_step_status(&saga, 2) == ISURUS_SAGA_STEP_COMPENSATED);
    CHECK(isurus_saga_step_status(&saga, 3) == ISURUS_SAGA_STEP_FAILED);
    CHECK(saga.steps[1].compensate_rc == -101);
}

static void test_saga_edge_cases_and_reset(void) {
    isurus_saga_t saga;
    saga_trace_t tr;

    /* Empty saga succeeds. */
    isurus_saga_init(&saga);
    CHECK(isurus_saga_execute(&saga, NULL) == ISURUS_SAGA_OUTCOME_SUCCEEDED);

    /* Invalid args. */
    isurus_saga_init(&saga);
    CHECK(isurus_saga_add_step(&saga, NULL, act0, cmp0) == ISURUS_SAGA_ERR_INVALID_ARG);
    CHECK(isurus_saga_add_step(&saga, "", act0, cmp0) == ISURUS_SAGA_ERR_INVALID_ARG);
    CHECK(isurus_saga_add_step(&saga, "s0", NULL, cmp0) == ISURUS_SAGA_ERR_INVALID_ARG);

    /* Failure on step 0 runs zero compensations. */
    memset(&tr, 0, sizeof(tr));
    tr.fail_step = 0;
    tr.fail_comp_step = -1;
    CHECK(isurus_saga_add_step(&saga, "s0", act0, cmp0) == ISURUS_SAGA_OK);
    CHECK(isurus_saga_add_step(&saga, "s1", act1, NULL) == ISURUS_SAGA_OK);
    CHECK(isurus_saga_execute(&saga, &tr) == ISURUS_SAGA_OUTCOME_ROLLED_BACK);
    CHECK(tr.log_len == 1 && tr.log[0] == 1);
    CHECK(isurus_saga_step_status(&saga, 0) == ISURUS_SAGA_STEP_FAILED);
    CHECK(isurus_saga_step_status(&saga, 1) == ISURUS_SAGA_STEP_PENDING);

    /* Reset and run again with success. */
    isurus_saga_reset(&saga);
    CHECK(saga.outcome == ISURUS_SAGA_OUTCOME_PENDING);
    CHECK(isurus_saga_step_status(&saga, 0) == ISURUS_SAGA_STEP_PENDING);
    memset(&tr, 0, sizeof(tr));
    tr.fail_step = -1;
    CHECK(isurus_saga_execute(&saga, &tr) == ISURUS_SAGA_OUTCOME_SUCCEEDED);
    CHECK(tr.log_len == 2 && tr.log[0] == 1 && tr.log[1] == 2);
}

/* ── Outbox Test Fixtures ──────────────────────────────────────────────────── */

static void test_outbox_idempotency_and_capacity(void) {
    isurus_outbox_t ob;
    isurus_outbox_config_t cfg = isurus_outbox_default_config(2);
    uint64_t id1 = 0, id2 = 0, id_dup = 0;
    isurus_outbox_claim_t claim;

    CHECK(isurus_outbox_init(&ob, &cfg) == ISURUS_OUTBOX_OK);

    CHECK(isurus_outbox_append_event(&ob, "idem-1", "orders.created", "{\"id\":1}", 8, 1000, &id1) == ISURUS_OUTBOX_OK);
    CHECK(id1 == 1);

    /* Duplicate while PENDING returns existing id. */
    CHECK(isurus_outbox_append_event(&ob, "idem-1", "orders.created", "{\"id\":99}", 9, 1005, &id_dup) == ISURUS_OUTBOX_ERR_DUP);
    CHECK(id_dup == id1);

    /* Claim -> duplicate while IN_FLIGHT. */
    CHECK(isurus_outbox_claim_next(&ob, 1000, 5000, &claim) == ISURUS_OUTBOX_OK);
    CHECK(isurus_outbox_append_event(&ob, "idem-1", "orders.created", "x", 1, 1010, &id_dup) == ISURUS_OUTBOX_ERR_DUP);
    CHECK(id_dup == id1);

    /* Publish -> duplicate while PUBLISHED. */
    CHECK(isurus_outbox_mark_published(&ob, claim.id, claim.lease_token) == ISURUS_OUTBOX_OK);
    CHECK(isurus_outbox_append_event(&ob, "idem-1", "orders.created", "y", 1, 1020, &id_dup) == ISURUS_OUTBOX_ERR_DUP);
    CHECK(id_dup == id1);

    /* Second distinct key fills bounded outbox. */
    CHECK(isurus_outbox_append_event(&ob, "idem-2", "orders.paid", "{\"id\":2}", 8, 1020, &id2) == ISURUS_OUTBOX_OK);
    CHECK(id2 == 2);
    CHECK(isurus_outbox_append_event(&ob, "idem-3", "orders.shipped", "{}", 2, 1020, NULL) == ISURUS_OUTBOX_ERR_FULL);

    CHECK(ob.count == 2);
    CHECK(isurus_outbox_count_by_state(&ob, ISURUS_OUTBOX_STATE_PUBLISHED) == 1);
    CHECK(isurus_outbox_count_by_state(&ob, ISURUS_OUTBOX_STATE_PENDING) == 1);
    isurus_outbox_destroy(&ob);
}

static void test_outbox_retry_backoff_and_dlq(void) {
    isurus_outbox_t ob;
    isurus_outbox_config_t cfg = isurus_outbox_default_config(4);
    uint64_t id = 0;
    isurus_outbox_claim_t claim;
    const isurus_outbox_event_t *ev;

    cfg.default_max_attempts = 4;
    cfg.base_backoff_ms = 100;
    cfg.max_backoff_ms = 250;
    cfg.default_lease_ms = 1000;
    CHECK(isurus_outbox_init(&ob, &cfg) == ISURUS_OUTBOX_OK);

    CHECK(isurus_outbox_append_event(&ob, "retry-1", "payments", "amt=50", 6, 1000, &id) == ISURUS_OUTBOX_OK);

    /* Attempt 1 at t=1000 fails -> delay 100ms (next=1100). */
    CHECK(isurus_outbox_claim_next(&ob, 1000, 1000, &claim) == ISURUS_OUTBOX_OK);
    CHECK(claim.attempts == 1);
    CHECK(strcmp(claim.topic, "payments") == 0);
    CHECK(claim.payload_len == 6 && memcmp(claim.payload, "amt=50", 6) == 0);
    CHECK(isurus_outbox_mark_failed(&ob, claim.id, claim.lease_token, 1000, "timeout 1") == ISURUS_OUTBOX_OK);
    ev = isurus_outbox_get_event(&ob, id);
    CHECK(ev->state == ISURUS_OUTBOX_STATE_RETRY_WAIT);
    CHECK(ev->next_attempt_at_ms == 1100);
    CHECK(isurus_outbox_claim_next(&ob, 1099, 1000, &claim) == ISURUS_OUTBOX_EMPTY);

    /* Attempt 2 at t=1100 fails -> delay 200ms (next=1300). */
    CHECK(isurus_outbox_claim_next(&ob, 1100, 1000, &claim) == ISURUS_OUTBOX_OK);
    CHECK(claim.attempts == 2);
    CHECK(isurus_outbox_mark_failed(&ob, claim.id, claim.lease_token, 1100, "timeout 2") == ISURUS_OUTBOX_OK);
    ev = isurus_outbox_get_event(&ob, id);
    CHECK(ev->state == ISURUS_OUTBOX_STATE_RETRY_WAIT);
    CHECK(ev->next_attempt_at_ms == 1300);
    CHECK(isurus_outbox_claim_next(&ob, 1299, 1000, &claim) == ISURUS_OUTBOX_EMPTY);

    /* Attempt 3 at t=1300 fails -> capped at 250ms (next=1550). */
    CHECK(isurus_outbox_claim_next(&ob, 1300, 1000, &claim) == ISURUS_OUTBOX_OK);
    CHECK(claim.attempts == 3);
    CHECK(isurus_outbox_mark_failed(&ob, claim.id, claim.lease_token, 1300, "timeout 3") == ISURUS_OUTBOX_OK);
    ev = isurus_outbox_get_event(&ob, id);
    CHECK(ev->state == ISURUS_OUTBOX_STATE_RETRY_WAIT);
    CHECK(ev->next_attempt_at_ms == 1550);

    /* Attempt 4 at t=1550 fails -> DEAD_LETTER. */
    CHECK(isurus_outbox_claim_next(&ob, 1550, 1000, &claim) == ISURUS_OUTBOX_OK);
    CHECK(claim.attempts == 4);
    CHECK(isurus_outbox_mark_failed(&ob, claim.id, claim.lease_token, 1550, "permanent error") == ISURUS_OUTBOX_DLQ);
    ev = isurus_outbox_get_event(&ob, id);
    CHECK(ev->state == ISURUS_OUTBOX_STATE_DEAD_LETTER);
    CHECK(strcmp(ev->last_error, "permanent error") == 0);
    CHECK(isurus_outbox_claim_next(&ob, 99999, 1000, &claim) == ISURUS_OUTBOX_EMPTY);

    isurus_outbox_destroy(&ob);
}

static void test_outbox_crashed_relay_lease_recovery(void) {
    isurus_outbox_t ob;
    isurus_outbox_config_t cfg = isurus_outbox_default_config(4);
    uint64_t id1 = 0, id2 = 0;
    isurus_outbox_claim_t c1, c2, c_stale;
    const isurus_outbox_event_t *ev;

    cfg.default_max_attempts = 2;
    cfg.default_lease_ms = 500;
    CHECK(isurus_outbox_init(&ob, &cfg) == ISURUS_OUTBOX_OK);

    CHECK(isurus_outbox_append_event(&ob, "lease-1", "topic.a", "p1", 2, 0, &id1) == ISURUS_OUTBOX_OK);
    CHECK(isurus_outbox_append_event(&ob, "lease-2", "topic.b", "p2", 2, 0, &id2) == ISURUS_OUTBOX_OK);

    /* Relay A claims id1 with lease expiring at t=500, then crashes. */
    CHECK(isurus_outbox_claim_next(&ob, 0, 500, &c1) == ISURUS_OUTBOX_OK);
    CHECK(c1.id == id1 && c1.attempts == 1);
    c_stale = c1;

    /* Before expiry, nothing recovered. */
    CHECK(isurus_outbox_recover_expired_leases(&ob, 499) == 0);

    /* At t=500, lease expires -> id1 moves to RETRY_WAIT (immediately claimable). */
    CHECK(isurus_outbox_recover_expired_leases(&ob, 500) == 1);
    ev = isurus_outbox_get_event(&ob, id1);
    CHECK(ev->state == ISURUS_OUTBOX_STATE_RETRY_WAIT);
    CHECK(ev->next_attempt_at_ms == 500);

    /* Stale relay trying to ack id1 fails with BAD_STATE (not IN_FLIGHT). */
    CHECK(isurus_outbox_mark_published(&ob, c_stale.id, c_stale.lease_token) == ISURUS_OUTBOX_ERR_BAD_STATE);

    /* Relay B claims id2 (earlier next_attempt_at_ms=0) and publishes. */
    CHECK(isurus_outbox_claim_next(&ob, 500, 500, &c2) == ISURUS_OUTBOX_OK);
    CHECK(c2.id == id2);
    CHECK(isurus_outbox_mark_published(&ob, c2.id, c2.lease_token) == ISURUS_OUTBOX_OK);

    /* Relay B reclaims id1 with a new lease token; stale token is rejected with BAD_LEASE. */
    CHECK(isurus_outbox_claim_next(&ob, 500, 500, &c1) == ISURUS_OUTBOX_OK);
    CHECK(c1.id == id1 && c1.attempts == 2);
    CHECK(c1.lease_token != c_stale.lease_token);
    CHECK(isurus_outbox_mark_published(&ob, c_stale.id, c_stale.lease_token) == ISURUS_OUTBOX_ERR_BAD_LEASE);

    /* If Relay B also crashes on attempt 2 (max_attempts=2), recovery moves id1 to DEAD_LETTER. */
    CHECK(isurus_outbox_recover_expired_leases(&ob, 1000) == 1);
    ev = isurus_outbox_get_event(&ob, id1);
    CHECK(ev->state == ISURUS_OUTBOX_STATE_DEAD_LETTER);
    CHECK(isurus_outbox_count_by_state(&ob, ISURUS_OUTBOX_STATE_PUBLISHED) == 1);
    CHECK(isurus_outbox_count_by_state(&ob, ISURUS_OUTBOX_STATE_DEAD_LETTER) == 1);

    isurus_outbox_destroy(&ob);
}

typedef struct {
    int calls;
    int fail_first_n;
} mock_relay_ctx_t;

static int mock_publish(
    void *ctx,
    const isurus_outbox_claim_t *claim,
    char *err_buf,
    size_t err_buf_len
) {
    mock_relay_ctx_t *r = (mock_relay_ctx_t *)ctx;
    (void)claim;
    r->calls++;
    if (r->calls <= r->fail_first_n) {
        if (err_buf && err_buf_len > 0) {
            snprintf(err_buf, err_buf_len, "transient #%d", r->calls);
        }
        return -1;
    }
    return 0;
}

static void test_outbox_relay_step_helper(void) {
    isurus_outbox_t ob;
    isurus_outbox_config_t cfg = isurus_outbox_default_config(4);
    mock_relay_ctx_t r = {0, 1};
    uint64_t id1 = 0;

    cfg.base_backoff_ms = 50;
    cfg.max_backoff_ms = 500;
    cfg.default_lease_ms = 1000;
    CHECK(isurus_outbox_init(&ob, &cfg) == ISURUS_OUTBOX_OK);
    CHECK(isurus_outbox_append_event(&ob, "rel-1", "events", "hello", 5, 100, &id1) == ISURUS_OUTBOX_OK);

    /* First call fails -> RETRY_WAIT until t=150. */
    CHECK(isurus_outbox_relay_step(&ob, 100, 1000, mock_publish, &r, 10) == 1);
    CHECK(isurus_outbox_count_by_state(&ob, ISURUS_OUTBOX_STATE_RETRY_WAIT) == 1);

    /* Too early at t=149. */
    CHECK(isurus_outbox_relay_step(&ob, 149, 1000, mock_publish, &r, 10) == 0);

    /* Succeeds at t=150 -> PUBLISHED. */
    CHECK(isurus_outbox_relay_step(&ob, 150, 1000, mock_publish, &r, 10) == 1);
    CHECK(isurus_outbox_count_by_state(&ob, ISURUS_OUTBOX_STATE_PUBLISHED) == 1);
    CHECK(r.calls == 2);

    isurus_outbox_destroy(&ob);
}

int main(void) {
    RUN_TEST(test_rt_co_inclusion);
    RUN_TEST(test_saga_full_success);
    RUN_TEST(test_saga_mid_failure_reverse_compensation);
    RUN_TEST(test_saga_compensation_failure_tracking);
    RUN_TEST(test_saga_edge_cases_and_reset);
    RUN_TEST(test_outbox_idempotency_and_capacity);
    RUN_TEST(test_outbox_retry_backoff_and_dlq);
    RUN_TEST(test_outbox_crashed_relay_lease_recovery);
    RUN_TEST(test_outbox_relay_step_helper);
    printf("ALL %d SAGA/OUTBOX TESTS PASSED\n", g_passed);
    return 0;
}
