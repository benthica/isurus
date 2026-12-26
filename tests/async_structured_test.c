#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_async_structured.h"

/* ============================================================================
 * Assertion Counter Harness
 * ============================================================================ */

static int g_assert_count = 0;
static int g_fail_count = 0;

#define CHECK(expr) do { \
    g_assert_count++; \
    if (!(expr)) { \
        g_fail_count++; \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #expr); \
    } \
} while (0)

#define CHECK_EQ_I64(a, b) do { \
    int64_t _a = (int64_t)(a); \
    int64_t _b = (int64_t)(b); \
    g_assert_count++; \
    if (_a != _b) { \
        g_fail_count++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (%lld) != %s (%lld)\n", \
            __FILE__, __LINE__, #a, (long long)_a, #b, (long long)_b); \
    } \
} while (0)

/* ============================================================================
 * 1. Hierarchical 3-level Cancel Token Cascade
 * ============================================================================ */

static void test_cancel_hierarchy(void) {
    isurus_sasync_cancel_t* root;
    isurus_sasync_cancel_t* mid_a;
    isurus_sasync_cancel_t* mid_b;
    isurus_sasync_cancel_t* leaf_a1;
    isurus_sasync_cancel_t* leaf_a2;
    isurus_sasync_cancel_t* leaf_b1;
    isurus_sasync_cancel_t* late_child;
    char reason[64];

    /* NULL safety */
    CHECK(!isurus_sasync_cancel_is_cancelled(NULL));
    isurus_sasync_cancel_trigger(NULL);
    isurus_sasync_cancel_release(NULL);
    isurus_sasync_cancel_after_ms(NULL, 50);
    CHECK_EQ_I64(isurus_sasync_cancel_deadline_ms(NULL), 0);

    root = isurus_sasync_cancel_create();
    CHECK(root != NULL);
    mid_a = isurus_sasync_cancel_child(root);
    mid_b = isurus_sasync_cancel_child(root);
    leaf_a1 = isurus_sasync_cancel_child(mid_a);
    leaf_a2 = isurus_sasync_cancel_child(mid_a);
    leaf_b1 = isurus_sasync_cancel_child(mid_b);
    CHECK(mid_a != NULL && mid_b != NULL);
    CHECK(leaf_a1 != NULL && leaf_a2 != NULL && leaf_b1 != NULL);

    /* Initially none cancelled */
    CHECK(!isurus_sasync_cancel_is_cancelled(root));
    CHECK(!isurus_sasync_cancel_is_cancelled(mid_a));
    CHECK(!isurus_sasync_cancel_is_cancelled(mid_b));
    CHECK(!isurus_sasync_cancel_is_cancelled(leaf_a1));
    CHECK(!isurus_sasync_cancel_is_cancelled(leaf_a2));
    CHECK(!isurus_sasync_cancel_is_cancelled(leaf_b1));

    /* Cancelling mid_a cascades to leaf_a1 and leaf_a2, NOT root/mid_b/leaf_b1 */
    isurus_sasync_cancel_trigger_reason(mid_a, "branch_abort");
    CHECK(!isurus_sasync_cancel_is_cancelled(root));
    CHECK(isurus_sasync_cancel_is_cancelled(mid_a));
    CHECK(isurus_sasync_cancel_is_cancelled(leaf_a1));
    CHECK(isurus_sasync_cancel_is_cancelled(leaf_a2));
    CHECK(!isurus_sasync_cancel_is_cancelled(mid_b));
    CHECK(!isurus_sasync_cancel_is_cancelled(leaf_b1));

    isurus_sasync_cancel_get_reason(leaf_a1, reason, sizeof(reason));
    CHECK(strcmp(reason, "branch_abort") == 0);

    /* Creating a child under an already-cancelled parent inherits cancellation */
    late_child = isurus_sasync_cancel_child(mid_a);
    CHECK(late_child != NULL);
    CHECK(isurus_sasync_cancel_is_cancelled(late_child));
    isurus_sasync_cancel_release(late_child);

    /* Cancelling root cascades to remaining branch mid_b -> leaf_b1 */
    isurus_sasync_cancel_trigger_reason(root, "root_shutdown");
    CHECK(isurus_sasync_cancel_is_cancelled(root));
    CHECK(isurus_sasync_cancel_is_cancelled(mid_b));
    CHECK(isurus_sasync_cancel_is_cancelled(leaf_b1));

    /* Retain / release out-of-order: release root BEFORE children */
    isurus_sasync_cancel_retain(leaf_b1);
    isurus_sasync_cancel_release(root);
    CHECK(isurus_sasync_cancel_is_cancelled(leaf_b1));
    isurus_sasync_cancel_release(leaf_b1);

    isurus_sasync_cancel_release(leaf_a1);
    isurus_sasync_cancel_release(leaf_a2);
    isurus_sasync_cancel_release(leaf_b1);
    isurus_sasync_cancel_release(mid_a);
    isurus_sasync_cancel_release(mid_b);

    /* Deadline inheritance */
    root = isurus_sasync_cancel_create();
    mid_a = isurus_sasync_cancel_child(root);
    leaf_a1 = isurus_sasync_cancel_child(mid_a);
    isurus_sasync_cancel_after_ms(root, 40);
    CHECK(isurus_sasync_cancel_deadline_ms(leaf_a1) > 0);
    CHECK(!isurus_sasync_cancel_is_cancelled(leaf_a1));
    CHECK_EQ_I64(isurus_sasync_sleep_ms(120, leaf_a1), ISURUS_ASYNC_CANCELLED);
    CHECK(isurus_sasync_cancel_is_cancelled(root));
    CHECK(isurus_sasync_cancel_is_cancelled(leaf_a1));
    isurus_sasync_cancel_release(leaf_a1);
    isurus_sasync_cancel_release(mid_a);
    isurus_sasync_cancel_release(root);
}

/* ============================================================================
 * 2. Interruptible Sleep
 * ============================================================================ */

typedef struct {
    isurus_sasync_cancel_t* tok;
    int64_t                 delay_ms;
} canceller_arg_t;

static int64_t delayed_cancel_fn(void* arg, isurus_sasync_cancel_t* self_cancel) {
    canceller_arg_t* ca = (canceller_arg_t*)arg;
    (void)self_cancel;
    (void)isurus_sasync_sleep_ms(ca->delay_ms, NULL);
    isurus_sasync_cancel_trigger(ca->tok);
    return 1;
}

static void test_interruptible_sleep(void) {
    isurus_sasync_cancel_t* root = isurus_sasync_cancel_create();
    isurus_sasync_cancel_t* child = isurus_sasync_cancel_child(root);
    isurus_task_group_t* g;
    canceller_arg_t ca;
    int64_t t0, elapsed;
    int rc;

    /* Normal short sleep */
    t0 = isurus_async_now_ms();
    rc = isurus_sasync_sleep_ms(15, root);
    elapsed = isurus_async_now_ms() - t0;
    CHECK_EQ_I64(rc, ISURUS_ASYNC_OK);
    CHECK(elapsed >= 10);

    /* Zero / negative sleep */
    CHECK_EQ_I64(isurus_sasync_sleep_ms(0, NULL), ISURUS_ASYNC_OK);
    CHECK_EQ_I64(isurus_sasync_sleep_ms(-5, NULL), ISURUS_ASYNC_OK);

    /* Interrupted sleep wakes promptly when ancestor cancelled */
    ca.tok = root;
    ca.delay_ms = 25;
    g = isurus_task_group_create(NULL);
    CHECK(isurus_task_group_spawn(g, delayed_cancel_fn, &ca, NULL) == ISURUS_ASYNC_OK);

    t0 = isurus_async_now_ms();
    rc = isurus_sasync_sleep_ms(2000, child);
    elapsed = isurus_async_now_ms() - t0;
    CHECK_EQ_I64(rc, ISURUS_ASYNC_CANCELLED);
    CHECK(elapsed < 500);

    CHECK_EQ_I64(isurus_task_group_wait_all(g), 0);
    isurus_task_group_destroy(g);
    isurus_sasync_cancel_release(child);
    isurus_sasync_cancel_release(root);
}

/* ============================================================================
 * 3. TaskGroup Normal Fan-Out / Fan-In & Fail-Fast Sibling Cancellation
 * ============================================================================ */

static int64_t compute_square_task(void* arg, isurus_sasync_cancel_t* cancel) {
    int64_t id = (int64_t)(uintptr_t)arg;
    CHECK(!isurus_sasync_cancel_is_cancelled(cancel));
    (void)isurus_sasync_sleep_ms(5 + (id % 5) * 2, cancel);
    return id * id + 7;
}

typedef struct {
    isurus_task_group_t* group;
    int64_t              id;
    int64_t              saw_cancel;
} fail_fast_arg_t;

static int64_t fail_fast_worker(void* arg, isurus_sasync_cancel_t* cancel) {
    fail_fast_arg_t* fa = (fail_fast_arg_t*)arg;
    if (fa->id == 3) {
        (void)isurus_sasync_sleep_ms(20, cancel);
        isurus_task_group_fail_and_cancel(fa->group, 42);
        return -42;
    }
    if (isurus_sasync_sleep_ms(2000, cancel) == ISURUS_ASYNC_CANCELLED) {
        fa->saw_cancel = 1;
        return -1;
    }
    return 999;
}

static void test_task_group(void) {
    isurus_task_group_t* g;
    fail_fast_arg_t fargs[8];
    int64_t i, err, t0, elapsed;

    /* Normal 16-task fan-out / fan-in */
    g = isurus_task_group_create(NULL);
    CHECK(g != NULL);
    for (i = 0; i < 16; i++) {
        CHECK_EQ_I64(
            isurus_task_group_spawn(g, compute_square_task, (void*)(uintptr_t)i, NULL),
            ISURUS_ASYNC_OK
        );
    }
    CHECK_EQ_I64(isurus_task_group_task_count(g), 16);
    err = isurus_task_group_wait_all(g);
    CHECK_EQ_I64(err, 0);
    for (i = 0; i < 16; i++) {
        CHECK_EQ_I64(isurus_task_group_result_at(g, (size_t)i), i * i + 7);
    }
    isurus_task_group_destroy(g);

    /* Fail-fast sibling cancellation */
    g = isurus_task_group_create(NULL);
    CHECK(g != NULL);
    memset(fargs, 0, sizeof(fargs));
    for (i = 0; i < 8; i++) {
        fargs[i].group = g;
        fargs[i].id = i;
        CHECK_EQ_I64(
            isurus_task_group_spawn(g, fail_fast_worker, &fargs[i], NULL),
            ISURUS_ASYNC_OK
        );
    }
    t0 = isurus_async_now_ms();
    err = isurus_task_group_wait_all(g);
    elapsed = isurus_async_now_ms() - t0;
    CHECK_EQ_I64(err, 42);
    CHECK(elapsed < 600);
    for (i = 0; i < 8; i++) {
        if (i == 3) {
            CHECK_EQ_I64(isurus_task_group_result_at(g, (size_t)i), -42);
        } else {
            CHECK_EQ_I64(fargs[i].saw_cancel, 1);
            CHECK_EQ_I64(isurus_task_group_result_at(g, (size_t)i), -1);
        }
    }
    isurus_task_group_destroy(g);
}

/* ============================================================================
 * 4. Timeout Runner
 * ============================================================================ */

typedef struct {
    int64_t sleep_ms;
    int64_t ret_val;
    int64_t saw_cancel;
} timed_task_arg_t;

static int64_t timed_task_fn(void* arg, isurus_sasync_cancel_t* cancel) {
    timed_task_arg_t* ta = (timed_task_arg_t*)arg;
    int rc = isurus_sasync_sleep_ms(ta->sleep_ms, cancel);
    if (rc == ISURUS_ASYNC_CANCELLED) {
        ta->saw_cancel = 1;
        return -1;
    }
    return ta->ret_val;
}

static void test_timeout(void) {
    timed_task_arg_t fast_arg = { 10, 12345, 0 };
    timed_task_arg_t slow_arg = { 2000, 99999, 0 };
    isurus_async_timeout_result_t r;
    int64_t t0, elapsed;

    /* Fast task completes before deadline */
    r = isurus_async_timeout_ms(timed_task_fn, &fast_arg, 500, NULL);
    CHECK(r.completed);
    CHECK(!r.timed_out);
    CHECK(!r.cancelled);
    CHECK_EQ_I64(r.result, 12345);
    CHECK_EQ_I64(fast_arg.saw_cancel, 0);

    /* Slow task times out and observes cancellation */
    t0 = isurus_async_now_ms();
    r = isurus_async_timeout_ms(timed_task_fn, &slow_arg, 40, NULL);
    elapsed = isurus_async_now_ms() - t0;
    CHECK(!r.completed);
    CHECK(r.timed_out);
    CHECK(!r.cancelled);
    CHECK_EQ_I64(slow_arg.saw_cancel, 1);
    CHECK(elapsed < 500);

    /* Zero timeout returns timed_out immediately */
    r = isurus_async_timeout_ms(timed_task_fn, &fast_arg, 0, NULL);
    CHECK(!r.completed);
    CHECK(r.timed_out);
}

/* ============================================================================
 * 5. Race / Select Combinators
 * ============================================================================ */

static void test_race_and_select(void) {
    timed_task_arg_t a = { 500, 111, 0 };
    timed_task_arg_t b = { 10,  222, 0 };
    timed_task_arg_t multi[4] = {
        { 500, 10, 0 },
        { 500, 20, 0 },
        { 10,  30, 0 },
        { 500, 40, 0 }
    };
    isurus_async_task_spec_t specs[4];
    isurus_async_select_result_t sr;
    int64_t t0, elapsed;
    size_t i;

    /* Empty select */
    sr = isurus_async_select_any(NULL, 0, NULL);
    CHECK(!sr.completed);
    CHECK_EQ_I64(sr.winner_index, -1);

    /* race_2: fast b (10ms) beats slow a (500ms) */
    t0 = isurus_async_now_ms();
    sr = isurus_async_race_2(timed_task_fn, &a, timed_task_fn, &b, NULL);
    elapsed = isurus_async_now_ms() - t0;
    CHECK(sr.completed);
    CHECK_EQ_I64(sr.winner_index, 1);
    CHECK_EQ_I64(sr.result, 222);
    CHECK_EQ_I64(a.saw_cancel, 1);
    CHECK_EQ_I64(b.saw_cancel, 0);
    CHECK(elapsed < 400);

    /* select_any (4 tasks): task #2 (10ms) beats all others */
    for (i = 0; i < 4; i++) {
        specs[i].fn = timed_task_fn;
        specs[i].arg = &multi[i];
    }
    t0 = isurus_async_now_ms();
    sr = isurus_async_select_any(specs, 4, NULL);
    elapsed = isurus_async_now_ms() - t0;
    CHECK(sr.completed);
    CHECK_EQ_I64(sr.winner_index, 2);
    CHECK_EQ_I64(sr.result, 30);
    CHECK_EQ_I64(multi[0].saw_cancel, 1);
    CHECK_EQ_I64(multi[1].saw_cancel, 1);
    CHECK_EQ_I64(multi[2].saw_cancel, 0);
    CHECK_EQ_I64(multi[3].saw_cancel, 1);
    CHECK(elapsed < 400);
}

/* ============================================================================
 * 6. Bounded Async MPMC Channel
 * ============================================================================ */

typedef struct {
    isurus_sasync_chan_t* ch;
    int64_t               prod_id;
    int64_t               count;
    int64_t               sum;
} chan_worker_arg_t;

static int64_t chan_producer_fn(void* arg, isurus_sasync_cancel_t* cancel) {
    chan_worker_arg_t* ca = (chan_worker_arg_t*)arg;
    int64_t i;
    int64_t local_sum = 0;
    for (i = 1; i <= ca->count; i++) {
        int64_t val = ca->prod_id * 10000 + i;
        int rc = isurus_sasync_chan_send(ca->ch, val, cancel);
        CHECK_EQ_I64(rc, ISURUS_ASYNC_OK);
        local_sum += val;
    }
    ca->sum = local_sum;
    return local_sum;
}

static int64_t chan_consumer_fn(void* arg, isurus_sasync_cancel_t* cancel) {
    chan_worker_arg_t* ca = (chan_worker_arg_t*)arg;
    int64_t local_sum = 0;
    int64_t local_cnt = 0;
    for (;;) {
        int64_t val = 0;
        int rc = isurus_sasync_chan_recv(ca->ch, &val, cancel);
        if (rc == ISURUS_ASYNC_CLOSED) break;
        if (rc != ISURUS_ASYNC_OK) break;
        local_sum += val;
        local_cnt++;
    }
    ca->count = local_cnt;
    ca->sum = local_sum;
    return local_sum;
}

static int64_t chan_blocked_recv_fn(void* arg, isurus_sasync_cancel_t* cancel) {
    isurus_sasync_chan_t* ch = (isurus_sasync_chan_t*)arg;
    int64_t val = 0;
    return (int64_t)isurus_sasync_chan_recv(ch, &val, cancel);
}

static int64_t chan_blocked_send_fn(void* arg, isurus_sasync_cancel_t* cancel) {
    isurus_sasync_chan_t* ch = (isurus_sasync_chan_t*)arg;
    return (int64_t)isurus_sasync_chan_send(ch, 999, cancel);
}

static void test_bounded_channel(void) {
    isurus_sasync_chan_t* ch;
    int64_t val = 0;
    isurus_task_group_t* prod_g;
    isurus_task_group_t* cons_g;
    chan_worker_arg_t pargs[4];
    chan_worker_arg_t cargs[4];
    int64_t expected_sum = 0;
    int64_t actual_sum = 0;
    int64_t total_recv = 0;
    int i;

    /* Single-threaded try_send / try_recv / close / drain */
    ch = isurus_sasync_chan_create(2);
    CHECK(ch != NULL);
    CHECK_EQ_I64(isurus_sasync_chan_len(ch), 0);
    CHECK(!isurus_sasync_chan_is_closed(ch));
    CHECK_EQ_I64(isurus_sasync_chan_try_recv(ch, &val), ISURUS_ASYNC_EMPTY);
    CHECK_EQ_I64(isurus_sasync_chan_try_send(ch, 101), ISURUS_ASYNC_OK);
    CHECK_EQ_I64(isurus_sasync_chan_try_send(ch, 202), ISURUS_ASYNC_OK);
    CHECK_EQ_I64(isurus_sasync_chan_try_send(ch, 303), ISURUS_ASYNC_FULL);
    CHECK_EQ_I64(isurus_sasync_chan_len(ch), 2);
    isurus_sasync_chan_close(ch);
    CHECK(isurus_sasync_chan_is_closed(ch));
    CHECK_EQ_I64(isurus_sasync_chan_try_send(ch, 404), ISURUS_ASYNC_CLOSED);
    /* Drain buffered items after close */
    CHECK_EQ_I64(isurus_sasync_chan_recv(ch, &val, NULL), ISURUS_ASYNC_OK);
    CHECK_EQ_I64(val, 101);
    CHECK_EQ_I64(isurus_sasync_chan_recv(ch, &val, NULL), ISURUS_ASYNC_OK);
    CHECK_EQ_I64(val, 202);
    CHECK_EQ_I64(isurus_sasync_chan_recv(ch, &val, NULL), ISURUS_ASYNC_CLOSED);
    isurus_sasync_chan_destroy(ch);

    /* MPMC stress: 4 producers x 4 consumers x 500 messages = 2000 messages */
    ch = isurus_sasync_chan_create(32);
    CHECK(ch != NULL);
    prod_g = isurus_task_group_create(NULL);
    cons_g = isurus_task_group_create(NULL);

    for (i = 0; i < 4; i++) {
        cargs[i].ch = ch;
        cargs[i].prod_id = i;
        cargs[i].count = 0;
        cargs[i].sum = 0;
        CHECK_EQ_I64(
            isurus_task_group_spawn(cons_g, chan_consumer_fn, &cargs[i], NULL),
            ISURUS_ASYNC_OK
        );
    }
    for (i = 0; i < 4; i++) {
        pargs[i].ch = ch;
        pargs[i].prod_id = i + 1;
        pargs[i].count = 500;
        pargs[i].sum = 0;
        CHECK_EQ_I64(
            isurus_task_group_spawn(prod_g, chan_producer_fn, &pargs[i], NULL),
            ISURUS_ASYNC_OK
        );
    }

    CHECK_EQ_I64(isurus_task_group_wait_all(prod_g), 0);
    isurus_sasync_chan_close(ch);
    CHECK_EQ_I64(isurus_task_group_wait_all(cons_g), 0);

    for (i = 0; i < 4; i++) {
        expected_sum += pargs[i].sum;
        actual_sum += cargs[i].sum;
        total_recv += cargs[i].count;
    }
    CHECK_EQ_I64(total_recv, 2000);
    CHECK_EQ_I64(actual_sum, expected_sum);

    isurus_task_group_destroy(prod_g);
    isurus_task_group_destroy(cons_g);
    isurus_sasync_chan_destroy(ch);

    /* Cancel-while-blocked on empty recv */
    {
        isurus_sasync_cancel_t* tok = isurus_sasync_cancel_create();
        isurus_task_group_t* g = isurus_task_group_create(NULL);
        canceller_arg_t ca = { tok, 25 };
        int64_t t0, elapsed;

        ch = isurus_sasync_chan_create(1);
        CHECK_EQ_I64(isurus_task_group_spawn(g, chan_blocked_recv_fn, ch, tok), ISURUS_ASYNC_OK);
        CHECK_EQ_I64(isurus_task_group_spawn(g, delayed_cancel_fn, &ca, NULL), ISURUS_ASYNC_OK);

        t0 = isurus_async_now_ms();
        CHECK_EQ_I64(isurus_task_group_wait_all(g), 0);
        elapsed = isurus_async_now_ms() - t0;
        CHECK_EQ_I64(isurus_task_group_result_at(g, 0), ISURUS_ASYNC_CANCELLED);
        CHECK(elapsed < 500);

        isurus_task_group_destroy(g);
        isurus_sasync_cancel_release(tok);
        isurus_sasync_chan_destroy(ch);
    }

    /* Cancel-while-blocked on full send */
    {
        isurus_sasync_cancel_t* tok = isurus_sasync_cancel_create();
        isurus_task_group_t* g = isurus_task_group_create(NULL);
        canceller_arg_t ca = { tok, 25 };
        int64_t t0, elapsed;

        ch = isurus_sasync_chan_create(1);
        CHECK_EQ_I64(isurus_sasync_chan_try_send(ch, 777), ISURUS_ASYNC_OK);
        CHECK_EQ_I64(isurus_task_group_spawn(g, chan_blocked_send_fn, ch, tok), ISURUS_ASYNC_OK);
        CHECK_EQ_I64(isurus_task_group_spawn(g, delayed_cancel_fn, &ca, NULL), ISURUS_ASYNC_OK);

        t0 = isurus_async_now_ms();
        CHECK_EQ_I64(isurus_task_group_wait_all(g), 0);
        elapsed = isurus_async_now_ms() - t0;
        CHECK_EQ_I64(isurus_task_group_result_at(g, 0), ISURUS_ASYNC_CANCELLED);
        CHECK(elapsed < 500);

        isurus_task_group_destroy(g);
        isurus_sasync_cancel_release(tok);
        isurus_sasync_chan_destroy(ch);
    }
}

/* ============================================================================
 * 7. int64_t Handle Wrappers (isurus_sasync_*)
 * ============================================================================ */

static void test_handle_wrappers(void) {
    int64_t root_h = isurus_sasync_cancel_new();
    int64_t child_h = isurus_sasync_cancel_new_child(root_h);
    int64_t grp_h = isurus_sasync_group_new(0);
    int64_t ch_h = isurus_sasync_chan_new(4);
    int64_t val = 0;
    int64_t timed_out = 0;
    int64_t winner = -1;
    timed_task_arg_t ta = { 10, 555, 0 };
    timed_task_arg_t tb = { 400, 666, 0 };

    CHECK(root_h != 0 && child_h != 0 && grp_h != 0 && ch_h != 0);
    CHECK_EQ_I64(isurus_sasync_cancel_check(child_h), 0);
    isurus_sasync_cancel_fire(root_h);
    CHECK_EQ_I64(isurus_sasync_cancel_check(child_h), 1);
    CHECK_EQ_I64(isurus_sasync_sleep(500, child_h), ISURUS_ASYNC_CANCELLED);

    CHECK_EQ_I64(isurus_sasync_group_spawn(grp_h, compute_square_task, (void*)(uintptr_t)9, 0), ISURUS_ASYNC_OK);
    CHECK_EQ_I64(isurus_sasync_group_count(grp_h), 1);
    CHECK_EQ_I64(isurus_sasync_group_wait_all(grp_h), 0);
    CHECK_EQ_I64(isurus_sasync_group_result_at(grp_h, 0), 88);

    CHECK_EQ_I64(isurus_sasync_chan_try_send_h(ch_h, 42), ISURUS_ASYNC_OK);
    CHECK_EQ_I64(isurus_sasync_chan_len_h(ch_h), 1);
    CHECK_EQ_I64(isurus_sasync_chan_try_recv_h(ch_h, &val), ISURUS_ASYNC_OK);
    CHECK_EQ_I64(val, 42);
    CHECK_EQ_I64(isurus_sasync_chan_send_h(ch_h, 99, 0), ISURUS_ASYNC_OK);
    CHECK_EQ_I64(isurus_sasync_chan_recv_h(ch_h, &val, 0), ISURUS_ASYNC_OK);
    CHECK_EQ_I64(val, 99);
    isurus_sasync_chan_close_h(ch_h);

    CHECK_EQ_I64(isurus_sasync_timeout_call(timed_task_fn, &ta, 300, 0, &timed_out), 555);
    CHECK_EQ_I64(timed_out, 0);

    CHECK_EQ_I64(isurus_sasync_race2_call(timed_task_fn, &ta, timed_task_fn, &tb, 0, &winner), 555);
    CHECK_EQ_I64(winner, 0);
    CHECK_EQ_I64(tb.saw_cancel, 1);

    isurus_sasync_chan_free(ch_h);
    isurus_sasync_group_free(grp_h);
    isurus_sasync_cancel_free(child_h);
    isurus_sasync_cancel_free(root_h);
}

int main(void) {
    test_cancel_hierarchy();
    test_interruptible_sleep();
    test_task_group();
    test_timeout();
    test_race_and_select();
    test_bounded_channel();
    test_handle_wrappers();

    printf("async_structured_test: %d assertions executed, %d failures\n",
        g_assert_count, g_fail_count);
    return (g_fail_count == 0) ? 0 : 1;
}
