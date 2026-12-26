#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_rt.h"
#include "isurus_sse.h"

typedef struct {
    char    event[64];
    char    data[512];
    size_t  data_len;
    char    last_id[64];
    int64_t retry_ms;
} captured_event;

typedef struct {
    captured_event events[32];
    size_t         count;
} capture_ctx;

static void capture_cb(const isurus_sse_event* ev, void* user_data) {
    capture_ctx* ctx = (capture_ctx*)user_data;
    assert(ctx->count < 32U);
    captured_event* dst = &ctx->events[ctx->count++];
    memset(dst, 0, sizeof(*dst));
    snprintf(dst->event, sizeof(dst->event), "%s", ev->event);
    assert(ev->data_len < sizeof(dst->data));
    memcpy(dst->data, ev->data, ev->data_len);
    dst->data[ev->data_len] = '\0';
    dst->data_len = ev->data_len;
    snprintf(dst->last_id, sizeof(dst->last_id), "%s", ev->last_event_id);
    dst->retry_ms = ev->retry_ms;
}

static void test_multiline_encoding_and_keepalive(void) {
    char out[512];
    size_t olen = 0U;

    /* Mixed line endings: \r\n, \n, \r */
    const char* payload = "line1\r\nline2\nline3\rline4";
    assert(isurus_sse_encode_event("update", "42", 1500, payload, strlen(payload),
                                   out, sizeof(out), &olen) == ISURUS_SSE_OK);
    const char* expected =
        "event: update\n"
        "id: 42\n"
        "retry: 1500\n"
        "data: line1\n"
        "data: line2\n"
        "data: line3\n"
        "data: line4\n"
        "\n";
    assert(olen == strlen(expected));
    assert(strcmp(out, expected) == 0);

    /* Trailing newline preserved as extra empty data line */
    const char* trailing = "a\n";
    assert(isurus_sse_encode_event(NULL, NULL, -1, trailing, strlen(trailing),
                                   out, sizeof(out), &olen) == ISURUS_SSE_OK);
    assert(strcmp(out, "data: a\ndata: \n\n") == 0);

    /* Empty data */
    assert(isurus_sse_encode_event(NULL, "0", -1, NULL, 0U,
                                   out, sizeof(out), &olen) == ISURUS_SSE_OK);
    assert(strcmp(out, "id: 0\ndata:\n\n") == 0);

    /* Heartbeat keepalive */
    assert(isurus_sse_encode_keepalive(out, sizeof(out), &olen) == ISURUS_SSE_OK);
    assert(strcmp(out, ": keepalive\n\n") == 0);
    assert(olen == strlen(": keepalive\n\n"));

    /* Custom comment */
    assert(isurus_sse_encode_comment("ping", out, sizeof(out), &olen) == ISURUS_SSE_OK);
    assert(strcmp(out, ": ping\n\n") == 0);

    /* Buffer too small */
    char tiny[8];
    assert(isurus_sse_encode_event("update", "1", 100, "hello", 5U,
                                   tiny, sizeof(tiny), &olen) == ISURUS_SSE_ERR_BUF_TOO_SMALL);
    assert(isurus_sse_encode_keepalive(tiny, sizeof(tiny), &olen) == ISURUS_SSE_ERR_BUF_TOO_SMALL);

    /* Round-trip check with parser */
    capture_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    isurus_sse_parser p;
    assert(isurus_sse_parser_init(&p, capture_cb, &ctx) == ISURUS_SSE_OK);
    assert(isurus_sse_encode_event("chat", "99", 2500, payload, strlen(payload),
                                   out, sizeof(out), &olen) == ISURUS_SSE_OK);
    assert(isurus_sse_parser_feed(&p, out, olen) == ISURUS_SSE_OK);
    assert(ctx.count == 1U);
    assert(strcmp(ctx.events[0].event, "chat") == 0);
    assert(strcmp(ctx.events[0].last_id, "99") == 0);
    assert(ctx.events[0].retry_ms == 2500);
    assert(strcmp(ctx.events[0].data, "line1\nline2\nline3\nline4") == 0);
    isurus_sse_parser_free(&p);
}

static void test_crlf_injection_rejection(void) {
    char out[256];
    size_t olen = 0U;

    assert(isurus_sse_encode_event("bad\r\nevent", "1", -1, "ok", 2U,
                                   out, sizeof(out), &olen) == ISURUS_SSE_ERR_INJECTION);
    assert(isurus_sse_encode_event("bad\nevent", "1", -1, "ok", 2U,
                                   out, sizeof(out), &olen) == ISURUS_SSE_ERR_INJECTION);
    assert(isurus_sse_encode_event("bad\revent", "1", -1, "ok", 2U,
                                   out, sizeof(out), &olen) == ISURUS_SSE_ERR_INJECTION);

    assert(isurus_sse_encode_event("ok", "1\r\ndata: injected", -1, "hi", 2U,
                                   out, sizeof(out), &olen) == ISURUS_SSE_ERR_INJECTION);
    assert(isurus_sse_encode_event("ok", "1\n2", -1, "hi", 2U,
                                   out, sizeof(out), &olen) == ISURUS_SSE_ERR_INJECTION);
    assert(isurus_sse_encode_event("ok", "1\r2", -1, "hi", 2U,
                                   out, sizeof(out), &olen) == ISURUS_SSE_ERR_INJECTION);

    assert(isurus_sse_encode_comment("bad\r\ncomment", out, sizeof(out), &olen) == ISURUS_SSE_ERR_INJECTION);

    isurus_sse_broker b;
    assert(isurus_sse_broker_init(&b, 8U, 8U) == ISURUS_SSE_OK);
    assert(isurus_sse_broker_publish(&b, "bad\nevent", "x", 1U, NULL, 0U) == ISURUS_SSE_ERR_INJECTION);
    assert(isurus_sse_broker_publish_with_id(&b, "bad\rid", "ok", "x", 1U, NULL, 0U) == ISURUS_SSE_ERR_INJECTION);
    isurus_sse_broker_destroy(&b);
}

static void test_byte_by_byte_chunked_parsing(void) {
    const char* stream =
        ": keepalive\n"
        "retry: 3000\n"
        "retry: notanumber\n"
        "unknown: ignored\n"
        "id: 101\r\n"
        "event: notice\r\n"
        "data: first\r\n"
        "data:  second\r"
        "data:third\n"
        "\r\n"
        /* Default event name "message", last_event_id persists as "101" */
        "data\n"
        "\n"
        /* Reset last_event_id with empty id: */
        "id:\n"
        "data: after-reset\n"
        "\n";

    capture_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    isurus_sse_parser p;
    assert(isurus_sse_parser_init(&p, capture_cb, &ctx) == ISURUS_SSE_OK);

    size_t slen = strlen(stream);
    for (size_t i = 0U; i < slen; i++) {
        assert(isurus_sse_parser_feed(&p, &stream[i], 1U) == ISURUS_SSE_OK);
    }

    assert(ctx.count == 3U);

    assert(strcmp(ctx.events[0].event, "notice") == 0);
    assert(strcmp(ctx.events[0].last_id, "101") == 0);
    assert(ctx.events[0].retry_ms == 3000);
    assert(strcmp(ctx.events[0].data, "first\n second\nthird") == 0);

    assert(strcmp(ctx.events[1].event, "message") == 0);
    assert(strcmp(ctx.events[1].last_id, "101") == 0);
    assert(strcmp(ctx.events[1].data, "") == 0);

    assert(strcmp(ctx.events[2].event, "message") == 0);
    assert(strcmp(ctx.events[2].last_id, "") == 0);
    assert(strcmp(ctx.events[2].data, "after-reset") == 0);
    assert(strcmp(isurus_sse_parser_last_id(&p), "") == 0);

    isurus_sse_parser_free(&p);
}

static void test_bom_handling(void) {
    /* 1. Valid UTF-8 BOM split 1 byte at a time */
    const char bom_stream[] = "\xEF\xBB\xBF" "id: b1\ndata: bom-ok\n\n";
    capture_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    isurus_sse_parser p;
    assert(isurus_sse_parser_init(&p, capture_cb, &ctx) == ISURUS_SSE_OK);

    size_t len = sizeof(bom_stream) - 1U;
    for (size_t i = 0U; i < len; i++) {
        assert(isurus_sse_parser_feed(&p, &bom_stream[i], 1U) == ISURUS_SSE_OK);
    }
    assert(ctx.count == 1U);
    assert(strcmp(ctx.events[0].last_id, "b1") == 0);
    assert(strcmp(ctx.events[0].data, "bom-ok") == 0);
    isurus_sse_parser_free(&p);

    /* 2. Partial non-BOM (0xEF 0xBB then 'X') must NOT be silently dropped */
    const char non_bom[] = "\xEF\xBB" "X\ndata: after\n\n";
    memset(&ctx, 0, sizeof(ctx));
    assert(isurus_sse_parser_init(&p, capture_cb, &ctx) == ISURUS_SSE_OK);
    assert(isurus_sse_parser_feed(&p, non_bom, sizeof(non_bom) - 1U) == ISURUS_SSE_OK);
    assert(ctx.count == 1U);
    assert(strcmp(ctx.events[0].data, "after") == 0);
    isurus_sse_parser_free(&p);
}

static void test_broker_last_event_id_replay(void) {
    isurus_sse_broker b;
    assert(isurus_sse_broker_init(&b, 4U, 8U) == ISURUS_SSE_OK);

    char ids[6][32];
    for (int i = 0; i < 6; i++) {
        char payload[32];
        snprintf(payload, sizeof(payload), "msg-%d", i + 1);
        assert(isurus_sse_broker_publish(&b, "tick", payload, strlen(payload),
                                         ids[i], sizeof(ids[i])) == ISURUS_SSE_OK);
    }
    /* History ring buffer capacity is 4, so ids[2..5] ("3","4","5","6") are retained */

    /* Replay after "3" -> should receive "4", "5", "6" */
    isurus_sse_sub* sub = NULL;
    assert(isurus_sse_broker_subscribe(&b, ids[2], &sub) == ISURUS_SSE_OK);
    for (int expected = 4; expected <= 6; expected++) {
        isurus_sse_msg m;
        assert(isurus_sse_broker_poll(&b, sub, &m) == ISURUS_SSE_OK);
        char want[32];
        snprintf(want, sizeof(want), "msg-%d", expected);
        assert(strcmp(m.event, "tick") == 0);
        assert(strcmp(m.data, want) == 0);
        isurus_sse_msg_free(&m);
    }
    isurus_sse_msg empty;
    assert(isurus_sse_broker_poll(&b, sub, &empty) == ISURUS_SSE_ERR_EMPTY);
    isurus_sse_broker_unsubscribe(&b, sub);

    /* Evicted ID "1" -> no replay */
    assert(isurus_sse_broker_subscribe(&b, ids[0], &sub) == ISURUS_SSE_OK);
    assert(isurus_sse_broker_poll(&b, sub, &empty) == ISURUS_SSE_ERR_EMPTY);
    isurus_sse_broker_unsubscribe(&b, sub);

    isurus_sse_broker_destroy(&b);
}

static void test_slow_consumer_drop_and_close(void) {
    isurus_sse_broker b;
    assert(isurus_sse_broker_init(&b, 16U, 3U) == ISURUS_SSE_OK);

    isurus_sse_sub* slow = NULL;
    assert(isurus_sse_broker_subscribe(&b, NULL, &slow) == ISURUS_SSE_OK);

    for (int i = 0; i < 10; i++) {
        char payload[16];
        snprintf(payload, sizeof(payload), "p%d", i);
        assert(isurus_sse_broker_publish(&b, "burst", payload, strlen(payload), NULL, 0U) == ISURUS_SSE_OK);
    }

    assert(isurus_sse_sub_dropped(&b, slow) == 7ULL);
    assert(b.total_dropped == 7ULL);

    /* Drain the 3 retained events */
    for (int i = 0; i < 3; i++) {
        isurus_sse_msg m;
        assert(isurus_sse_broker_poll(&b, slow, &m) == ISURUS_SSE_OK);
        char want[16];
        snprintf(want, sizeof(want), "p%d", i);
        assert(strcmp(m.data, want) == 0);
        isurus_sse_msg_free(&m);
    }

    /* Close broker gracefully */
    isurus_sse_broker_close(&b);
    isurus_sse_msg m;
    assert(isurus_sse_broker_poll(&b, slow, &m) == ISURUS_SSE_ERR_CLOSED);
    assert(isurus_sse_broker_publish(&b, "x", "y", 1U, NULL, 0U) == ISURUS_SSE_ERR_CLOSED);
    isurus_sse_sub* after = NULL;
    assert(isurus_sse_broker_subscribe(&b, NULL, &after) == ISURUS_SSE_ERR_CLOSED);

    isurus_sse_broker_unsubscribe(&b, slow);
    isurus_sse_broker_destroy(&b);
}

#define STRESS_PUB_THREADS 4
#define STRESS_SUB_THREADS 4
#define STRESS_MSGS_PER_PUB 100

typedef struct {
    isurus_sse_broker* broker;
    int                tid;
} pub_arg;

typedef struct {
    isurus_sse_broker* broker;
    isurus_sse_sub*    sub;
    size_t             received;
    uint64_t           dropped;
} sub_arg;

static void* pub_thread_fn(void* arg) {
    pub_arg* pa = (pub_arg*)arg;
    for (int i = 0; i < STRESS_MSGS_PER_PUB; i++) {
        char payload[64];
        snprintf(payload, sizeof(payload), "t%d-m%d", pa->tid, i);
        int rc = isurus_sse_broker_publish(pa->broker, "stress", payload, strlen(payload), NULL, 0U);
        assert(rc == ISURUS_SSE_OK);
    }
    return NULL;
}

static void* sub_thread_fn(void* arg) {
    sub_arg* sa = (sub_arg*)arg;
    for (;;) {
        isurus_sse_msg m;
        int rc = isurus_sse_broker_wait(sa->broker, sa->sub, &m, 500U);
        if (rc == ISURUS_SSE_OK) {
            assert(m.id != NULL && m.event != NULL && m.data != NULL);
            sa->received++;
            isurus_sse_msg_free(&m);
        } else if (rc == ISURUS_SSE_ERR_CLOSED) {
            break;
        }
    }
    sa->dropped = isurus_sse_sub_dropped(sa->broker, sa->sub);
    return NULL;
}

static void test_multithread_pubsub_stress(void) {
    const size_t total_msgs = (size_t)STRESS_PUB_THREADS * (size_t)STRESS_MSGS_PER_PUB;
    isurus_sse_broker b;
    assert(isurus_sse_broker_init(&b, 64U, 128U) == ISURUS_SSE_OK);

    pthread_t subs[STRESS_SUB_THREADS];
    sub_arg sargs[STRESS_SUB_THREADS];
    for (int i = 0; i < STRESS_SUB_THREADS; i++) {
        sargs[i].broker = &b;
        sargs[i].received = 0U;
        sargs[i].dropped = 0ULL;
        assert(isurus_sse_broker_subscribe(&b, NULL, &sargs[i].sub) == ISURUS_SSE_OK);
        assert(pthread_create(&subs[i], NULL, sub_thread_fn, &sargs[i]) == 0);
    }

    pthread_t pubs[STRESS_PUB_THREADS];
    pub_arg pargs[STRESS_PUB_THREADS];
    for (int i = 0; i < STRESS_PUB_THREADS; i++) {
        pargs[i].broker = &b;
        pargs[i].tid = i;
        assert(pthread_create(&pubs[i], NULL, pub_thread_fn, &pargs[i]) == 0);
    }

    for (int i = 0; i < STRESS_PUB_THREADS; i++) {
        assert(pthread_join(pubs[i], NULL) == 0);
    }

    isurus_sse_broker_close(&b);

    for (int i = 0; i < STRESS_SUB_THREADS; i++) {
        assert(pthread_join(subs[i], NULL) == 0);
        assert(sargs[i].received + (size_t)sargs[i].dropped == total_msgs);
        isurus_sse_broker_unsubscribe(&b, sargs[i].sub);
    }

    isurus_sse_broker_destroy(&b);
}

int main(void) {
    test_multiline_encoding_and_keepalive();
    test_crlf_injection_rejection();
    test_byte_by_byte_chunked_parsing();
    test_bom_handling();
    test_broker_last_event_id_replay();
    test_slow_consumer_drop_and_close();
    test_multithread_pubsub_stress();
    printf("PASS test_sse: all SSE codec and pub/sub broker tests passed\n");
    return 0;
}
