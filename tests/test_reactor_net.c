/*
 * Wave 9 #81 Test: High-Concurrency Non-Blocking Network Reactor
 *
 * Build & run:
 *   cc -std=c99 -O2 -Wall -Wextra -Werror -pthread -I runtime tests/test_reactor_net.c -o /tmp/test_reactor_net && /tmp/test_reactor_net
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "isurus_reactor_net.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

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
        printf("[FAIL] %s (got=%lld expected=%lld)\n",
               name, (long long)got, (long long)expected);
        g_fail++;
    }
}

static void sleep_ms(long ms) {
    struct timespec req;
    struct timespec rem;
    req.tv_sec = ms / 1000L;
    req.tv_nsec = (ms % 1000L) * 1000000L;
    while (nanosleep(&req, &rem) == -1 && errno == EINTR) {
        req = rem;
    }
}

static int connect_loopback(uint16_t port, int timeout_ms) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    struct timeval tv;
    int yes = 1;
    if (fd < 0) return -1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, (socklen_t)sizeof(yes));
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof(tv));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int send_all(int fd, const char* buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int recv_http_response(int fd, char* out, size_t cap, int* status_out, char* body_out, size_t body_cap) {
    size_t len = 0;
    const char* hdr_end = NULL;
    size_t hdr_len = 0;
    size_t cl = 0;
    const char* p;

    while (len + 1U < cap) {
        ssize_t n = recv(fd, out + len, cap - 1U - len, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) break;
        len += (size_t)n;
        out[len] = '\0';
        if (!hdr_end) {
            hdr_end = strstr(out, "\r\n\r\n");
            if (hdr_end) {
                hdr_len = (size_t)(hdr_end - out) + 4U;
                p = strstr(out, "Content-Length:");
                if (!p) p = strstr(out, "content-length:");
                if (p) {
                    p += 15;
                    while (*p == ' ' || *p == '\t') p++;
                    cl = (size_t)strtoul(p, NULL, 10);
                }
            }
        }
        if (hdr_end && len >= hdr_len + cl) {
            break;
        }
    }
    if (!hdr_end || len < hdr_len + cl) return -1;
    if (status_out) {
        int st = 0;
        if (sscanf(out, "HTTP/1.%*d %d", &st) == 1) {
            *status_out = st;
        } else {
            return -1;
        }
    }
    if (body_out && body_cap > 0) {
        size_t copy = cl < (body_cap - 1U) ? cl : (body_cap - 1U);
        memcpy(body_out, out + hdr_len, copy);
        body_out[copy] = '\0';
    }
    return 0;
}

/* ============================================================================
 * Test 1: Ring buffer wrap-around and sequence search
 * ============================================================================ */

static void test_ring_buffer(void) {
    isurus_rnet_ring_t rb;
    char tmp[64];
    check_eq_i64("ring_init succeeds", isurus_rnet_ring_init(&rb, 64U), 0);
    check_eq_i64("ring write 50 bytes", (int64_t)isurus_rnet_ring_write(&rb, "01234567890123456789012345678901234567890123456789", 50U), 50);
    check_eq_i64("ring consume 40 bytes", (int64_t)isurus_rnet_ring_consume(&rb, 40U), 40);
    /* Write across wrap boundary */
    check_eq_i64("ring wrapped write 20 bytes", (int64_t)isurus_rnet_ring_write(&rb, "GET / HTTP/1.1\r\n\r\nXX", 20U), 20);
    check_eq_i64("ring readable is 30", (int64_t)isurus_rnet_ring_readable(&rb), 30);
    check_eq_i64("ring find_seq locates wrapped CRLFCRLF",
                 (int64_t)isurus_rnet_ring_find_seq(&rb, "\r\n\r\n", 4U), 24);
    check_eq_i64("ring read 30 bytes", (int64_t)isurus_rnet_ring_read(&rb, tmp, 30U), 30);
    tmp[30] = '\0';
    check_true("ring wrapped payload intact", strcmp(tmp, "0123456789GET / HTTP/1.1\r\n\r\nXX") == 0);
    check_eq_i64("ring readable is 0 after read", (int64_t)isurus_rnet_ring_readable(&rb), 0);
    isurus_rnet_ring_free(&rb);
}

/* ============================================================================
 * Shared Server Context for Integration Tests
 * ============================================================================ */

typedef struct {
    int64_t accept_count;
    int64_t close_count;
    int64_t tick_count;
    int64_t delayed_count;
    pthread_mutex_t mu;
    int64_t drain_started_at;
    bool    delay_mode;
    int64_t delay_ms;
} server_ctx_t;

typedef struct {
    int64_t due_ms;
    bool    pending;
    bool    keep_alive;
    char    reply[128];
} delayed_req_t;

static int srv_on_accept(isurus_rnet_t* r, isurus_rnet_conn_t* c, void* user_ctx) {
    server_ctx_t* ctx = (server_ctx_t*)user_ctx;
    (void)r;
    (void)c;
    pthread_mutex_lock(&ctx->mu);
    ctx->accept_count++;
    pthread_mutex_unlock(&ctx->mu);
    return ISURUS_RNET_OK;
}

static void srv_on_close(isurus_rnet_t* r, isurus_rnet_conn_t* c,
                         isurus_rnet_close_reason_t reason, void* user_ctx) {
    server_ctx_t* ctx = (server_ctx_t*)user_ctx;
    (void)r;
    (void)reason;
    if (c->conn_ctx) {
        free(c->conn_ctx);
        c->conn_ctx = NULL;
    }
    pthread_mutex_lock(&ctx->mu);
    ctx->close_count++;
    pthread_mutex_unlock(&ctx->mu);
}

static int srv_on_read(isurus_rnet_t* r, isurus_rnet_conn_t* c, void* user_ctx) {
    server_ctx_t* ctx = (server_ctx_t*)user_ctx;
    isurus_rnet_http_req_t req;
    int pr;

    while ((pr = isurus_rnet_http_parse_next(&c->rbuf, &req)) == 1) {
        char body[256];
        size_t blen = req.content_length < (sizeof(body) - 1U) ? req.content_length : (sizeof(body) - 1U);
        if (blen > 0) {
            (void)isurus_rnet_ring_peek_at(&c->rbuf, req.header_len, body, blen);
        }
        body[blen] = '\0';
        (void)isurus_rnet_ring_consume(&c->rbuf, req.total_len);

        if (ctx->delay_mode) {
            delayed_req_t* dr = (delayed_req_t*)calloc(1, sizeof(delayed_req_t));
            if (!dr) return ISURUS_RNET_CLOSE;
            dr->due_ms = isurus_rnet_now_ms() + ctx->delay_ms;
            dr->pending = true;
            dr->keep_alive = req.keep_alive;
            snprintf(dr->reply, sizeof(dr->reply), "DRAINED:%.119s", req.path);
            c->conn_ctx = dr;
            isurus_rnet_set_request_active(r, c, true);
            pthread_mutex_lock(&ctx->mu);
            ctx->delayed_count++;
            pthread_mutex_unlock(&ctx->mu);
            return ISURUS_RNET_OK;
        } else {
            char reply[320];
            int rlen;
            isurus_rnet_set_request_active(r, c, true);
            rlen = snprintf(reply, sizeof(reply), "OK:%s:%s", req.path, body);
            if (rlen < 0) rlen = 0;
            {
                int rc = isurus_rnet_http_send_response(
                    r, c, 200, "OK", "text/plain", reply, (size_t)rlen, req.keep_alive);
                isurus_rnet_set_request_active(r, c, false);
                if (rc != ISURUS_RNET_OK) return ISURUS_RNET_CLOSE;
            }
        }
    }
    if (pr < 0) {
        return ISURUS_RNET_CLOSE;
    }
    return ISURUS_RNET_OK;
}

static void srv_on_tick(isurus_rnet_t* r, int64_t now_ms, void* user_ctx) {
    server_ctx_t* ctx = (server_ctx_t*)user_ctx;
    size_t i;
    pthread_mutex_lock(&ctx->mu);
    ctx->tick_count++;
    pthread_mutex_unlock(&ctx->mu);

    if (!ctx->delay_mode) return;
    for (i = 0; i < r->cfg.max_conns; i++) {
        isurus_rnet_conn_t* c = &r->conns[i];
        delayed_req_t* dr;
        if (!c->in_use || !c->conn_ctx) continue;
        dr = (delayed_req_t*)c->conn_ctx;
        if (dr->pending && now_ms >= dr->due_ms) {
            dr->pending = false;
            (void)isurus_rnet_http_send_response(
                r, c, 200, "OK", "text/plain", dr->reply, strlen(dr->reply), dr->keep_alive);
            isurus_rnet_set_request_active(r, c, false);
            free(dr);
            c->conn_ctx = NULL;
        }
    }
}

static void* server_thread_fn(void* arg) {
    isurus_rnet_t* r = (isurus_rnet_t*)arg;
    (void)isurus_rnet_run(r);
    return NULL;
}

/* ============================================================================
 * Test 2: 32 Concurrent Client Threads with HTTP/1.1 Keep-Alive
 * ============================================================================ */

#define KA_THREADS 32
#define KA_REQS_PER_THREAD 5

typedef struct {
    uint16_t port;
    int      tid;
    int      ok_count;
    int      fail_count;
} client_arg_t;

static void* keepalive_client_fn(void* arg) {
    client_arg_t* ca = (client_arg_t*)arg;
    int fd = connect_loopback(ca->port, 3000);
    int k;
    if (fd < 0) {
        ca->fail_count = KA_REQS_PER_THREAD;
        return NULL;
    }
    for (k = 0; k < KA_REQS_PER_THREAD; k++) {
        char req[256];
        char resp[1024];
        char body[256];
        char expected[256];
        char payload[64];
        int plen = snprintf(payload, sizeof(payload), "t%d-r%d", ca->tid, k);
        int is_last = (k == KA_REQS_PER_THREAD - 1);
        int rlen = snprintf(
            req, sizeof(req),
            "POST /echo/%d HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Content-Length: %d\r\n"
            "Connection: %s\r\n"
            "\r\n"
            "%s",
            ca->tid, plen, is_last ? "close" : "keep-alive", payload);
        int st = 0;
        snprintf(expected, sizeof(expected), "OK:/echo/%d:%s", ca->tid, payload);
        if (send_all(fd, req, (size_t)rlen) != 0 ||
            recv_http_response(fd, resp, sizeof(resp), &st, body, sizeof(body)) != 0 ||
            st != 200 || strcmp(body, expected) != 0) {
            ca->fail_count++;
        } else {
            ca->ok_count++;
        }
    }
    close(fd);
    return NULL;
}

static void test_32_clients_keepalive_and_idle(void) {
    isurus_rnet_config_t cfg = isurus_rnet_config_default();
    isurus_rnet_callbacks_t cb;
    server_ctx_t ctx;
    isurus_rnet_t r;
    pthread_t srv_th;
    pthread_t cli_th[KA_THREADS];
    client_arg_t cargs[KA_THREADS];
    isurus_rnet_stats_t stats;
    int total_ok = 0;
    int total_fail = 0;
    int i;

    memset(&ctx, 0, sizeof(ctx));
    pthread_mutex_init(&ctx.mu, NULL);
    memset(&cb, 0, sizeof(cb));
    cb.on_accept = srv_on_accept;
    cb.on_read = srv_on_read;
    cb.on_close = srv_on_close;
    cb.on_tick = srv_on_tick;
    cb.user_ctx = &ctx;

    cfg.max_conns = 64U;
    cfg.idle_timeout_ms = 250;
    cfg.sweep_interval_ms = 40;
    cfg.tick_interval_ms = 40;

    check_eq_i64("reactor init (32-client test)", isurus_rnet_init(&r, &cfg, &cb), 0);
    check_eq_i64("reactor listen ephemeral port 0", isurus_rnet_listen(&r, "127.0.0.1", 0), 0);
    check_true("reactor bound port > 0", isurus_rnet_port(&r) > 0);
    printf("[INFO] backend=%s port=%u\n", ISURUS_RNET_BACKEND_NAME, (unsigned)isurus_rnet_port(&r));

    check_eq_i64("spawn server thread", pthread_create(&srv_th, NULL, server_thread_fn, &r), 0);

    for (i = 0; i < KA_THREADS; i++) {
        cargs[i].port = isurus_rnet_port(&r);
        cargs[i].tid = i;
        cargs[i].ok_count = 0;
        cargs[i].fail_count = 0;
        pthread_create(&cli_th[i], NULL, keepalive_client_fn, &cargs[i]);
    }
    for (i = 0; i < KA_THREADS; i++) {
        pthread_join(cli_th[i], NULL);
        total_ok += cargs[i].ok_count;
        total_fail += cargs[i].fail_count;
    }

    check_eq_i64("32 clients x 5 keep-alive requests all 200 OK", total_ok, KA_THREADS * KA_REQS_PER_THREAD);
    check_eq_i64("0 failed keep-alive requests", total_fail, 0);

    /* Idle-timeout eviction check */
    {
        int idle_fd = connect_loopback(isurus_rnet_port(&r), 2000);
        char b;
        ssize_t n;
        check_true("idle client connected", idle_fd >= 0);
        sleep_ms(450);
        n = recv(idle_fd, &b, 1, 0);
        check_eq_i64("idle client evicted (EOF)", (int64_t)n, 0);
        close(idle_fd);
    }

    isurus_rnet_get_stats(&r, &stats);
    check_true("stats.requests_handled == 160", stats.requests_handled == (uint64_t)(KA_THREADS * KA_REQS_PER_THREAD));
    check_true("stats.closed_idle >= 1", stats.closed_idle >= 1U);
    check_true("on_accept fired >= 33 times", ctx.accept_count >= KA_THREADS + 1);
    check_true("on_tick fired >= 2 times", ctx.tick_count >= 2);

    check_eq_i64("reactor drain clean on idle server", isurus_reactor_initiate_drain(&r, 1000), 0);
    pthread_join(srv_th, NULL);
    isurus_rnet_destroy(&r);
    pthread_mutex_destroy(&ctx.mu);
}

/* ============================================================================
 * Test 3: Backpressure max_conns Limit (503 Service Unavailable)
 * ============================================================================ */

static void test_backpressure_limit(void) {
    isurus_rnet_config_t cfg = isurus_rnet_config_default();
    isurus_rnet_callbacks_t cb;
    server_ctx_t ctx;
    isurus_rnet_t r;
    pthread_t srv_th;
    isurus_rnet_stats_t stats;
    int held[4];
    int i;

    memset(&ctx, 0, sizeof(ctx));
    pthread_mutex_init(&ctx.mu, NULL);
    memset(&cb, 0, sizeof(cb));
    cb.on_accept = srv_on_accept;
    cb.on_read = srv_on_read;
    cb.on_close = srv_on_close;
    cb.user_ctx = &ctx;

    cfg.max_conns = 4U;
    cfg.idle_timeout_ms = 5000;
    cfg.sweep_interval_ms = 50;
    cfg.backpressure_send_503 = true;

    check_eq_i64("bp reactor init (max_conns=4)", isurus_rnet_init(&r, &cfg, &cb), 0);
    check_eq_i64("bp reactor listen", isurus_rnet_listen(&r, "127.0.0.1", 0), 0);
    pthread_create(&srv_th, NULL, server_thread_fn, &r);

    for (i = 0; i < 4; i++) {
        held[i] = connect_loopback(isurus_rnet_port(&r), 2000);
        check_true("bp held conn connected", held[i] >= 0);
    }
    sleep_ms(60);

    for (i = 0; i < 2; i++) {
        int extra = connect_loopback(isurus_rnet_port(&r), 2000);
        char resp[512];
        int st = 0;
        check_true("bp extra conn accepted by kernel for 503", extra >= 0);
        if (extra >= 0) {
            int rc = recv_http_response(extra, resp, sizeof(resp), &st, NULL, 0);
            check_eq_i64("bp extra conn got HTTP 503 response", (rc == 0) ? st : -1, 503);
            close(extra);
        }
    }

    sleep_ms(40);
    isurus_rnet_get_stats(&r, &stats);
    check_eq_i64("stats.rejected_backpressure == 2", (int64_t)stats.rejected_backpressure, 2);

    for (i = 0; i < 4; i++) {
        if (held[i] >= 0) close(held[i]);
    }
    sleep_ms(40);
    check_eq_i64("bp reactor drain clean", isurus_reactor_initiate_drain(&r, 1000), 0);
    pthread_join(srv_th, NULL);
    isurus_rnet_destroy(&r);
    pthread_mutex_destroy(&ctx.mu);
}

/* ============================================================================
 * Test 4: Graceful Shutdown Drain with 0 Dropped In-Flight Requests
 * ============================================================================ */

#define DRAIN_CLIENTS 8

typedef struct {
    uint16_t port;
    int      tid;
    int      ok;
} drain_client_arg_t;

static void* drain_client_fn(void* arg) {
    drain_client_arg_t* da = (drain_client_arg_t*)arg;
    int fd = connect_loopback(da->port, 3000);
    char req[256];
    char resp[512];
    char body[128];
    char expected[128];
    int rlen, st = 0;
    if (fd < 0) return NULL;
    rlen = snprintf(req, sizeof(req),
                    "GET /job/%d HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n",
                    da->tid);
    snprintf(expected, sizeof(expected), "DRAINED:/job/%d", da->tid);
    if (send_all(fd, req, (size_t)rlen) == 0 &&
        recv_http_response(fd, resp, sizeof(resp), &st, body, sizeof(body)) == 0 &&
        st == 200 && strcmp(body, expected) == 0) {
        da->ok = 1;
    }
    close(fd);
    return NULL;
}

static void test_graceful_drain(void) {
    isurus_rnet_config_t cfg = isurus_rnet_config_default();
    isurus_rnet_callbacks_t cb;
    server_ctx_t ctx;
    isurus_rnet_t r;
    pthread_t srv_th;
    pthread_t cli_th[DRAIN_CLIENTS];
    drain_client_arg_t dargs[DRAIN_CLIENTS];
    isurus_rnet_stats_t stats;
    int i, ok_total = 0;

    memset(&ctx, 0, sizeof(ctx));
    pthread_mutex_init(&ctx.mu, NULL);
    ctx.delay_mode = true;
    ctx.delay_ms = 120;

    memset(&cb, 0, sizeof(cb));
    cb.on_accept = srv_on_accept;
    cb.on_read = srv_on_read;
    cb.on_close = srv_on_close;
    cb.on_tick = srv_on_tick;
    cb.user_ctx = &ctx;

    cfg.max_conns = 32U;
    cfg.idle_timeout_ms = 5000;
    cfg.sweep_interval_ms = 20;
    cfg.tick_interval_ms = 15;

    check_eq_i64("drain reactor init", isurus_rnet_init(&r, &cfg, &cb), 0);
    check_eq_i64("drain reactor listen", isurus_rnet_listen(&r, "127.0.0.1", 0), 0);
    pthread_create(&srv_th, NULL, server_thread_fn, &r);

    for (i = 0; i < DRAIN_CLIENTS; i++) {
        dargs[i].port = isurus_rnet_port(&r);
        dargs[i].tid = i;
        dargs[i].ok = 0;
        pthread_create(&cli_th[i], NULL, drain_client_fn, &dargs[i]);
    }

    /* Wait until all 8 requests are actively in-flight on the server */
    for (i = 0; i < 100; i++) {
        isurus_rnet_get_stats(&r, &stats);
        if (stats.active_requests == DRAIN_CLIENTS) break;
        sleep_ms(5);
    }
    isurus_rnet_get_stats(&r, &stats);
    check_eq_i64("all 8 requests in-flight before drain", (int64_t)stats.active_requests, DRAIN_CLIENTS);

    /* Initiate graceful drain with generous timeout */
    check_eq_i64("isurus_reactor_initiate_drain returns 0",
                 isurus_reactor_initiate_drain(&r, 3000), 0);

    for (i = 0; i < DRAIN_CLIENTS; i++) {
        pthread_join(cli_th[i], NULL);
        ok_total += dargs[i].ok;
    }
    pthread_join(srv_th, NULL);

    check_eq_i64("graceful drain completed all 8 in-flight requests (0 dropped)", ok_total, DRAIN_CLIENTS);
    isurus_rnet_get_stats(&r, &stats);
    check_eq_i64("stats.active_requests == 0 after drain", (int64_t)stats.active_requests, 0);
    check_eq_i64("stats.requests_handled == 8 after drain", (int64_t)stats.requests_handled, DRAIN_CLIENTS);

    isurus_rnet_destroy(&r);
    pthread_mutex_destroy(&ctx.mu);
}

int main(void) {
    test_ring_buffer();
    test_32_clients_keepalive_and_idle();
    test_backpressure_limit();
    test_graceful_drain();

    printf("\nSUMMARY: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
