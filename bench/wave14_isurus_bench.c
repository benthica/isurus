/*
 * Wave 14 Benchmark Harness — Strict ISO C99 (zero -lm, -Wall -Wextra -Werror -pthread)
 *
 * Benchmarks:
 *   1. tasks <workers> <num_tasks>
 *        Measures isurus_async_runtime.h work-stealing task throughput, steals,
 *        and single-task spawn+await round-trip latency percentiles (us).
 *   2. http-serve <port> <workers>
 *        Runs a real loopback HTTP/1.1 server on 127.0.0.1:<port> backed by
 *        isurus_async_runtime.h non-blocking TCP sockets and worker pool.
 *        Supports keep-alive and Connection: close.
 *   3. http-bench <port> <requests> <warmup>
 *        Drives a real loopback HTTP/1.1 server using isurus_http_client_live.h
 *        (Connection: close) and reports req/s and latency percentiles (us).
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>

#include "isurus_async_runtime.h"
#include "isurus_http_client_live.h"

/* -------------------------------------------------------------------------
 * Helpers
 * ------------------------------------------------------------------------- */

static int cmp_i64(const void* a, const void* b) {
    int64_t x = *(const int64_t*)a;
    int64_t y = *(const int64_t*)b;
    if (x < y) return -1;
    if (x > y) return 1;
    return 0;
}

static int64_t pct_i64(const int64_t* sorted, size_t n, int pct) {
    size_t idx;
    if (!sorted || n == 0) return 0;
    idx = (size_t)(((uint64_t)(n - 1) * (uint64_t)pct) / 100ULL);
    if (idx >= n) idx = n - 1;
    return sorted[idx];
}

/* -------------------------------------------------------------------------
 * Benchmark 1: Work-stealing async runtime task throughput & latency
 * ------------------------------------------------------------------------- */

typedef struct {
    int64_t value;
} bench_task_arg_t;

static void* bench_noop_task(void* arg, isurus_cancel_token_t* cancel) {
    bench_task_arg_t* t = (bench_task_arg_t*)arg;
    int64_t acc = t ? t->value : 0;
    (void)cancel;
    /* Tiny deterministic work to avoid pure empty-frame collapse */
    acc = acc * 6364136223846793005LL + 1442695040888963407LL;
    return (void*)(intptr_t)acc;
}

static int run_tasks_bench(size_t workers, size_t num_tasks) {
    isurus_async_runtime_t rt;
    isurus_task_handle_t* handles;
    bench_task_arg_t* args;
    isurus_async_stats_t stats;
    int64_t t0, t1;
    double elapsed_s, tps;
    size_t i;
    const size_t lat_samples = 500;
    int64_t* lats_ns;
    int64_t p50_us, p95_us, p99_us, max_us;

    if (workers == 0) workers = 1;
    if (num_tasks == 0) num_tasks = 10000;

    if (isurus_async_runtime_init(&rt, workers, 256U) != ISURUS_ASYNC_OK) {
        fprintf(stderr, "runtime init failed\n");
        return 1;
    }

    handles = (isurus_task_handle_t*)calloc(num_tasks, sizeof(isurus_task_handle_t));
    args = (bench_task_arg_t*)calloc(num_tasks, sizeof(bench_task_arg_t));
    lats_ns = (int64_t*)calloc(lat_samples, sizeof(int64_t));
    if (!handles || !args || !lats_ns) {
        free(handles);
        free(args);
        free(lats_ns);
        isurus_async_runtime_shutdown(&rt, 0);
        return 1;
    }

    for (i = 0; i < num_tasks; i++) {
        args[i].value = (int64_t)i;
    }

    /* Throughput: spawn all, join all */
    t0 = isurus_async_now_ns();
    for (i = 0; i < num_tasks; i++) {
        if (isurus_async_spawn(&rt, bench_noop_task, &args[i], NULL, &handles[i]) != ISURUS_ASYNC_OK) {
            fprintf(stderr, "spawn failed at %lu\n", (unsigned long)i);
            break;
        }
    }
    (void)isurus_async_join_all(handles, num_tasks, NULL, -1, NULL);
    t1 = isurus_async_now_ns();

    for (i = 0; i < num_tasks; i++) {
        isurus_task_handle_release(&handles[i]);
    }

    isurus_async_runtime_stats(&rt, &stats);
    elapsed_s = (double)(t1 - t0) / 1000000000.0;
    tps = (elapsed_s > 0.0) ? ((double)stats.completed / elapsed_s) : 0.0;

    /* Latency: sequential spawn + await */
    for (i = 0; i < lat_samples; i++) {
        isurus_task_handle_t h;
        bench_task_arg_t a;
        int64_t s0, s1;
        a.value = (int64_t)i;
        memset(&h, 0, sizeof(h));
        s0 = isurus_async_now_ns();
        if (isurus_async_spawn(&rt, bench_noop_task, &a, NULL, &h) == ISURUS_ASYNC_OK) {
            void* res = NULL;
            (void)isurus_async_await(&h, &res, -1, NULL);
            isurus_task_handle_release(&h);
        }
        s1 = isurus_async_now_ns();
        lats_ns[i] = s1 - s0;
    }
    qsort(lats_ns, lat_samples, sizeof(int64_t), cmp_i64);
    p50_us = pct_i64(lats_ns, lat_samples, 50) / 1000;
    p95_us = pct_i64(lats_ns, lat_samples, 95) / 1000;
    p99_us = pct_i64(lats_ns, lat_samples, 99) / 1000;
    max_us = lats_ns[lat_samples - 1] / 1000;

    isurus_async_runtime_shutdown(&rt, 1);

    printf("{\"bench\":\"async_tasks\",\"backend\":\"%s\",\"workers\":%lu,\"tasks\":%lu,"
           "\"completed\":%lu,\"steals\":%lu,\"elapsed_ms\":%.3f,\"tasks_per_sec\":%.1f,"
           "\"latency_samples\":%lu,\"p50_us\":%lld,\"p95_us\":%lld,\"p99_us\":%lld,\"max_us\":%lld}\n",
           ISURUS_ASYNC_BACKEND_NAME,
           (unsigned long)workers,
           (unsigned long)num_tasks,
           (unsigned long)stats.completed,
           (unsigned long)stats.steals,
           elapsed_s * 1000.0,
           tps,
           (unsigned long)lat_samples,
           (long long)p50_us,
           (long long)p95_us,
           (long long)p99_us,
           (long long)max_us);
    fflush(stdout);

    free(handles);
    free(args);
    free(lats_ns);
    return 0;
}

/* -------------------------------------------------------------------------
 * Benchmark 2: Live loopback HTTP/1.1 server on isurus_async_runtime.h
 * ------------------------------------------------------------------------- */

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

static const char HTTP_RESP_KA[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: application/json\r\n"
    "Content-Length: 37\r\n"
    "Connection: keep-alive\r\n"
    "\r\n"
    "{\"status\":\"ok\",\"engine\":\"isurus-c99\"}";

static const char HTTP_RESP_CLOSE[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: application/json\r\n"
    "Content-Length: 37\r\n"
    "Connection: close\r\n"
    "\r\n"
    "{\"status\":\"ok\",\"engine\":\"isurus-c99\"}";

typedef struct {
    isurus_async_sock_t cfd;
} conn_ctx_t;

static void* handle_http_conn(void* arg, isurus_cancel_token_t* cancel) {
    conn_ctx_t* ctx = (conn_ctx_t*)arg;
    isurus_async_sock_t cfd = ctx->cfd;
    char buf[4096];
    int status = ISURUS_ASYNC_OK;
    free(ctx);

    while (!g_stop) {
        size_t got = 0;
        int want_close = 0;
        const char* resp;
        size_t rlen;

        /* Read until header terminator "\r\n\r\n" */
        for (;;) {
            size_t nread = 0;
            status = isurus_async_tcp_read(
                cfd,
                buf + got,
                sizeof(buf) - 1 - got,
                &nread,
                5000,
                cancel
            );
            if (status != ISURUS_ASYNC_OK || nread == 0) {
                goto done;
            }
            got += nread;
            buf[got] = '\0';
            if (strstr(buf, "\r\n\r\n") != NULL) {
                break;
            }
            if (got + 1 >= sizeof(buf)) {
                goto done;
            }
        }

        if (strstr(buf, "Connection: close") != NULL ||
            strstr(buf, "connection: close") != NULL) {
            want_close = 1;
        }

        resp = want_close ? HTTP_RESP_CLOSE : HTTP_RESP_KA;
        rlen = want_close ? (sizeof(HTTP_RESP_CLOSE) - 1) : (sizeof(HTTP_RESP_KA) - 1);
        if (isurus_async_tcp_write_all(cfd, resp, rlen, 5000, cancel) != ISURUS_ASYNC_OK) {
            goto done;
        }
        if (want_close) {
            goto done;
        }
    }

done:
    isurus_async_close_sock(cfd);
    return NULL;
}

static int run_http_serve(uint16_t port, size_t workers) {
    isurus_async_runtime_t rt;
    isurus_async_sock_t lfd;
    uint16_t bound_port = 0;

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
#ifdef SIGPIPE
    signal(SIGPIPE, SIG_IGN);
#endif

    if (workers == 0) workers = 2;
    if (isurus_async_runtime_init(&rt, workers, 256U) != ISURUS_ASYNC_OK) {
        fprintf(stderr, "runtime init failed\n");
        return 1;
    }

    lfd = isurus_async_tcp_listen("127.0.0.1", port, 512, &bound_port);
    if (lfd == ISURUS_ASYNC_INVALID_SOCK) {
        fprintf(stderr, "listen failed\n");
        isurus_async_runtime_shutdown(&rt, 0);
        return 1;
    }

    printf("READY %u\n", (unsigned)bound_port);
    fflush(stdout);

    while (!g_stop) {
        int status = ISURUS_ASYNC_OK;
        isurus_async_sock_t cfd = isurus_async_tcp_accept(lfd, 250, NULL, &status);
        if (cfd == ISURUS_ASYNC_INVALID_SOCK) {
            if (status == ISURUS_ASYNC_TIMEOUT) continue;
            break;
        }
        {
            conn_ctx_t* ctx = (conn_ctx_t*)malloc(sizeof(conn_ctx_t));
            if (!ctx) {
                isurus_async_close_sock(cfd);
                continue;
            }
            ctx->cfd = cfd;
            if (isurus_async_spawn(&rt, handle_http_conn, ctx, NULL, NULL) != ISURUS_ASYNC_OK) {
                free(ctx);
                isurus_async_close_sock(cfd);
            }
        }
    }

    isurus_async_close_sock(lfd);
    isurus_async_runtime_shutdown(&rt, 0);
    return 0;
}

/* -------------------------------------------------------------------------
 * Benchmark 3: Live loopback HTTP/1.1 client using isurus_http_client_live.h
 * ------------------------------------------------------------------------- */

static int run_http_bench(uint16_t port, size_t requests, size_t warmup) {
    isurus_http_resp_t resp;
    int64_t* lats_ns;
    int64_t t0, t1;
    size_t i, ok = 0, fail = 0;
    double elapsed_s, rps;

    if (requests == 0) requests = 1000;
    lats_ns = (int64_t*)calloc(requests, sizeof(int64_t));
    if (!lats_ns) return 1;

    for (i = 0; i < warmup; i++) {
        (void)isurus_http_request("127.0.0.1", port, "GET", "/health", "", "", 0, 5000, &resp);
    }

    t0 = isurus_async_now_ns();
    for (i = 0; i < requests; i++) {
        int64_t s0 = isurus_async_now_ns();
        int rc = isurus_http_request("127.0.0.1", port, "GET", "/health", "", "", 0, 5000, &resp);
        int64_t s1 = isurus_async_now_ns();
        lats_ns[i] = s1 - s0;
        if (rc == 0 && resp.status_code == 200) {
            ok++;
        } else {
            fail++;
        }
    }
    t1 = isurus_async_now_ns();

    qsort(lats_ns, requests, sizeof(int64_t), cmp_i64);
    elapsed_s = (double)(t1 - t0) / 1000000000.0;
    rps = (elapsed_s > 0.0) ? ((double)ok / elapsed_s) : 0.0;

    printf("{\"bench\":\"c99_http_client_live\",\"port\":%u,\"requests\":%lu,"
           "\"ok\":%lu,\"fail\":%lu,\"elapsed_ms\":%.3f,\"req_per_sec\":%.1f,"
           "\"p50_us\":%lld,\"p95_us\":%lld,\"p99_us\":%lld,\"max_us\":%lld}\n",
           (unsigned)port,
           (unsigned long)requests,
           (unsigned long)ok,
           (unsigned long)fail,
           elapsed_s * 1000.0,
           rps,
           (long long)(pct_i64(lats_ns, requests, 50) / 1000),
           (long long)(pct_i64(lats_ns, requests, 95) / 1000),
           (long long)(pct_i64(lats_ns, requests, 99) / 1000),
           (long long)(lats_ns[requests - 1] / 1000));
    fflush(stdout);

    free(lats_ns);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s tasks <workers> <num_tasks> | http-serve <port> <workers> | http-bench <port> <requests> <warmup>\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "tasks") == 0) {
        size_t workers = (argc > 2) ? (size_t)strtoul(argv[2], NULL, 10) : 2U;
        size_t ntasks = (argc > 3) ? (size_t)strtoul(argv[3], NULL, 10) : 20000U;
        return run_tasks_bench(workers, ntasks);
    }
    if (strcmp(argv[1], "http-serve") == 0) {
        uint16_t port = (argc > 2) ? (uint16_t)strtoul(argv[2], NULL, 10) : 0U;
        size_t workers = (argc > 3) ? (size_t)strtoul(argv[3], NULL, 10) : 2U;
        return run_http_serve(port, workers);
    }
    if (strcmp(argv[1], "http-bench") == 0) {
        uint16_t port = (argc > 2) ? (uint16_t)strtoul(argv[2], NULL, 10) : 0U;
        size_t reqs = (argc > 3) ? (size_t)strtoul(argv[3], NULL, 10) : 1000U;
        size_t warmup = (argc > 4) ? (size_t)strtoul(argv[4], NULL, 10) : 50U;
        return run_http_bench(port, reqs, warmup);
    }
    fprintf(stderr, "unknown subcommand: %s\n", argv[1]);
    return 2;
}
