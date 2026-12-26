/*
 * bench/soak/tls_client_probe.c
 *
 * Exercises the exact packages/ffi_tls C ABI in runtime/isurus_rt.h:
 *   isurus_tls_connect, isurus_tls_send, isurus_tls_recv,
 *   isurus_tls_verify_status, isurus_tls_set_psk_len, isurus_tls_close
 *
 * Build:
 *   cc -std=c99 -O2 -Wall -Wextra -Werror -pthread -DISURUS_TLS_ENABLE_OPENSSL \
 *      -I runtime bench/soak/tls_client_probe.c -lssl -lcrypto -o tls_client_probe
 *
 * Note: For self-signed loopback certs, pass --verify=0 (runtime/isurus_rt.h
 * currently configures SSL_CTX_set_default_verify_paths without a custom CA arg).
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "isurus_rt.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static int cmp_double(const void* a, const void* b) {
    double da = *(const double*)a;
    double db = *(const double*)b;
    return (da > db) - (da < db);
}

int main(int argc, char** argv) {
    const char* host = "127.0.0.1";
    int port = 18443;
    int iterations = 100;
    bool verify_peer = false;
    int min_version = 772; /* TLS 1.3 */

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            iterations = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--verify") == 0 && i + 1 < argc) {
            verify_peer = atoi(argv[++i]) != 0;
        } else if (strcmp(argv[i], "--min-version") == 0 && i + 1 < argc) {
            min_version = atoi(argv[++i]);
        }
    }
    if (iterations < 1) iterations = 1;

    double* lats = (double*)calloc((size_t)iterations, sizeof(double));
    if (!lats) return 1;

    int ok = 0;
    int errors = 0;
    const char* req = "GET /chunked HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";

    double t_start = now_ms();
    for (int i = 0; i < iterations; i++) {
        uint64_t mark = isurus_arena_mark();
        double t0 = now_ms();
        int64_t sess = isurus_tls_connect(host, (int64_t)port, verify_peer, (int64_t)min_version);
        if (sess <= 0) {
            errors++;
            isurus_arena_reset(mark);
            continue;
        }
        (void)isurus_tls_set_psk_len(sess, 32);
        int64_t sent = isurus_tls_send(sess, req);
        isurus_str resp = isurus_tls_recv(sess, 4096);
        int64_t vstat = isurus_tls_verify_status(sess);
        int64_t closed = isurus_tls_close(sess);
        double dt = now_ms() - t0;

        bool body_ok = (resp != NULL && strstr(resp, "200 OK") != NULL);
        if (sent > 0 && closed == 0 && body_ok && (!verify_peer || vstat == 0)) {
            lats[ok++] = dt;
        } else {
            errors++;
        }
        isurus_arena_reset(mark);
    }
    double total_s = (now_ms() - t_start) / 1000.0;

    double p50 = 0.0, p95 = 0.0, p99 = 0.0;
    if (ok > 0) {
        qsort(lats, (size_t)ok, sizeof(double), cmp_double);
        p50 = lats[(size_t)(0.50 * (double)(ok - 1))];
        p95 = lats[(size_t)(0.95 * (double)(ok - 1))];
        p99 = lats[(size_t)(0.99 * (double)(ok - 1))];
    }
    free(lats);

    printf(
        "{\"ok\":%d,\"errors\":%d,\"duration_s\":%.4f,\"rps\":%.2f,\"p50_ms\":%.3f,\"p95_ms\":%.3f,\"p99_ms\":%.3f,\"verify_peer\":%s}\n",
        ok,
        errors,
        total_s,
        total_s > 0.0 ? ((double)ok / total_s) : 0.0,
        p50,
        p95,
        p99,
        verify_peer ? "true" : "false"
    );
    return errors > 0 ? 1 : 0;
}
