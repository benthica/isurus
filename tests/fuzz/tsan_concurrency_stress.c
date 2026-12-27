#define _GNU_SOURCE
/*
 * tsan_concurrency_stress.c — Strict ISO C99 ThreadSanitizer stress driver
 * exercising Isurus runtime synchronization primitives (rwlock).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#if defined(_WIN32)
int main(void) {
    printf("[tsan_concurrency_stress] SKIP (POSIX pthread TSan harness)\n");
    return 0;
}
#else
#include <pthread.h>
#include "isurus_tls_transport.h"

typedef struct {
    isurus_tls_tr_rwlock_t lock;
    uint64_t shared_counter;
    uint64_t read_sum;
} rwlock_stress_t;

typedef struct {
    rwlock_stress_t *ctx;
    int worker_id;
    int iters;
} rwlock_worker_arg_t;

static void *rwlock_worker(void *arg) {
    rwlock_worker_arg_t *w = (rwlock_worker_arg_t *)arg;
    uint64_t local = 0;
    for (int i = 0; i < w->iters; i++) {
        if ((i + w->worker_id) % 5 == 0) {
            isurus_tls_tr_wrlock(&w->ctx->lock);
            w->ctx->shared_counter += 1ULL;
            isurus_tls_tr_wrunlock(&w->ctx->lock);
        } else {
            isurus_tls_tr_rdlock(&w->ctx->lock);
            local += w->ctx->shared_counter;
            isurus_tls_tr_rdunlock(&w->ctx->lock);
        }
    }
    isurus_tls_tr_wrlock(&w->ctx->lock);
    w->ctx->read_sum += local;
    isurus_tls_tr_wrunlock(&w->ctx->lock);
    return NULL;
}

int main(void) {
    enum { N_THREADS = 8, N_ITERS = 2000 };
    rwlock_stress_t ctx;
    ctx.shared_counter = 0;
    ctx.read_sum = 0;
    if (isurus_tls_tr_rwlock_init(&ctx.lock) != 0) {
        fprintf(stderr, "rwlock_init failed\n");
        return 1;
    }

    pthread_t threads[N_THREADS];
    rwlock_worker_arg_t args[N_THREADS];
    for (int i = 0; i < N_THREADS; i++) {
        args[i].ctx = &ctx;
        args[i].worker_id = i;
        args[i].iters = N_ITERS;
        if (pthread_create(&threads[i], NULL, rwlock_worker, &args[i]) != 0) {
            fprintf(stderr, "pthread_create failed\n");
            return 1;
        }
    }
    for (int i = 0; i < N_THREADS; i++) {
        pthread_join(threads[i], NULL);
    }

    isurus_tls_tr_rwlock_destroy(&ctx.lock);
    if (ctx.shared_counter != (uint64_t)(N_THREADS * (N_ITERS / 5))) {
        fprintf(stderr, "unexpected counter: %llu\n",
                (unsigned long long)ctx.shared_counter);
        return 1;
    }
    printf("[tsan_concurrency_stress] PASS (%d threads x %d iters, counter=%llu)\n",
           N_THREADS, N_ITERS, (unsigned long long)ctx.shared_counter);
    return 0;
}
#endif
