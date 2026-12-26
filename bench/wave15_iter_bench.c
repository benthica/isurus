#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    size_t malloc_calls;
    size_t bytes_allocated;
    size_t free_calls;
} AllocStats;

static void *tracked_malloc(AllocStats *st, size_t nbytes) {
    void *p = malloc(nbytes);
    if (!p) {
        fprintf(stderr, "out of memory allocating %zu bytes\n", nbytes);
        exit(1);
    }
    st->malloc_calls += 1;
    st->bytes_allocated += nbytes;
    return p;
}

static void tracked_free(AllocStats *st, void *p) {
    if (p) {
        st->free_calls += 1;
        free(p);
    }
}

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    if (da < db) return -1;
    if (da > db) return 1;
    return 0;
}

static double median_double(double *vals, size_t count) {
    qsort(vals, count, sizeof(double), cmp_double);
    if (count % 2 == 1) {
        return vals[count / 2];
    }
    return 0.5 * (vals[count / 2 - 1] + vals[count / 2]);
}

/*
 * 4-stage pipeline:
 *   1. skip(skip_n)
 *   2. filter(x % 3 != 0)
 *   3. map(x * 7 + 13)
 *   4. take(take_n) -> sum
 */
static int64_t pipeline_eager(
    const int64_t *input,
    size_t n,
    size_t skip_n,
    size_t take_n,
    AllocStats *stats
) {
    /* Stage 1: skip -> allocate skipped buffer */
    size_t s1_len = (skip_n < n) ? (n - skip_n) : 0;
    int64_t *s1 = (int64_t *)tracked_malloc(stats, (s1_len > 0 ? s1_len : 1) * sizeof(int64_t));
    for (size_t i = 0; i < s1_len; i++) {
        s1[i] = input[skip_n + i];
    }

    /* Stage 2: filter(x % 3 != 0) -> allocate filtered buffer */
    int64_t *s2 = (int64_t *)tracked_malloc(stats, (s1_len > 0 ? s1_len : 1) * sizeof(int64_t));
    size_t s2_len = 0;
    for (size_t i = 0; i < s1_len; i++) {
        int64_t v = s1[i];
        if ((v % 3) != 0) {
            s2[s2_len++] = v;
        }
    }
    tracked_free(stats, s1);

    /* Stage 3: map(x * 7 + 13) -> allocate mapped buffer */
    int64_t *s3 = (int64_t *)tracked_malloc(stats, (s2_len > 0 ? s2_len : 1) * sizeof(int64_t));
    for (size_t i = 0; i < s2_len; i++) {
        s3[i] = s2[i] * 7 + 13;
    }
    tracked_free(stats, s2);

    /* Stage 4: take(take_n) -> allocate taken buffer and sum */
    size_t s4_len = (take_n < s2_len) ? take_n : s2_len;
    int64_t *s4 = (int64_t *)tracked_malloc(stats, (s4_len > 0 ? s4_len : 1) * sizeof(int64_t));
    for (size_t i = 0; i < s4_len; i++) {
        s4[i] = s3[i];
    }
    tracked_free(stats, s3);

    int64_t sum = 0;
    for (size_t i = 0; i < s4_len; i++) {
        sum += s4[i];
    }
    tracked_free(stats, s4);
    return sum;
}

/*
 * Fused single-pass zero-allocation loop matching Isurus fused `.iter()` codegen.
 */
static int64_t pipeline_fused(
    const int64_t *input,
    size_t n,
    size_t skip_n,
    size_t take_n
) {
    int64_t sum = 0;
    size_t taken = 0;
    if (skip_n >= n || take_n == 0) {
        return 0;
    }
    for (size_t i = skip_n; i < n; i++) {
        int64_t v = input[i];
        if ((v % 3) != 0) {
            sum += v * 7 + 13;
            taken += 1;
            if (taken >= take_n) {
                break;
            }
        }
    }
    return sum;
}

static volatile int64_t g_sink = 0;

static void run_case(size_t n, size_t warmup, size_t iters) {
    size_t skip_n = n / 10;
    size_t take_n = n / 2;

    int64_t *data = (int64_t *)malloc(n * sizeof(int64_t));
    double *eager_times = (double *)malloc(iters * sizeof(double));
    double *fused_times = (double *)malloc(iters * sizeof(double));
    if (!data || !eager_times || !fused_times) {
        fprintf(stderr, "allocation failed\n");
        exit(1);
    }

    for (size_t i = 0; i < n; i++) {
        data[i] = (int64_t)i * 5 + 2;
    }

    /* Verify parity and collect exact allocation counts */
    AllocStats eager_stats;
    memset(&eager_stats, 0, sizeof(eager_stats));
    int64_t chk_eager = pipeline_eager(data, n, skip_n, take_n, &eager_stats);
    int64_t chk_fused = pipeline_fused(data, n, skip_n, take_n);
    if (chk_eager != chk_fused) {
        fprintf(stderr, "checksum mismatch for N=%zu: eager=%lld fused=%lld\n",
                n, (long long)chk_eager, (long long)chk_fused);
        exit(2);
    }

    /* Warmup */
    for (size_t i = 0; i < warmup; i++) {
        AllocStats ws;
        memset(&ws, 0, sizeof(ws));
        g_sink ^= pipeline_eager(data, n, skip_n, take_n, &ws);
        g_sink ^= pipeline_fused(data, n, skip_n, take_n);
    }

    /* Timed eager runs */
    for (size_t i = 0; i < iters; i++) {
        AllocStats run_stats;
        memset(&run_stats, 0, sizeof(run_stats));
        double t0 = now_ms();
        int64_t r = pipeline_eager(data, n, skip_n, take_n, &run_stats);
        double t1 = now_ms();
        g_sink ^= r;
        eager_times[i] = t1 - t0;
    }

    /* Timed fused runs */
    for (size_t i = 0; i < iters; i++) {
        double t0 = now_ms();
        int64_t r = pipeline_fused(data, n, skip_n, take_n);
        double t1 = now_ms();
        g_sink ^= r;
        fused_times[i] = t1 - t0;
    }

    double eager_med = median_double(eager_times, iters);
    double eager_min = eager_times[0];
    double eager_max = eager_times[iters - 1];
    double fused_med = median_double(fused_times, iters);
    double fused_min = fused_times[0];
    double fused_max = fused_times[iters - 1];

    double n_m = (double)n / 1e6;
    double eager_meps = (eager_med > 0.0) ? (n_m / (eager_med / 1000.0)) : 0.0;
    double fused_meps = (fused_med > 0.0) ? (n_m / (fused_med / 1000.0)) : 0.0;

    printf("{\"lang\":\"c99\",\"variant\":\"eager\",\"n\":%zu,\"iters\":%zu,"
           "\"median_ms\":%.4f,\"min_ms\":%.4f,\"max_ms\":%.4f,"
           "\"throughput_meps\":%.2f,\"malloc_calls\":%zu,\"bytes_allocated\":%zu,"
           "\"checksum\":%lld}\n",
           n, iters, eager_med, eager_min, eager_max, eager_meps,
           eager_stats.malloc_calls, eager_stats.bytes_allocated,
           (long long)chk_eager);

    printf("{\"lang\":\"c99\",\"variant\":\"fused\",\"n\":%zu,\"iters\":%zu,"
           "\"median_ms\":%.4f,\"min_ms\":%.4f,\"max_ms\":%.4f,"
           "\"throughput_meps\":%.2f,\"malloc_calls\":0,\"bytes_allocated\":0,"
           "\"checksum\":%lld}\n",
           n, iters, fused_med, fused_min, fused_max, fused_meps,
           (long long)chk_fused);

    free(data);
    free(eager_times);
    free(fused_times);
}

int main(void) {
    run_case(100000, 5, 50);
    run_case(1000000, 3, 20);
    return 0;
}
