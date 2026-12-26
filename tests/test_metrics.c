#include "isurus_metrics.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#  include <windows.h>
#else
#  include <pthread.h>
#endif

static void assert_contains(const char* haystack, const char* needle, const char* ctx) {
    if (!haystack || !strstr(haystack, needle)) {
        fprintf(stderr, "FAIL [%s]: expected substring:\n  %s\nin output:\n%s\n",
                ctx, needle, haystack ? haystack : "(null)");
        exit(1);
    }
}

static size_t count_occurrences(const char* haystack, const char* needle) {
    size_t count = 0;
    size_t nlen = strlen(needle);
    const char* p = haystack;
    while ((p = strstr(p, needle)) != NULL) {
        count++;
        p += nlen;
    }
    return count;
}

static void test_name_and_label_validation(void) {
    isurus_metrics_reg_t reg;
    isurus_metric_label_t bad_label_colon[] = { { "env:prod", "1" } };
    isurus_metric_label_t bad_label_digit[] = { { "1abc", "1" } };
    isurus_metric_label_t bad_label_dash[]  = { { "my-label", "1" } };
    isurus_metric_label_t dup_labels[]      = { { "env", "a" }, { "env", "b" } };
    isurus_metric_label_t reserved_le[]     = { { "le", "0.5" } };
    double buckets[] = { 0.1, 0.5, 1.0 };

    assert(isurus_metrics_init(&reg) == ISURUS_METRICS_OK);

    /* Valid metric names */
    assert(isurus_metrics_valid_name("http_requests_total") == 1);
    assert(isurus_metrics_valid_name(":leading_colon:ok_1") == 1);
    assert(isurus_metrics_valid_name("_leading_underscore") == 1);

    /* Invalid metric names */
    assert(isurus_metrics_valid_name(NULL) == 0);
    assert(isurus_metrics_valid_name("") == 0);
    assert(isurus_metrics_valid_name("9starts_with_digit") == 0);
    assert(isurus_metrics_valid_name("has-dash") == 0);
    assert(isurus_metrics_valid_name("has.dot") == 0);
    assert(isurus_metrics_valid_name("has space") == 0);
    assert(isurus_metrics_valid_name("has\nnewline") == 0);

    assert(isurus_metrics_counter(&reg, "", "help", NULL, 0) == NULL);
    assert(isurus_metrics_counter(&reg, "1bad", "help", NULL, 0) == NULL);
    assert(isurus_metrics_counter(&reg, "bad-name", "help", NULL, 0) == NULL);
    assert(isurus_metrics_gauge(&reg, "bad.name", "help", NULL, 0) == NULL);
    assert(isurus_metrics_histogram(&reg, "bad name", "help", NULL, 0, buckets, 3) == NULL);

    /* Invalid label names */
    assert(isurus_metrics_counter(&reg, "valid_a", "help", bad_label_colon, 1) == NULL);
    assert(isurus_metrics_counter(&reg, "valid_b", "help", bad_label_digit, 1) == NULL);
    assert(isurus_metrics_counter(&reg, "valid_c", "help", bad_label_dash, 1) == NULL);
    assert(isurus_metrics_counter(&reg, "valid_d", "help", dup_labels, 2) == NULL);

    /* Reserved 'le' label disallowed on histogram */
    assert(isurus_metrics_histogram(&reg, "valid_h", "help", reserved_le, 1, buckets, 3) == NULL);

    /* Type conflict rejected */
    assert(isurus_metrics_counter(&reg, "conflict_m", "help", NULL, 0) != NULL);
    assert(isurus_metrics_gauge(&reg, "conflict_m", "help", NULL, 0) == NULL);
    assert(isurus_metrics_histogram(&reg, "conflict_m", "help", NULL, 0, buckets, 3) == NULL);

    isurus_metrics_destroy(&reg);
    printf("PASS test_name_and_label_validation\n");
}

static void test_counter_and_gauge(void) {
    isurus_metrics_reg_t reg;
    isurus_metric_label_t l_get[]  = { { "path", "/health" }, { "method", "GET" } };
    isurus_metric_label_t l_post[] = { { "method", "POST" }, { "path", "/submit" } };
    isurus_metric_t* c_get;
    isurus_metric_t* c_get_dup;
    isurus_metric_t* c_post;
    isurus_metric_t* g;
    char* out;
    size_t len = 0;

    assert(isurus_metrics_init(&reg) == ISURUS_METRICS_OK);

    c_get = isurus_metrics_counter(&reg, "http_requests_total", "Total HTTP requests", l_get, 2);
    c_get_dup = isurus_metrics_counter(&reg, "http_requests_total", "ignored", l_get, 2);
    c_post = isurus_metrics_counter(&reg, "http_requests_total", NULL, l_post, 2);
    assert(c_get != NULL && c_get == c_get_dup && c_post != NULL && c_post != c_get);

    assert(isurus_counter_inc(c_get) == ISURUS_METRICS_OK);
    assert(isurus_counter_add(c_get, 4.0) == ISURUS_METRICS_OK);
    assert(isurus_counter_add(c_post, 2.5) == ISURUS_METRICS_OK);

    /* Monotonicity & invalid values */
    assert(isurus_counter_add(c_get, -1.0) == ISURUS_METRICS_ERR_VAL);
    assert(isurus_counter_add(c_get, NAN) == ISURUS_METRICS_ERR_VAL);
    assert(isurus_counter_add(c_get, INFINITY) == ISURUS_METRICS_ERR_VAL);
    assert(isurus_counter_get(c_get) == 5.0);

    /* Gauge */
    g = isurus_metrics_gauge(&reg, "active_connections", "Active connections", NULL, 0);
    assert(g != NULL);
    assert(isurus_gauge_set(g, 10.0) == ISURUS_METRICS_OK);
    assert(isurus_gauge_inc(g) == ISURUS_METRICS_OK);
    assert(isurus_gauge_dec(g) == ISURUS_METRICS_OK);
    assert(isurus_gauge_dec(g) == ISURUS_METRICS_OK);
    assert(isurus_gauge_set(g, -3.25) == ISURUS_METRICS_OK);
    assert(isurus_gauge_set(g, NAN) == ISURUS_METRICS_ERR_VAL);
    assert(isurus_gauge_get(g) == -3.25);

    /* Wrong-type ops */
    assert(isurus_gauge_inc(c_get) == ISURUS_METRICS_ERR_TYPE);
    assert(isurus_counter_inc(g) == ISURUS_METRICS_ERR_TYPE);

    out = isurus_metrics_render_alloc(&reg, &len);
    assert(out != NULL && len == strlen(out));

    /* Single HELP/TYPE per family */
    assert(count_occurrences(out, "# HELP http_requests_total ") == 1);
    assert(count_occurrences(out, "# TYPE http_requests_total counter\n") == 1);
    assert_contains(out, "http_requests_total{method=\"GET\",path=\"/health\"} 5\n", "counter_get");
    assert_contains(out, "http_requests_total{method=\"POST\",path=\"/submit\"} 2.5\n", "counter_post");
    assert_contains(out, "# HELP active_connections Active connections\n", "gauge_help");
    assert_contains(out, "# TYPE active_connections gauge\n", "gauge_type");
    assert_contains(out, "active_connections -3.25\n", "gauge_val");

    free(out);
    isurus_metrics_destroy(&reg);
    printf("PASS test_counter_and_gauge\n");
}

static void test_histogram_buckets(void) {
    isurus_metrics_reg_t reg;
    /* Intentionally unsorted with duplicate and +Inf */
    double raw_buckets[] = { 1.0, 0.1, 0.5, 0.5, INFINITY, NAN };
    isurus_metric_label_t labels[] = { { "service", "api" } };
    isurus_metric_t* h;
    char* out;
    size_t len = 0;

    assert(isurus_metrics_init(&reg) == ISURUS_METRICS_OK);
    h = isurus_metrics_histogram(
        &reg, "request_duration_seconds", "Request latency", labels, 1, raw_buckets, 6
    );
    assert(h != NULL);

    /* Exact boundary checks: 0.1 -> le=0.1; 0.5 -> le=0.5; 0.75 -> le=1; 2.5 -> +Inf */
    assert(isurus_histogram_observe(h, 0.05) == ISURUS_METRICS_OK);
    assert(isurus_histogram_observe(h, 0.1) == ISURUS_METRICS_OK);
    assert(isurus_histogram_observe(h, 0.5) == ISURUS_METRICS_OK);
    assert(isurus_histogram_observe(h, 0.75) == ISURUS_METRICS_OK);
    assert(isurus_histogram_observe(h, 2.5) == ISURUS_METRICS_OK);
    assert(isurus_histogram_observe(h, NAN) == ISURUS_METRICS_ERR_VAL);

    assert(isurus_histogram_count(h) == 5);
    assert(fabs(isurus_histogram_sum(h) - 3.9) < 1e-12);

    out = isurus_metrics_render_alloc(&reg, &len);
    assert(out != NULL && len == strlen(out));

    assert_contains(out, "# TYPE request_duration_seconds histogram\n", "hist_type");
    assert_contains(out, "request_duration_seconds_bucket{service=\"api\",le=\"0.1\"} 2\n", "hist_0_1");
    assert_contains(out, "request_duration_seconds_bucket{service=\"api\",le=\"0.5\"} 3\n", "hist_0_5");
    assert_contains(out, "request_duration_seconds_bucket{service=\"api\",le=\"1\"} 4\n", "hist_1");
    assert_contains(out, "request_duration_seconds_bucket{service=\"api\",le=\"+Inf\"} 5\n", "hist_inf");
    assert_contains(out, "request_duration_seconds_sum{service=\"api\"} 3.9\n", "hist_sum");
    assert_contains(out, "request_duration_seconds_count{service=\"api\"} 5\n", "hist_count");

    free(out);
    isurus_metrics_destroy(&reg);
    printf("PASS test_histogram_buckets\n");
}

static void test_escaping_and_injection_safety(void) {
    isurus_metrics_reg_t reg;
    isurus_metric_label_t labels[] = {
        { "msg", "quote\"here\\slash\nfake_metric 999" }
    };
    isurus_metric_t* c;
    char small[16];
    size_t needed;
    char* out;

    assert(isurus_metrics_init(&reg) == ISURUS_METRICS_OK);
    c = isurus_metrics_counter(
        &reg,
        "escaped_events_total",
        "Line one\\path\n# TYPE fake counter",
        labels,
        1
    );
    assert(c != NULL);
    assert(isurus_counter_inc(c) == ISURUS_METRICS_OK);

    /* Measure and truncation buffer safety */
    needed = isurus_metrics_render(&reg, NULL, 0);
    assert(needed > 0);
    assert(isurus_metrics_render(&reg, small, sizeof(small)) == needed);
    assert(small[sizeof(small) - 1] == '\0');

    out = isurus_metrics_render_alloc(&reg, NULL);
    assert(out != NULL);

    assert_contains(out, "# HELP escaped_events_total Line one\\\\path\\n# TYPE fake counter\n", "help_escape");
    assert_contains(
        out,
        "escaped_events_total{msg=\"quote\\\"here\\\\slash\\nfake_metric 999\"} 1\n",
        "label_escape"
    );
    /* Ensure injected metric did NOT appear on its own line */
    assert(strstr(out, "\nfake_metric 999") == NULL);

    free(out);
    isurus_metrics_destroy(&reg);
    printf("PASS test_escaping_and_injection_safety\n");
}

typedef struct {
    isurus_metric_t* counter;
    isurus_metric_t* gauge;
    isurus_metric_t* hist;
    int iters;
} thread_arg_t;

#ifdef _WIN32
static DWORD WINAPI worker_fn(LPVOID arg) {
    thread_arg_t* a = (thread_arg_t*)arg;
    int i;
    for (i = 0; i < a->iters; i++) {
        (void)isurus_counter_inc(a->counter);
        (void)isurus_gauge_inc(a->gauge);
        (void)isurus_histogram_observe(a->hist, (double)(i % 4) * 0.25);
    }
    return 0;
}
#else
static void* worker_fn(void* arg) {
    thread_arg_t* a = (thread_arg_t*)arg;
    int i;
    for (i = 0; i < a->iters; i++) {
        (void)isurus_counter_inc(a->counter);
        (void)isurus_gauge_inc(a->gauge);
        (void)isurus_histogram_observe(a->hist, (double)(i % 4) * 0.25);
    }
    return NULL;
}
#endif

static void test_concurrent_8_threads(void) {
    enum { NTHREADS = 8, ITERS = 5000 };
    isurus_metrics_reg_t reg;
    double buckets[] = { 0.25, 0.5, 1.0 };
    thread_arg_t arg;
    int i;

    assert(isurus_metrics_init(&reg) == ISURUS_METRICS_OK);
    arg.counter = isurus_metrics_counter(&reg, "concurrent_total", "Concurrent counter", NULL, 0);
    arg.gauge   = isurus_metrics_gauge(&reg, "concurrent_gauge", "Concurrent gauge", NULL, 0);
    arg.hist    = isurus_metrics_histogram(&reg, "concurrent_hist", "Concurrent hist", NULL, 0, buckets, 3);
    arg.iters   = ITERS;
    assert(arg.counter && arg.gauge && arg.hist);

#ifdef _WIN32
    {
        HANDLE threads[NTHREADS];
        for (i = 0; i < NTHREADS; i++) {
            threads[i] = CreateThread(NULL, 0, worker_fn, &arg, 0, NULL);
            assert(threads[i] != NULL);
        }
        WaitForMultipleObjects(NTHREADS, threads, TRUE, INFINITE);
        for (i = 0; i < NTHREADS; i++) {
            CloseHandle(threads[i]);
        }
    }
#else
    {
        pthread_t threads[NTHREADS];
        for (i = 0; i < NTHREADS; i++) {
            assert(pthread_create(&threads[i], NULL, worker_fn, &arg) == 0);
        }
        for (i = 0; i < NTHREADS; i++) {
            assert(pthread_join(threads[i], NULL) == 0);
        }
    }
#endif

    assert(isurus_counter_get(arg.counter) == (double)(NTHREADS * ITERS));
    assert(isurus_gauge_get(arg.gauge) == (double)(NTHREADS * ITERS));
    assert(isurus_histogram_count(arg.hist) == (uint64_t)(NTHREADS * ITERS));
    /* Average of {0.0, 0.25, 0.5, 0.75} is 0.375 */
    assert(fabs(isurus_histogram_sum(arg.hist) - (double)(NTHREADS * ITERS) * 0.375) < 1e-6);

    isurus_metrics_destroy(&reg);
    printf("PASS test_concurrent_8_threads (%d threads x %d iters = %d)\n",
           NTHREADS, ITERS, NTHREADS * ITERS);
}

int main(void) {
    test_name_and_label_validation();
    test_counter_and_gauge();
    test_histogram_buckets();
    test_escaping_and_injection_safety();
    test_concurrent_8_threads();
    printf("ALL METRICS TESTS PASSED\n");
    return 0;
}
