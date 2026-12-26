#include "isurus_rt.h"
#include "isurus_log_otel.h"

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

static void assert_not_contains(const char* haystack, const char* needle, const char* ctx) {
    if (haystack && strstr(haystack, needle)) {
        fprintf(stderr, "FAIL [%s]: unexpected substring:\n  %s\nin output:\n%s\n",
                ctx, needle, haystack);
        exit(1);
    }
}

static uint64_t fixed_clock_ms(void* ud) {
    (void)ud;
    return 1735200000123ULL;
}

typedef struct {
    char   lines[64][ISURUS_LOG_MAX_LINE];
    size_t count;
    int    verify_only;
    int    bad_format;
    int    leaked_secret;
} capture_sink_t;

static void capture_sink(
    isurus_log_level_t level,
    const char* json_line,
    size_t len,
    void* user_data
) {
    capture_sink_t* cap = (capture_sink_t*)user_data;
    (void)level;
    if (cap->verify_only) {
        if (len < 12u || strncmp(json_line, "{\"level\":", 9u) != 0 || json_line[len - 1u] != '}') {
            cap->bad_format++;
        }
        if (strstr(json_line, "super-secret-value") != NULL ||
            strstr(json_line, "tok_live_999") != NULL) {
            cap->leaked_secret++;
        }
        cap->count++;
        return;
    }
    if (cap->count < 64u) {
        size_t copy_len = (len < ISURUS_LOG_MAX_LINE - 1u) ? len : (ISURUS_LOG_MAX_LINE - 1u);
        memcpy(cap->lines[cap->count], json_line, copy_len);
        cap->lines[cap->count][copy_len] = '\0';
    }
    cap->count++;
}

static void test_traceparent_parse_format_child(void) {
    const char* valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const char* invalid_cases[] = {
        NULL,
        "",
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01", /* all-zero trace_id */
        "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01", /* all-zero span_id */
        "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", /* invalid version ff */
        "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", /* unsupported version 01 */
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0",  /* too short */
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-010",/* too long */
        "00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", /* bad sep */
        "00-4bf92f3577b34da6a3ce929d0e0e4736_00f067aa0ba902b7-01", /* bad sep */
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7_01", /* bad sep */
        "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01", /* uppercase hex */
        "00-4bf92f3577b34da6a3ce929d0e0e473g-00f067aa0ba902b7-01", /* non-hex */
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902bz-01"  /* non-hex */
    };
    isurus_trace_ctx_t ctx, child, fresh;
    char formatted[ISURUS_TRACEPARENT_BUF_LEN];
    char child_fmt[ISURUS_TRACEPARENT_BUF_LEN];
    size_t i;

    assert(isurus_trace_parse(valid_tp, &ctx) == ISURUS_LOG_OK);
    assert(isurus_trace_is_valid(&ctx) == 1);
    assert(ctx.version == 0x00u);
    assert(ctx.flags == 0x01u);
    assert(isurus_trace_format(&ctx, formatted) == ISURUS_LOG_OK);
    assert(strcmp(formatted, valid_tp) == 0);

    for (i = 0; i < sizeof(invalid_cases) / sizeof(invalid_cases[0]); i++) {
        assert(isurus_trace_parse(invalid_cases[i], &ctx) == ISURUS_LOG_ERR_TRACE);
        assert(isurus_trace_is_valid(&ctx) == 0);
    }

    /* Re-parse valid and derive child span */
    assert(isurus_trace_parse(valid_tp, &ctx) == ISURUS_LOG_OK);
    assert(isurus_trace_child(&ctx, &child) == ISURUS_LOG_OK);
    assert(isurus_trace_is_valid(&child) == 1);
    assert(child.version == ctx.version);
    assert(child.flags == ctx.flags);
    assert(memcmp(child.trace_id, ctx.trace_id, 16u) == 0);
    assert(memcmp(child.span_id, ctx.span_id, 8u) != 0);
    assert(isurus_trace_format(&child, child_fmt) == ISURUS_LOG_OK);
    assert(strlen(child_fmt) == ISURUS_TRACEPARENT_LEN);
    assert(strncmp(child_fmt, valid_tp, 36u) == 0);

    /* Fresh root trace */
    assert(isurus_trace_new(&fresh, 0x01u) == ISURUS_LOG_OK);
    assert(isurus_trace_is_valid(&fresh) == 1);
    assert(isurus_trace_format(&fresh, formatted) == ISURUS_LOG_OK);
    assert(strlen(formatted) == ISURUS_TRACEPARENT_LEN);

    printf("PASS test_traceparent_parse_format_child\n");
}

static void test_json_escaping_and_typed_fields(void) {
    const char* valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    isurus_trace_ctx_t ctx;
    isurus_log_field_t fields[7];
    char buf[ISURUS_LOG_MAX_LINE];
    char tiny[24];
    size_t len = 0u;
    int rc;

    assert(isurus_trace_parse(valid_tp, &ctx) == ISURUS_LOG_OK);

    fields[0] = isurus_log_str("esc", "a\"b\\c\nd\re\tf\bg\fh\x01i\x1fj");
    fields[1] = isurus_log_i64("delta", -42);
    fields[2] = isurus_log_u64("bytes", 9876543210ULL);
    fields[3] = isurus_log_f64("ratio", 3.25);
    fields[4] = isurus_log_f64("bad_f", NAN);
    fields[5] = isurus_log_bool("ok", 1);
    fields[6] = isurus_log_bool("dry_run", 0);

    rc = isurus_log_format_json(
        buf, sizeof(buf), ISURUS_LOG_INFO, 1735200000123ULL, &ctx,
        "req \"quoted\"\nline2\x07", fields, 7u, &len
    );
    assert(rc == ISURUS_LOG_OK);
    assert(len == strlen(buf));

    assert_contains(buf, "\"level\":\"INFO\"", "level");
    assert_contains(buf, "\"ts_ms\":1735200000123", "ts_ms");
    assert_contains(buf, "\"trace_id\":\"4bf92f3577b34da6a3ce929d0e0e4736\"", "trace_id");
    assert_contains(buf, "\"span_id\":\"00f067aa0ba902b7\"", "span_id");
    assert_contains(buf, "\"msg\":\"req \\\"quoted\\\"\\nline2\\u0007\"", "msg esc");
    assert_contains(buf, "\"esc\":\"a\\\"b\\\\c\\nd\\re\\tf\\bg\\fh\\u0001i\\u001fj\"", "field esc");
    assert_contains(buf, "\"delta\":-42", "i64");
    assert_contains(buf, "\"bytes\":9876543210", "u64");
    assert_contains(buf, "\"ratio\":3.25", "f64");
    assert_contains(buf, "\"bad_f\":null", "nan");
    assert_contains(buf, "\"ok\":true", "bool true");
    assert_contains(buf, "\"dry_run\":false", "bool false");

    /* Truncation safety */
    rc = isurus_log_format_json(
        tiny, sizeof(tiny), ISURUS_LOG_WARN, 1ULL, NULL, "hello world", NULL, 0u, &len
    );
    assert(rc == ISURUS_LOG_ERR_TRUNC);
    assert(len < sizeof(tiny));
    assert(tiny[len] == '\0');

    printf("PASS test_json_escaping_and_typed_fields\n");
}

static void test_pii_and_secret_redaction(void) {
    isurus_log_field_t fields[15];
    char buf[ISURUS_LOG_MAX_LINE];
    size_t len = 0u;
    const char* jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    int rc;

    fields[0]  = isurus_log_str("Authorization", "Basic abcdef");
    fields[1]  = isurus_log_str("password", "hunter2");
    fields[2]  = isurus_log_str("PASSWD", "s3cr3t");
    fields[3]  = isurus_log_str("Secret", "my_secret");
    fields[4]  = isurus_log_str("TOKEN", "tok_123");
    fields[5]  = isurus_log_str("api_key", "sk_live_abc");
    fields[6]  = isurus_log_str("ApiKey", "ak_live_xyz");
    fields[7]  = isurus_log_str("cookie", "sid=999");
    fields[8]  = isurus_log_str("Set-Cookie", "sid=888; HttpOnly");
    fields[9]  = isurus_log_str("PRIVATE_KEY", "-----BEGIN KEY-----");
    fields[10] = isurus_log_i64("SSN", 123456789);
    fields[11] = isurus_log_str("header_val", "Bearer my_bearer_token_42");
    fields[12] = isurus_log_str("lower_hdr", "bearer another_secret_99");
    fields[13] = isurus_log_str("raw_jwt", jwt);
    fields[14] = isurus_log_str("service", "billing-api");

    rc = isurus_log_format_json(
        buf, sizeof(buf), ISURUS_LOG_WARN, 42ULL, NULL,
        "auth failed with Bearer msg_secret_tok and jwt eyJhbGciOiJIUzI1NiJ9.eyJ1IjoxfQ.sig123 done",
        fields, 15u, &len
    );
    assert(rc == ISURUS_LOG_OK);

    assert_contains(buf, "\"Authorization\":\"[REDACTED]\"", "auth key");
    assert_contains(buf, "\"password\":\"[REDACTED]\"", "password key");
    assert_contains(buf, "\"PASSWD\":\"[REDACTED]\"", "passwd key");
    assert_contains(buf, "\"Secret\":\"[REDACTED]\"", "secret key");
    assert_contains(buf, "\"TOKEN\":\"[REDACTED]\"", "token key");
    assert_contains(buf, "\"api_key\":\"[REDACTED]\"", "api_key");
    assert_contains(buf, "\"ApiKey\":\"[REDACTED]\"", "apikey");
    assert_contains(buf, "\"cookie\":\"[REDACTED]\"", "cookie");
    assert_contains(buf, "\"Set-Cookie\":\"[REDACTED]\"", "set-cookie");
    assert_contains(buf, "\"PRIVATE_KEY\":\"[REDACTED]\"", "private_key");
    assert_contains(buf, "\"SSN\":\"[REDACTED]\"", "ssn");
    assert_contains(buf, "\"header_val\":\"[REDACTED]\"", "bearer value");
    assert_contains(buf, "\"lower_hdr\":\"[REDACTED]\"", "lower bearer value");
    assert_contains(buf, "\"raw_jwt\":\"[REDACTED]\"", "jwt value");
    assert_contains(buf, "\"service\":\"billing-api\"", "safe value");
    assert_contains(buf, "auth failed with [REDACTED] and jwt [REDACTED] done", "msg inline redaction");

    assert_not_contains(buf, "hunter2", "leak password");
    assert_not_contains(buf, "s3cr3t", "leak passwd");
    assert_not_contains(buf, "sk_live_abc", "leak api_key");
    assert_not_contains(buf, "123456789", "leak ssn");
    assert_not_contains(buf, "my_bearer_token_42", "leak bearer");
    assert_not_contains(buf, "another_secret_99", "leak lower bearer");
    assert_not_contains(buf, "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "leak jwt");
    assert_not_contains(buf, "msg_secret_tok", "leak msg bearer");
    assert_not_contains(buf, "sig123", "leak msg jwt");

    printf("PASS test_pii_and_secret_redaction\n");
}

static void test_level_filtering_and_ring_buffer(void) {
    capture_sink_t cap;
    isurus_logger_t logger;
    isurus_log_ring_t ring;
    char storage[3][256];
    char out[256];
    size_t len = 0u;

    memset(&cap, 0, sizeof(cap));
    assert(isurus_log_init(&logger, ISURUS_LOG_WARN, capture_sink, &cap) == ISURUS_LOG_OK);
    isurus_log_set_clock(&logger, fixed_clock_ms, NULL);

    assert(isurus_log_ring_init(&ring, &storage[0][0], 3u, 256u) == ISURUS_LOG_OK);
    isurus_log_set_ring(&logger, &ring);

    /* Filtered out */
    assert(isurus_log_write(&logger, ISURUS_LOG_DEBUG, NULL, "dbg", NULL, 0u) == ISURUS_LOG_OK);
    assert(isurus_log_write(&logger, ISURUS_LOG_INFO, NULL, "info", NULL, 0u) == ISURUS_LOG_OK);
    assert(cap.count == 0u);
    assert(isurus_log_ring_count(&logger) == 0u);

    /* Emitted (3 fill the ring, 2 drop) */
    assert(isurus_log_write(&logger, ISURUS_LOG_WARN, NULL, "m1", NULL, 0u) == ISURUS_LOG_OK);
    assert(isurus_log_write(&logger, ISURUS_LOG_ERROR, NULL, "m2", NULL, 0u) == ISURUS_LOG_OK);
    assert(isurus_log_write(&logger, ISURUS_LOG_WARN, NULL, "m3", NULL, 0u) == ISURUS_LOG_OK);
    assert(isurus_log_write(&logger, ISURUS_LOG_ERROR, NULL, "m4", NULL, 0u) == ISURUS_LOG_ERR_FULL);
    assert(isurus_log_write(&logger, ISURUS_LOG_ERROR, NULL, "m5", NULL, 0u) == ISURUS_LOG_ERR_FULL);

    assert(cap.count == 5u);
    assert(isurus_log_ring_count(&logger) == 3u);
    assert(isurus_log_ring_dropped(&logger) == 2u);

    assert(isurus_log_ring_pop(&logger, out, sizeof(out), &len) == ISURUS_LOG_OK);
    assert_contains(out, "\"msg\":\"m1\"", "ring fifo 1");
    assert_contains(out, "\"ts_ms\":1735200000123", "fixed clock");

    assert(isurus_log_ring_pop(&logger, out, sizeof(out), &len) == ISURUS_LOG_OK);
    assert_contains(out, "\"msg\":\"m2\"", "ring fifo 2");

    assert(isurus_log_ring_pop(&logger, out, sizeof(out), &len) == ISURUS_LOG_OK);
    assert_contains(out, "\"msg\":\"m3\"", "ring fifo 3");

    assert(isurus_log_ring_pop(&logger, out, sizeof(out), &len) == ISURUS_LOG_ERR_EMPTY);

    /* Lower min_level dynamically */
    isurus_log_set_level(&logger, ISURUS_LOG_DEBUG);
    assert(isurus_log_write(&logger, ISURUS_LOG_DEBUG, NULL, "dbg_now", NULL, 0u) == ISURUS_LOG_OK);
    assert(cap.count == 6u);
    assert(isurus_log_ring_count(&logger) == 1u);

    isurus_log_destroy(&logger);
    printf("PASS test_level_filtering_and_ring_buffer\n");
}

typedef struct {
    isurus_logger_t* logger;
    int tid;
    int iters;
} thread_arg_t;

#ifdef _WIN32
static DWORD WINAPI worker_fn(LPVOID argp) {
#else
static void* worker_fn(void* argp) {
#endif
    thread_arg_t* arg = (thread_arg_t*)argp;
    isurus_trace_ctx_t root, child;
    int i;

    assert(isurus_trace_new(&root, 0x01u) == ISURUS_LOG_OK);
    for (i = 0; i < arg->iters; i++) {
        isurus_log_field_t fields[3];
        assert(isurus_trace_child(&root, &child) == ISURUS_LOG_OK);
        fields[0] = isurus_log_i64("tid", arg->tid);
        fields[1] = isurus_log_i64("iter", i);
        fields[2] = isurus_log_str("secret", "super-secret-value");
        assert(isurus_log_write(
            arg->logger, ISURUS_LOG_INFO, &child,
            "worker step Bearer tok_live_999", fields, 3u
        ) == ISURUS_LOG_OK);
    }
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

static void test_concurrent_8_threads(void) {
    enum { NTHREADS = 8, ITERS = 250 };
    capture_sink_t cap;
    isurus_logger_t logger;
    thread_arg_t args[NTHREADS];
#ifdef _WIN32
    HANDLE threads[NTHREADS];
#else
    pthread_t threads[NTHREADS];
#endif
    int i;

    memset(&cap, 0, sizeof(cap));
    cap.verify_only = 1;
    assert(isurus_log_init(&logger, ISURUS_LOG_INFO, capture_sink, &cap) == ISURUS_LOG_OK);

    for (i = 0; i < NTHREADS; i++) {
        args[i].logger = &logger;
        args[i].tid = i;
        args[i].iters = ITERS;
#ifdef _WIN32
        threads[i] = CreateThread(NULL, 0, worker_fn, &args[i], 0, NULL);
        assert(threads[i] != NULL);
#else
        assert(pthread_create(&threads[i], NULL, worker_fn, &args[i]) == 0);
#endif
    }

    for (i = 0; i < NTHREADS; i++) {
#ifdef _WIN32
        WaitForSingleObject(threads[i], INFINITE);
        CloseHandle(threads[i]);
#else
        assert(pthread_join(threads[i], NULL) == 0);
#endif
    }

    assert(cap.count == (size_t)(NTHREADS * ITERS));
    assert(cap.bad_format == 0);
    assert(cap.leaked_secret == 0);

    isurus_log_destroy(&logger);
    printf("PASS test_concurrent_8_threads (%zu lines, 0 malformed, 0 leaked)\n", cap.count);
}

int main(void) {
    /* Confirm co-inclusion with isurus_rt.h works cleanly */
    isurus_log_level_t lvl = ISURUS_LOG_INFO;
    (void)lvl;

    test_traceparent_parse_format_child();
    test_json_escaping_and_typed_fields();
    test_pii_and_secret_redaction();
    test_level_filtering_and_ring_buffer();
    test_concurrent_8_threads();
    printf("ALL test_log_otel tests passed\n");
    return 0;
}
