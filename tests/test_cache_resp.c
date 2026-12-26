/*
 * Standalone strict ISO C99 ASan+UBSan test suite for runtime/isurus_cache_resp.h.
 *
 * Build & run (from repo root):
 *   cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
 *       -I runtime tests/test_cache_resp.c -o /tmp/test_cache_resp \
 *       && /tmp/test_cache_resp
 */
#include "isurus_cache_resp.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int g_pass = 0;
static int g_fail = 0;

static void check_true(const char *name, int cond) {
    if (cond) {
        printf("[PASS] %s\n", name);
        g_pass++;
    } else {
        printf("[FAIL] %s\n", name);
        g_fail++;
    }
}

static void check_eq_i64(const char *name, int64_t got, int64_t expected) {
    if (got == expected) {
        printf("[PASS] %s (got=%lld)\n", name, (long long)got);
        g_pass++;
    } else {
        printf("[FAIL] %s (got=%lld, expected=%lld)\n",
               name, (long long)got, (long long)expected);
        g_fail++;
    }
}

static void check_eq_sz(const char *name, size_t got, size_t expected) {
    if (got == expected) {
        printf("[PASS] %s (got=%lu)\n", name, (unsigned long)got);
        g_pass++;
    } else {
        printf("[FAIL] %s (got=%lu, expected=%lu)\n",
               name, (unsigned long)got, (unsigned long)expected);
        g_fail++;
    }
}

static void sleep_ms_exact(long ms) {
    struct timespec req;
    struct timespec rem;
    req.tv_sec = ms / 1000;
    req.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&req, &rem) == -1 && errno == EINTR) {
        req = rem;
    }
}

/* ---- Deterministic clock helper ---- */

static uint64_t fake_clock_fn(void *ctx) {
    return *(const uint64_t *)ctx;
}

/* ---- Test 1: LRU eviction order ---- */

static void test_lru_eviction_order(void) {
    isurus_lru_t c;
    isurus_lru_stats_t st;
    uint8_t buf[64];
    size_t len = 0;

    check_eq_i64("lru_init", isurus_lru_init(&c, 3, 0), ISURUS_CACHE_OK);

    check_eq_i64("put a", isurus_lru_put(&c, "a", 1, "1", 1, 0), ISURUS_CACHE_OK);
    check_eq_i64("put b", isurus_lru_put(&c, "b", 1, "2", 1, 0), ISURUS_CACHE_OK);
    check_eq_i64("put c", isurus_lru_put(&c, "c", 1, "3", 1, 0), ISURUS_CACHE_OK);

    /* Access 'a' -> order becomes [a (MRU), c, b (LRU)] */
    check_eq_i64("get a promotes", isurus_lru_get_copy(&c, "a", 1, buf, sizeof(buf), &len), ISURUS_CACHE_OK);
    check_true("get a value", len == 1 && buf[0] == '1');

    /* Insert 'd' -> should evict 'b' */
    check_eq_i64("put d evicts b", isurus_lru_put(&c, "d", 1, "4", 1, 0), ISURUS_CACHE_OK);
    check_eq_i64("b evicted", isurus_lru_get_copy(&c, "b", 1, buf, sizeof(buf), &len), ISURUS_CACHE_MISS);
    check_eq_i64("a still present", isurus_lru_get_copy(&c, "a", 1, buf, sizeof(buf), &len), ISURUS_CACHE_OK);

    /* Update 'c' -> promotes 'c', order becomes [c, a, d (LRU)] */
    check_eq_i64("update c", isurus_lru_put(&c, "c", 1, "33", 2, 0), ISURUS_CACHE_OK);
    check_eq_i64("put e evicts d", isurus_lru_put(&c, "e", 1, "5", 1, 0), ISURUS_CACHE_OK);
    check_eq_i64("d evicted", isurus_lru_get_copy(&c, "d", 1, buf, sizeof(buf), &len), ISURUS_CACHE_MISS);
    check_eq_i64("c updated value", isurus_lru_get_copy(&c, "c", 1, buf, sizeof(buf), &len), ISURUS_CACHE_OK);
    check_true("c len=2 val=33", len == 2 && memcmp(buf, "33", 2) == 0);

    /* Buffer too small check */
    check_eq_i64("buf too small", isurus_lru_get_copy(&c, "c", 1, buf, 1, &len), ISURUS_CACHE_ERR_BUF_SMALL);
    check_eq_sz("buf too small reports len", len, 2);

    /* Explicit delete */
    check_eq_i64("del c", isurus_lru_del(&c, "c", 1), 1);
    check_eq_i64("del c again", isurus_lru_del(&c, "c", 1), 0);

    isurus_lru_stats(&c, &st);
    check_eq_i64("lru evictions == 2", (int64_t)st.evictions, 2);
    check_eq_sz("lru live_entries == 2", st.live_entries, 2);
    check_eq_sz("lru live_bytes == 4", st.live_bytes, 4); /* a:1+1, e:1+1 */
    check_eq_i64("lru misses == 2", (int64_t)st.misses, 2);
    check_eq_i64("lru hits == 4", (int64_t)st.hits, 4);

    isurus_lru_destroy(&c);
}

/* ---- Test 2: Byte-cap eviction ---- */

static void test_byte_cap_eviction(void) {
    isurus_lru_t c;
    isurus_lru_stats_t st;
    uint8_t buf[64];
    size_t len = 0;

    check_eq_i64("bytecap init", isurus_lru_init(&c, 0, 16), ISURUS_CACHE_OK);

    /* k1:2 + v1:4 = 6 bytes */
    check_eq_i64("put k1", isurus_lru_put(&c, "k1", 2, "aaaa", 4, 0), ISURUS_CACHE_OK);
    /* k2:2 + v2:6 = 8 bytes (total 14) */
    check_eq_i64("put k2", isurus_lru_put(&c, "k2", 2, "bbbbbb", 6, 0), ISURUS_CACHE_OK);

    /* Oversized entry (2 + 15 = 17 > 16) rejected without evicting existing */
    check_eq_i64("put oversized", isurus_lru_put(&c, "k9", 2, "123456789012345", 15, 0),
                 ISURUS_CACHE_ERR_TOO_LARGE);
    isurus_lru_stats(&c, &st);
    check_eq_sz("oversized kept live_bytes", st.live_bytes, 14);
    check_eq_sz("oversized kept live_entries", st.live_entries, 2);

    /* Insert k3:2 + v3:4 = 6 bytes (14+6=20 > 16) -> evicts k1 (leaving 14 bytes) */
    check_eq_i64("put k3 evicts k1", isurus_lru_put(&c, "k3", 2, "cccccc", 6, 0), ISURUS_CACHE_OK);
    check_eq_i64("k1 evicted by bytes", isurus_lru_get_copy(&c, "k1", 2, buf, sizeof(buf), &len),
                 ISURUS_CACHE_MISS);
    check_eq_i64("k2 survives", isurus_lru_get_copy(&c, "k2", 2, buf, sizeof(buf), &len),
                 ISURUS_CACHE_OK);

    isurus_lru_stats(&c, &st);
    check_true("live_bytes <= max_bytes", st.live_bytes <= 16);
    check_eq_sz("live_bytes == 16", st.live_bytes, 16);
    check_eq_i64("bytecap evictions == 1", (int64_t)st.evictions, 1);

    /* Updating k2 to larger value evicts k3 (LRU tail) */
    check_eq_i64("update k2 larger", isurus_lru_put(&c, "k2", 2, "0123456789", 10, 0), ISURUS_CACHE_OK);
    check_eq_i64("k3 evicted on update", isurus_lru_get_copy(&c, "k3", 2, buf, sizeof(buf), &len),
                 ISURUS_CACHE_MISS);
    isurus_lru_stats(&c, &st);
    check_eq_sz("live_bytes after update == 12", st.live_bytes, 12);

    isurus_lru_clear(&c);
    isurus_lru_stats(&c, &st);
    check_eq_sz("clear live_entries == 0", st.live_entries, 0);
    check_eq_sz("clear live_bytes == 0", st.live_bytes, 0);

    isurus_lru_destroy(&c);
}

/* ---- Test 3: TTL expiry (fake clock + real monotonic clock) ---- */

static void test_ttl_expiry(void) {
    isurus_lru_t c;
    isurus_lru_stats_t st;
    uint64_t now_ms = 1000;
    uint8_t *val = NULL;
    size_t len = 0;

    check_eq_i64("ttl init", isurus_lru_init(&c, 16, 0), ISURUS_CACHE_OK);
    isurus_lru_set_clock(&c, fake_clock_fn, &now_ms);

    check_eq_i64("put persist", isurus_lru_put(&c, "p", 1, "keep", 4, 0), ISURUS_CACHE_OK);
    check_eq_i64("put short", isurus_lru_put(&c, "s", 1, "temp", 4, 50), ISURUS_CACHE_OK);
    check_eq_i64("put med", isurus_lru_put(&c, "m", 1, "mid", 3, 200), ISURUS_CACHE_OK);

    now_ms = 1049;
    check_eq_i64("short alive at 1049", isurus_lru_get_alloc(&c, "s", 1, &val, &len), ISURUS_CACHE_OK);
    check_true("short value", len == 4 && memcmp(val, "temp", 4) == 0);
    free(val);

    now_ms = 1050;
    check_eq_i64("short expired at 1050", isurus_lru_get_alloc(&c, "s", 1, &val, &len), ISURUS_CACHE_MISS);
    check_true("med still alive", isurus_lru_get_alloc(&c, "m", 1, &val, &len) == ISURUS_CACHE_OK);
    free(val);

    /* Advance past med TTL and purge explicitly */
    now_ms = 1250;
    check_eq_sz("purge_expired == 1", isurus_lru_purge_expired(&c), 1);
    check_eq_i64("persist still alive", isurus_lru_get_alloc(&c, "p", 1, &val, &len), ISURUS_CACHE_OK);
    free(val);

    isurus_lru_stats(&c, &st);
    check_eq_i64("ttl expirations == 2", (int64_t)st.expirations, 2);
    check_eq_sz("ttl live_entries == 1", st.live_entries, 1);

    /* Real monotonic clock test */
    isurus_lru_set_clock(&c, NULL, NULL);
    check_eq_i64("put real ttl", isurus_lru_put(&c, "rt", 2, "go", 2, 25), ISURUS_CACHE_OK);
    sleep_ms_exact(60);
    check_eq_i64("real ttl expired", isurus_lru_get_alloc(&c, "rt", 2, &val, &len), ISURUS_CACHE_MISS);

    isurus_lru_destroy(&c);
}

/* ---- Test 4: 6-thread concurrent get/put/del stress ---- */

#define STRESS_THREADS 6
#define STRESS_ITERS   2000

typedef struct {
    isurus_lru_t *cache;
    int           tid;
    int           errors;
} stress_arg_t;

static void *stress_worker(void *arg) {
    stress_arg_t *sa = (stress_arg_t *)arg;
    uint32_t rng = (uint32_t)(0x9e3779b9u * (uint32_t)(sa->tid + 1));
    int i;
    char key[32];
    char val[64];
    uint8_t out[64];

    for (i = 0; i < STRESS_ITERS; i++) {
        uint32_t k;
        int op;
        int klen;
        int vlen;
        size_t olen = 0;
        int rc;

        rng = rng * 1664525u + 1013904223u;
        k = rng % 128u;
        rng = rng * 1664525u + 1013904223u;
        op = (int)(rng % 10u);

        klen = snprintf(key, sizeof(key), "key:%u", (unsigned)k);
        if (klen < 0) {
            sa->errors++;
            break;
        }
        if (op < 5) {
            vlen = snprintf(val, sizeof(val), "val:%d:%d", sa->tid, i);
            rc = isurus_lru_put(sa->cache, key, (size_t)klen, val, (size_t)vlen,
                                (i % 7 == 0) ? 5 : 0);
            if (rc != ISURUS_CACHE_OK) {
                sa->errors++;
            }
        } else if (op < 8) {
            rc = isurus_lru_get_copy(sa->cache, key, (size_t)klen, out, sizeof(out), &olen);
            if (rc != ISURUS_CACHE_OK && rc != ISURUS_CACHE_MISS) {
                sa->errors++;
            }
        } else if (op == 8) {
            rc = isurus_lru_del(sa->cache, key, (size_t)klen);
            if (rc < 0) {
                sa->errors++;
            }
        } else {
            (void)isurus_lru_purge_expired(sa->cache);
        }
    }
    return NULL;
}

static void test_concurrent_stress(void) {
    isurus_lru_t c;
    isurus_lru_stats_t st;
    pthread_t threads[STRESS_THREADS];
    stress_arg_t args[STRESS_THREADS];
    int i;
    int total_errors = 0;

    check_eq_i64("stress init", isurus_lru_init(&c, 64, 4096), ISURUS_CACHE_OK);
    for (i = 0; i < STRESS_THREADS; i++) {
        args[i].cache = &c;
        args[i].tid = i;
        args[i].errors = 0;
        check_eq_i64("pthread_create", pthread_create(&threads[i], NULL, stress_worker, &args[i]), 0);
    }
    for (i = 0; i < STRESS_THREADS; i++) {
        pthread_join(threads[i], NULL);
        total_errors += args[i].errors;
    }
    isurus_lru_stats(&c, &st);
    check_eq_i64("stress zero errors", total_errors, 0);
    check_true("stress max_entries respected", st.live_entries <= 64);
    check_true("stress max_bytes respected", st.live_bytes <= 4096);
    check_true("stress recorded hits+misses", (st.hits + st.misses) > 0);

    isurus_lru_destroy(&c);
}

/* ---- Test 5: RESP2/RESP3 command encoding ---- */

static void test_resp_encoding(void) {
    uint8_t buf[256];
    size_t len = 0;
    const char *exp_get = "*2\r\n$3\r\nGET\r\n$5\r\nhello\r\n";
    const char *exp_set = "*3\r\n$3\r\nSET\r\n$3\r\nfoo\r\n$3\r\nbar\r\n";
    const char *exp_set_px = "*5\r\n$3\r\nSET\r\n$3\r\nfoo\r\n$3\r\nbar\r\n$2\r\nPX\r\n$4\r\n5000\r\n";
    const char *exp_del = "*2\r\n$3\r\nDEL\r\n$3\r\nfoo\r\n";
    const char *exp_exp = "*3\r\n$6\r\nEXPIRE\r\n$3\r\nfoo\r\n$2\r\n60\r\n";
    const char *exp_h3 = "*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n";
    const char *exp_h3_full =
        "*7\r\n$5\r\nHELLO\r\n$1\r\n3\r\n$4\r\nAUTH\r\n$4\r\nuser\r\n$4\r\npass\r\n$7\r\nSETNAME\r\n$6\r\nisurus\r\n";
    const uint8_t bin_val[5] = { 0x00, 0x0d, 0x0a, 0xff, 0x41 };
    const char exp_bin[] = "*3\r\n$3\r\nSET\r\n$1\r\nb\r\n$5\r\n\x00\r\n\xff" "A\r\n";

    check_eq_i64("enc GET", isurus_resp_encode_get(buf, sizeof(buf), &len, "hello", 5), ISURUS_RESP_OK);
    check_true("enc GET bytes", len == strlen(exp_get) && memcmp(buf, exp_get, len) == 0);

    check_eq_i64("enc SET", isurus_resp_encode_set(buf, sizeof(buf), &len, "foo", 3, "bar", 3, 0), ISURUS_RESP_OK);
    check_true("enc SET bytes", len == strlen(exp_set) && memcmp(buf, exp_set, len) == 0);

    check_eq_i64("enc SET PX", isurus_resp_encode_set(buf, sizeof(buf), &len, "foo", 3, "bar", 3, 5000), ISURUS_RESP_OK);
    check_true("enc SET PX bytes", len == strlen(exp_set_px) && memcmp(buf, exp_set_px, len) == 0);

    check_eq_i64("enc DEL", isurus_resp_encode_del(buf, sizeof(buf), &len, "foo", 3), ISURUS_RESP_OK);
    check_true("enc DEL bytes", len == strlen(exp_del) && memcmp(buf, exp_del, len) == 0);

    check_eq_i64("enc EXPIRE", isurus_resp_encode_expire(buf, sizeof(buf), &len, "foo", 3, 60), ISURUS_RESP_OK);
    check_true("enc EXPIRE bytes", len == strlen(exp_exp) && memcmp(buf, exp_exp, len) == 0);

    check_eq_i64("enc HELLO 3", isurus_resp_encode_hello3(buf, sizeof(buf), &len, NULL, NULL, NULL), ISURUS_RESP_OK);
    check_true("enc HELLO 3 bytes", len == strlen(exp_h3) && memcmp(buf, exp_h3, len) == 0);

    check_eq_i64("enc HELLO 3 auth+name",
                 isurus_resp_encode_hello3(buf, sizeof(buf), &len, "user", "pass", "isurus"), ISURUS_RESP_OK);
    check_true("enc HELLO 3 auth+name bytes", len == strlen(exp_h3_full) && memcmp(buf, exp_h3_full, len) == 0);

    /* Binary-safe SET */
    check_eq_i64("enc binary SET",
                 isurus_resp_encode_set(buf, sizeof(buf), &len, "b", 1, bin_val, sizeof(bin_val), 0),
                 ISURUS_RESP_OK);
    check_true("enc binary SET bytes",
               len == sizeof(exp_bin) - 1 && memcmp(buf, exp_bin, len) == 0);

    /* Buffer too small */
    check_eq_i64("enc buf small", isurus_resp_encode_get(buf, 5, &len, "hello", 5),
                 ISURUS_RESP_ERR_BUF_SMALL);
}

/* ---- Test 6: Pipelined RESP2/RESP3 reply parsing ---- */

static void test_resp_pipelined_parsing(void) {
    static const uint8_t stream[] =
        "+OK\r\n"
        "-ERR bad cmd\r\n"
        ":42\r\n"
        ":-9223372036854775808\r\n"
        "$5\r\nhello\r\n"
        "$-1\r\n"
        "*2\r\n+one\r\n:2\r\n"
        "*-1\r\n"
        "_\r\n"
        "#t\r\n"
        "#f\r\n"
        "%2\r\n+k1\r\n:1\r\n$2\r\nk2\r\n#t\r\n";
    size_t total_len = sizeof(stream) - 1;
    size_t off = 0;
    size_t consumed = 0;
    isurus_resp_value_t v;

    /* 1: +OK */
    check_eq_i64("parse +OK", isurus_resp_parse(stream + off, total_len - off, NULL, &v, &consumed), ISURUS_RESP_OK);
    check_true("is +OK", v.type == ISURUS_RESP_SIMPLE_STRING && v.v.str.len == 2 && memcmp(v.v.str.data, "OK", 2) == 0);
    isurus_resp_value_free(&v);
    off += consumed;

    /* 2: -ERR bad cmd */
    check_eq_i64("parse -ERR", isurus_resp_parse(stream + off, total_len - off, NULL, &v, &consumed), ISURUS_RESP_OK);
    check_true("is -ERR", v.type == ISURUS_RESP_ERROR && strcmp((char *)v.v.str.data, "ERR bad cmd") == 0);
    isurus_resp_value_free(&v);
    off += consumed;

    /* 3: :42 */
    check_eq_i64("parse :42", isurus_resp_parse(stream + off, total_len - off, NULL, &v, &consumed), ISURUS_RESP_OK);
    check_true("is :42", v.type == ISURUS_RESP_INTEGER && v.v.integer == 42);
    isurus_resp_value_free(&v);
    off += consumed;

    /* 4: INT64_MIN */
    check_eq_i64("parse INT64_MIN", isurus_resp_parse(stream + off, total_len - off, NULL, &v, &consumed), ISURUS_RESP_OK);
    check_true("is INT64_MIN", v.type == ISURUS_RESP_INTEGER && v.v.integer == INT64_MIN);
    isurus_resp_value_free(&v);
    off += consumed;

    /* 5: $5\r\nhello\r\n */
    check_eq_i64("parse bulk", isurus_resp_parse(stream + off, total_len - off, NULL, &v, &consumed), ISURUS_RESP_OK);
    check_true("is bulk hello", v.type == ISURUS_RESP_BULK_STRING && v.v.str.len == 5 && memcmp(v.v.str.data, "hello", 5) == 0);
    isurus_resp_value_free(&v);
    off += consumed;

    /* 6: $-1 */
    check_eq_i64("parse $-1", isurus_resp_parse(stream + off, total_len - off, NULL, &v, &consumed), ISURUS_RESP_OK);
    check_true("is null bulk", v.type == ISURUS_RESP_NULL);
    isurus_resp_value_free(&v);
    off += consumed;

    /* 7: *2 array */
    check_eq_i64("parse array", isurus_resp_parse(stream + off, total_len - off, NULL, &v, &consumed), ISURUS_RESP_OK);
    check_true("is array len=2", v.type == ISURUS_RESP_ARRAY && v.v.col.count == 2 &&
               v.v.col.items[0].type == ISURUS_RESP_SIMPLE_STRING &&
               v.v.col.items[1].type == ISURUS_RESP_INTEGER &&
               v.v.col.items[1].v.integer == 2);
    isurus_resp_value_free(&v);
    off += consumed;

    /* 8: *-1 */
    check_eq_i64("parse *-1", isurus_resp_parse(stream + off, total_len - off, NULL, &v, &consumed), ISURUS_RESP_OK);
    check_true("is null array", v.type == ISURUS_RESP_NULL);
    isurus_resp_value_free(&v);
    off += consumed;

    /* 9: _\r\n */
    check_eq_i64("parse _", isurus_resp_parse(stream + off, total_len - off, NULL, &v, &consumed), ISURUS_RESP_OK);
    check_true("is resp3 null", v.type == ISURUS_RESP_NULL);
    isurus_resp_value_free(&v);
    off += consumed;

    /* 10: #t */
    check_eq_i64("parse #t", isurus_resp_parse(stream + off, total_len - off, NULL, &v, &consumed), ISURUS_RESP_OK);
    check_true("is true", v.type == ISURUS_RESP_BOOL && v.v.boolean == 1);
    isurus_resp_value_free(&v);
    off += consumed;

    /* 11: #f */
    check_eq_i64("parse #f", isurus_resp_parse(stream + off, total_len - off, NULL, &v, &consumed), ISURUS_RESP_OK);
    check_true("is false", v.type == ISURUS_RESP_BOOL && v.v.boolean == 0);
    isurus_resp_value_free(&v);
    off += consumed;

    /* 12: %2 map */
    check_eq_i64("parse %2 map", isurus_resp_parse(stream + off, total_len - off, NULL, &v, &consumed), ISURUS_RESP_OK);
    check_true("is map count=2", v.type == ISURUS_RESP_MAP && v.v.col.count == 2 &&
               v.v.col.items[0].type == ISURUS_RESP_SIMPLE_STRING &&
               v.v.col.items[1].type == ISURUS_RESP_INTEGER &&
               v.v.col.items[2].type == ISURUS_RESP_BULK_STRING &&
               v.v.col.items[3].type == ISURUS_RESP_BOOL &&
               v.v.col.items[3].v.boolean == 1);
    isurus_resp_value_free(&v);
    off += consumed;

    check_eq_sz("consumed entire pipeline", off, total_len);

    /* Streaming incomplete check: every prefix of the map must return INCOMPLETE */
    {
        const uint8_t map_frame[] = "%2\r\n+k1\r\n:1\r\n$2\r\nk2\r\n#t\r\n";
        size_t mlen = sizeof(map_frame) - 1;
        size_t k;
        int all_inc = 1;
        for (k = 0; k < mlen; k++) {
            int rc = isurus_resp_parse(map_frame, k, NULL, &v, &consumed);
            if (rc != ISURUS_RESP_INCOMPLETE) {
                all_inc = 0;
                break;
            }
        }
        check_true("streaming all prefixes INCOMPLETE", all_inc);
    }
}

/* ---- Test 7: Malformed & oversized frame rejection ---- */

static void test_resp_reject_malformed_and_oversized(void) {
    isurus_resp_value_t v;
    size_t consumed = 0;
    isurus_resp_limits_t lim;

    const char *bad_syntax[] = {
        "?wat\r\n",
        "+bare_lf\n",
        "+bare\rcr\r\n",
        ":notanint\r\n",
        ":99999999999999999999999\r\n",
        ":-9223372036854775809\r\n",
        "_\x20\r\n",
        "#x\r\n",
        "#true\r\n",
        "$-2\r\n",
        "$3\r\nabcXX",
        "*-2\r\n",
        "%-1\r\n"
    };
    size_t i;
    for (i = 0; i < sizeof(bad_syntax) / sizeof(bad_syntax[0]); i++) {
        int rc = isurus_resp_parse((const uint8_t *)bad_syntax[i], strlen(bad_syntax[i]),
                                   NULL, &v, &consumed);
        check_true("reject malformed syntax", rc == ISURUS_RESP_ERR_SYNTAX);
    }

    /* Depth cap */
    lim = isurus_resp_default_limits();
    lim.max_depth = 3;
    {
        const uint8_t deep[] = "*1\r\n*1\r\n*1\r\n*1\r\n:1\r\n";
        check_eq_i64("reject depth overflow",
                     isurus_resp_parse(deep, sizeof(deep) - 1, &lim, &v, &consumed),
                     ISURUS_RESP_ERR_DEPTH);
    }

    /* Bulk length cap */
    lim = isurus_resp_default_limits();
    lim.max_bulk_len = 4;
    {
        const uint8_t big_bulk[] = "$5\r\n12345\r\n";
        check_eq_i64("reject oversized bulk",
                     isurus_resp_parse(big_bulk, sizeof(big_bulk) - 1, &lim, &v, &consumed),
                     ISURUS_RESP_ERR_LIMIT);
    }

    /* Collection length cap */
    lim = isurus_resp_default_limits();
    lim.max_collection_len = 2;
    {
        const uint8_t big_arr[] = "*3\r\n:1\r\n:2\r\n:3\r\n";
        check_eq_i64("reject oversized array",
                     isurus_resp_parse(big_arr, sizeof(big_arr) - 1, &lim, &v, &consumed),
                     ISURUS_RESP_ERR_LIMIT);
    }

    /* Line length cap */
    lim = isurus_resp_default_limits();
    lim.max_line_len = 4;
    {
        const uint8_t big_line[] = "+abcdef\r\n";
        check_eq_i64("reject oversized line",
                     isurus_resp_parse(big_line, sizeof(big_line) - 1, &lim, &v, &consumed),
                     ISURUS_RESP_ERR_LIMIT);
    }

    /* Cumulative allocation cap */
    lim = isurus_resp_default_limits();
    lim.max_alloc_bytes = 12;
    {
        const uint8_t over_alloc[] = "*1\r\n$10\r\n0123456789\r\n";
        check_eq_i64("reject alloc cap",
                     isurus_resp_parse(over_alloc, sizeof(over_alloc) - 1, &lim, &v, &consumed),
                     ISURUS_RESP_ERR_LIMIT);
    }
}

int main(void) {
    test_lru_eviction_order();
    test_byte_cap_eviction();
    test_ttl_expiry();
    test_concurrent_stress();
    test_resp_encoding();
    test_resp_pipelined_parsing();
    test_resp_reject_malformed_and_oversized();

    printf("\nSummary: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
