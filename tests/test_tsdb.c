#include "isurus_rt.h"
#include "isurus_tsdb.h"

#include <assert.h>
#include <float.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t d2u(double d) {
    uint64_t u = 0;
    memcpy(&u, &d, sizeof(u));
    return u;
}

static double u2d(uint64_t u) {
    double d = 0.0;
    memcpy(&d, &u, sizeof(d));
    return d;
}

static double abs_diff(double a, double b) {
    return (a >= b) ? (a - b) : (b - a);
}

static void assert_roundtrip_exact(const isurus_tsdb_sample_t* samples,
                                   size_t n,
                                   const char* label) {
    isurus_tsdb_chunk_t ch;
    isurus_tsdb_decoder_t dec;
    size_t i;
    int64_t ts = 0;
    double val = 0.0;
    int rc;

    assert(isurus_tsdb_chunk_init(&ch, 64u) == ISURUS_TSDB_OK);
    for (i = 0; i < n; i++) {
        rc = isurus_tsdb_chunk_append(&ch, samples[i].ts, samples[i].value);
        assert(rc == ISURUS_TSDB_OK);
    }
    assert(ch.count == n);

    assert(isurus_tsdb_decoder_init(&dec, &ch) == ISURUS_TSDB_OK);
    for (i = 0; i < n; i++) {
        rc = isurus_tsdb_decoder_next(&dec, &ts, &val);
        assert(rc == ISURUS_TSDB_OK);
        assert(ts == samples[i].ts);
        assert(d2u(val) == d2u(samples[i].value));
    }
    assert(isurus_tsdb_decoder_next(&dec, &ts, &val) == ISURUS_TSDB_EOF);

    printf("PASS roundtrip_%s (n=%lu, raw=%luB, comp=%luB, ratio=%.2f%%)\n",
           label,
           (unsigned long)n,
           (unsigned long)isurus_tsdb_chunk_raw_bytes(&ch),
           (unsigned long)isurus_tsdb_chunk_compressed_bytes(&ch),
           isurus_tsdb_chunk_compression_ratio(&ch) * 100.0);

    isurus_tsdb_chunk_destroy(&ch);
}

static void test_bitbuf_bounds_and_widths(void) {
    isurus_tsdb_bitbuf_t bb;
    uint8_t fixed[4];
    uint8_t b = 0;
    uint64_t v = 0;

    /* Owned growable buffer: test unaligned widths 1..64 */
    assert(isurus_tsdb_bitbuf_init(&bb, 1u) == ISURUS_TSDB_OK);
    assert(isurus_tsdb_bitbuf_write_bit(&bb, 1u) == ISURUS_TSDB_OK);
    assert(isurus_tsdb_bitbuf_write_bits(&bb, 0x15ULL, 5u) == ISURUS_TSDB_OK);
    assert(isurus_tsdb_bitbuf_write_bits(&bb, 0xDEADBEEFCAFEBABEULL, 64u) == ISURUS_TSDB_OK);
    assert(isurus_tsdb_bitbuf_write_bits(&bb, 0x7FFULL, 11u) == ISURUS_TSDB_OK);
    assert(isurus_tsdb_bitbuf_write_bits(&bb, 0x123456789ULL, 33u) == ISURUS_TSDB_OK);
    assert(bb.bit_len == 1u + 5u + 64u + 11u + 33u);

    isurus_tsdb_bitbuf_reset_read(&bb);
    assert(isurus_tsdb_bitbuf_read_bit(&bb, &b) == ISURUS_TSDB_OK && b == 1u);
    assert(isurus_tsdb_bitbuf_read_bits(&bb, 5u, &v) == ISURUS_TSDB_OK && v == 0x15ULL);
    assert(isurus_tsdb_bitbuf_read_bits(&bb, 64u, &v) == ISURUS_TSDB_OK && v == 0xDEADBEEFCAFEBABEULL);
    assert(isurus_tsdb_bitbuf_read_bits(&bb, 11u, &v) == ISURUS_TSDB_OK && v == 0x7FFULL);
    assert(isurus_tsdb_bitbuf_read_bits(&bb, 33u, &v) == ISURUS_TSDB_OK && v == 0x123456789ULL);
    /* Reading past end returns TRUNC */
    assert(isurus_tsdb_bitbuf_read_bit(&bb, &b) == ISURUS_TSDB_ERR_TRUNC);
    assert(isurus_tsdb_bitbuf_read_bits(&bb, 1u, &v) == ISURUS_TSDB_ERR_TRUNC);
    isurus_tsdb_bitbuf_destroy(&bb);

    /* Fixed buffer overflow protection */
    assert(isurus_tsdb_bitbuf_init_fixed(&bb, fixed, sizeof(fixed)) == ISURUS_TSDB_OK);
    assert(isurus_tsdb_bitbuf_write_bits(&bb, 0xAABBCCDDULL, 32u) == ISURUS_TSDB_OK);
    assert(isurus_tsdb_bitbuf_write_bit(&bb, 1u) == ISURUS_TSDB_ERR_FULL);
    assert(isurus_tsdb_bitbuf_write_bits(&bb, 0x1ULL, 1u) == ISURUS_TSDB_ERR_FULL);
    isurus_tsdb_bitbuf_destroy(&bb);

    /* Invalid reader args */
    assert(isurus_tsdb_bitbuf_init_reader(&bb, fixed, 2u, 17u) == ISURUS_TSDB_ERR_ARG);
    printf("PASS test_bitbuf_bounds_and_widths\n");
}

static void test_gorilla_roundtrips(void) {
    isurus_tsdb_sample_t buf[512];
    size_t i;

    /* 1. Constant values & constant interval */
    for (i = 0; i < 512; i++) {
        buf[i].ts = 1700000000LL + (int64_t)(i * 10u);
        buf[i].value = 42.5;
    }
    assert_roundtrip_exact(buf, 512, "constant");

    /* 2. Linear values & constant interval */
    for (i = 0; i < 512; i++) {
        buf[i].ts = 1700000000LL + (int64_t)(i * 60u);
        buf[i].value = 100.0 + (double)i * 0.25;
    }
    assert_roundtrip_exact(buf, 512, "linear");

    /* 3. Jittery timestamps exercising all DoD buckets (0, 7b, 9b, 12b, 32b, 64b) */
    {
        static const int64_t dods[] = {
            0, 1, -1, 64, -63, 65, -64, 256, -255,
            257, -256, 2048, -2047, 2049, -2048,
            1000000LL, -500000LL, 2147483647LL, -1000000000LL,
            0, 3, -2
        };
        int64_t ts = 1700000000LL;
        int64_t delta = 1000000000LL; /* large baseline so negative DoDs stay monotonic */
        uint64_t seed = 0x9e3779b97f4a7c15ULL;
        size_t nd = sizeof(dods) / sizeof(dods[0]);

        buf[0].ts = ts;
        buf[0].value = 0.0;
        ts += delta;
        buf[1].ts = ts;
        buf[1].value = 1.5;

        for (i = 2; i < 256; i++) {
            int64_t d = dods[(i - 2u) % nd];
            if (i == 50) {
                /* Force 64-bit DoD (> INT32_MAX) */
                d = 3000000000LL;
            }
            delta += d;
            if (delta < 0) delta = 0;
            ts += delta;
            buf[i].ts = ts;
            /* Deterministic pseudo-random jittery double */
            seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
            buf[i].value = 50.0 + (double)((int64_t)(seed >> 48) - 32768) * 0.001;
        }
        assert_roundtrip_exact(buf, 256, "jittery_all_dod");
    }

    /* 4. Negative numbers, -0.0 vs +0.0, subnormals, Inf, NaN */
    {
        size_t k = 0;
        buf[k].ts = -1000LL; buf[k].value = 0.0; k++;
        buf[k].ts = -990LL;  buf[k].value = u2d(0x8000000000000000ULL); k++; /* -0.0 */
        buf[k].ts = -980LL;  buf[k].value = -1.23456789012345; k++;
        buf[k].ts = -970LL;  buf[k].value = -1e100; k++;
        buf[k].ts = -960LL;  buf[k].value = DBL_MIN; k++;
        buf[k].ts = -950LL;  buf[k].value = DBL_MIN * 0.5; k++; /* subnormal */
        buf[k].ts = -940LL;  buf[k].value = u2d(0x0000000000000001ULL); k++; /* min positive subnormal */
        buf[k].ts = -930LL;  buf[k].value = u2d(0x8000000000000001ULL); k++; /* min negative subnormal */
        buf[k].ts = -920LL;  buf[k].value = u2d(0x7FF0000000000000ULL); k++; /* +Inf */
        buf[k].ts = -910LL;  buf[k].value = u2d(0xFFF0000000000000ULL); k++; /* -Inf */
        buf[k].ts = -900LL;  buf[k].value = u2d(0x7FF8000000000042ULL); k++; /* NaN with payload */
        buf[k].ts = -890LL;  buf[k].value = DBL_MAX; k++;
        buf[k].ts = -880LL;  buf[k].value = -DBL_MAX; k++;
        assert_roundtrip_exact(buf, k, "special_floats");
    }
}

static void test_compression_ratio(void) {
    isurus_tsdb_series_t s;
    size_t i;
    const size_t n = 1000;
    size_t raw_bytes;
    size_t comp_bytes;
    double ratio;

    assert(isurus_tsdb_series_init(&s, 1024u) == ISURUS_TSDB_OK);
    for (i = 0; i < n; i++) {
        /* Typical telemetry: regular 10s cadence, small quantized changes & plateaus */
        int64_t ts = 1700000000LL + (int64_t)(i * 10u);
        double cpu = 32.0 + (double)((i / 5u) % 8u) * 0.5;
        assert(isurus_tsdb_series_append(&s, ts, cpu) == ISURUS_TSDB_OK);
    }

    raw_bytes = isurus_tsdb_series_raw_bytes(&s);
    comp_bytes = isurus_tsdb_series_compressed_bytes(&s);
    ratio = (double)comp_bytes / (double)raw_bytes;
    assert(raw_bytes == n * 16u);
    assert(ratio < 0.40);

    printf("PASS test_compression_ratio (n=%lu, raw=%luB, comp=%luB, ratio=%.2f%% < 40%%)\n",
           (unsigned long)n,
           (unsigned long)raw_bytes,
           (unsigned long)comp_bytes,
           ratio * 100.0);

    isurus_tsdb_series_destroy(&s);
}

static void test_series_ooo_query_and_rollup(void) {
    isurus_tsdb_series_t s;
    isurus_tsdb_sample_t out[64];
    isurus_tsdb_bucket_t buckets[16];
    size_t count = 0;
    size_t bcount = 0;
    size_t i;

    /* Small chunk capacity (4) to exercise multi-chunk storage & pruning */
    assert(isurus_tsdb_series_init(&s, 4u) == ISURUS_TSDB_OK);

    /* Bucket 0: [100, 110) -> ts=100(10), 102(20), 105(30), 108(40) */
    assert(isurus_tsdb_series_append(&s, 100, 10.0) == ISURUS_TSDB_OK);
    assert(isurus_tsdb_series_append(&s, 102, 20.0) == ISURUS_TSDB_OK);
    assert(isurus_tsdb_series_append(&s, 105, 30.0) == ISURUS_TSDB_OK);
    assert(isurus_tsdb_series_append(&s, 108, 40.0) == ISURUS_TSDB_OK);
    /* Out-of-order rejected across chunk boundary */
    assert(isurus_tsdb_series_append(&s, 107, 99.0) == ISURUS_TSDB_ERR_OOO);

    /* Bucket 1: [110, 120) -> ts=110(50), 115(70) */
    assert(isurus_tsdb_series_append(&s, 110, 50.0) == ISURUS_TSDB_OK);
    assert(isurus_tsdb_series_append(&s, 115, 70.0) == ISURUS_TSDB_OK);
    /* Out-of-order rejected within chunk */
    assert(isurus_tsdb_series_append(&s, 114, 1.0) == ISURUS_TSDB_ERR_OOO);

    /* Bucket 2: [120, 130) -> empty (gap) */
    /* Bucket 3: [130, 140) -> single sample ts=132(100) */
    assert(isurus_tsdb_series_append(&s, 132, 100.0) == ISURUS_TSDB_OK);
    assert(s.num_chunks == 2u);
    assert(s.total_samples == 7u);

    /* Time-range query [105, 115] -> 105, 108, 110, 115 */
    assert(isurus_tsdb_series_query(&s, 105, 115, out, 64, &count) == ISURUS_TSDB_OK);
    assert(count == 4u);
    assert(out[0].ts == 105 && out[0].value == 30.0);
    assert(out[1].ts == 108 && out[1].value == 40.0);
    assert(out[2].ts == 110 && out[2].value == 50.0);
    assert(out[3].ts == 115 && out[3].value == 70.0);

    /* Empty range query */
    assert(isurus_tsdb_series_query(&s, 120, 129, out, 64, &count) == ISURUS_TSDB_OK);
    assert(count == 0u);

    /* Rollups over [100, 139] with bucket_width = 10 */
    assert(isurus_tsdb_series_rollup(&s, 100, 139, 10, ISURUS_TSDB_AGG_MIN,
                                     buckets, 16, &bcount) == ISURUS_TSDB_OK);
    assert(bcount == 3u);
    assert(buckets[0].bucket_start == 100 && buckets[0].count == 4u && buckets[0].value == 10.0);
    assert(buckets[1].bucket_start == 110 && buckets[1].count == 2u && buckets[1].value == 50.0);
    assert(buckets[2].bucket_start == 130 && buckets[2].count == 1u && buckets[2].value == 100.0);

    assert(isurus_tsdb_series_rollup(&s, 100, 139, 10, ISURUS_TSDB_AGG_MAX,
                                     buckets, 16, &bcount) == ISURUS_TSDB_OK);
    assert(bcount == 3u && buckets[0].value == 40.0 && buckets[1].value == 70.0 && buckets[2].value == 100.0);

    assert(isurus_tsdb_series_rollup(&s, 100, 139, 10, ISURUS_TSDB_AGG_SUM,
                                     buckets, 16, &bcount) == ISURUS_TSDB_OK);
    assert(bcount == 3u && buckets[0].value == 100.0 && buckets[1].value == 120.0 && buckets[2].value == 100.0);

    assert(isurus_tsdb_series_rollup(&s, 100, 139, 10, ISURUS_TSDB_AGG_AVG,
                                     buckets, 16, &bcount) == ISURUS_TSDB_OK);
    assert(bcount == 3u && buckets[0].value == 25.0 && buckets[1].value == 60.0 && buckets[2].value == 100.0);

    assert(isurus_tsdb_series_rollup(&s, 100, 139, 10, ISURUS_TSDB_AGG_COUNT,
                                     buckets, 16, &bcount) == ISURUS_TSDB_OK);
    assert(bcount == 3u && buckets[0].value == 4.0 && buckets[1].value == 2.0 && buckets[2].value == 1.0);

    assert(isurus_tsdb_series_rollup(&s, 100, 139, 10, ISURUS_TSDB_AGG_RATE,
                                     buckets, 16, &bcount) == ISURUS_TSDB_OK);
    assert(bcount == 3u);
    /* Bucket 0: (40 - 10) / (108 - 100) = 3.75 */
    assert(abs_diff(buckets[0].value, 3.75) < 1e-12);
    /* Bucket 1: (70 - 50) / (115 - 110) = 4.0 */
    assert(abs_diff(buckets[1].value, 4.0) < 1e-12);
    /* Bucket 2: single sample -> 0.0 */
    assert(buckets[2].value == 0.0);

    /* Ensure query buffer limit returns ERR_FULL cleanly */
    assert(isurus_tsdb_series_query(&s, 100, 139, out, 2, &count) == ISURUS_TSDB_ERR_FULL);
    assert(count == 2u);

    for (i = 0; i < bcount; i++) {
        assert(buckets[i].bucket_end == buckets[i].bucket_start + 10);
    }

    isurus_tsdb_series_destroy(&s);
    printf("PASS test_series_ooo_query_and_rollup\n");
}

static void test_truncated_stream_errors(void) {
    isurus_tsdb_chunk_t ch;
    isurus_tsdb_decoder_t dec;
    size_t i;
    size_t trunc_bits;
    int saw_trunc = 0;

    assert(isurus_tsdb_chunk_init(&ch, 64u) == ISURUS_TSDB_OK);
    for (i = 0; i < 32; i++) {
        assert(isurus_tsdb_chunk_append(&ch,
                                        1700000000LL + (int64_t)(i * 15u + (i % 3u)),
                                        12.5 + (double)i * 0.75) == ISURUS_TSDB_OK);
    }

    /* Every strict prefix length must fail cleanly with TRUNC or CORRUPT */
    for (trunc_bits = 0; trunc_bits < ch.bits.bit_len; trunc_bits++) {
        size_t bytes = (trunc_bits + 7u) / 8u;
        int64_t ts = 0;
        double val = 0.0;
        int rc;

        assert(isurus_tsdb_decoder_init_raw(&dec, ch.bits.data, bytes,
                                            trunc_bits, ch.count) == ISURUS_TSDB_OK);
        while ((rc = isurus_tsdb_decoder_next(&dec, &ts, &val)) == ISURUS_TSDB_OK) {
        }
        assert(rc == ISURUS_TSDB_ERR_TRUNC || rc == ISURUS_TSDB_ERR_CORRUPT);
        saw_trunc++;
    }
    assert(saw_trunc > 0);

    isurus_tsdb_chunk_destroy(&ch);
    printf("PASS test_truncated_stream_errors (checked %d prefixes)\n", saw_trunc);
}

int main(void) {
    /* Co-inclusion smoke check with isurus_rt.h */
    isurus_print("tsdb_co_include=ok");

    test_bitbuf_bounds_and_widths();
    test_gorilla_roundtrips();
    test_compression_ratio();
    test_series_ooo_query_and_rollup();
    test_truncated_stream_errors();

    printf("ALL TSDB TESTS PASSED\n");
    return 0;
}
