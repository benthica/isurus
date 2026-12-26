#include "isurus_rt.h"
#include "isurus_sketches.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static double abs_diff(double a, double b) {
    return (a >= b) ? (a - b) : (b - a);
}

static void test_bloom_filter(void) {
    isurus_bloom_t a, b, bad;
    char key[64];
    int i;
    int false_positives = 0;
    const int n_insert = 2000;
    const int n_probe = 5000;
    double fpr;

    /* 32768 bits (4 KB), k=7 hashes -> expected FPR << 2% for 2000 items. */
    assert(isurus_bloom_init(&a, 32768, 7) == ISURUS_SKETCH_OK);
    assert(isurus_bloom_init(&b, 32768, 7) == ISURUS_SKETCH_OK);
    assert(isurus_bloom_init(&bad, 16384, 7) == ISURUS_SKETCH_OK);

    for (i = 0; i < n_insert; i++) {
        snprintf(key, sizeof(key), "member-%d", i);
        assert(isurus_bloom_add_str(&a, key) == ISURUS_SKETCH_OK);
    }

    /* 0% false negatives guaranteed. */
    for (i = 0; i < n_insert; i++) {
        snprintf(key, sizeof(key), "member-%d", i);
        assert(isurus_bloom_might_contain_str(&a, key) == 1);
    }

    /* Bounded false positive rate on disjoint keys. */
    for (i = 0; i < n_probe; i++) {
        snprintf(key, sizeof(key), "absent-%d", i);
        if (isurus_bloom_might_contain_str(&a, key)) {
            false_positives++;
        }
    }
    fpr = (double)false_positives / (double)n_probe;
    assert(fpr < 0.02);

    /* Merge via bitwise OR. */
    for (i = 0; i < 500; i++) {
        snprintf(key, sizeof(key), "merged-%d", i);
        assert(isurus_bloom_add_str(&b, key) == ISURUS_SKETCH_OK);
    }
    assert(isurus_bloom_merge(&a, &bad) == ISURUS_SKETCH_ERR_MISMATCH);
    assert(isurus_bloom_merge(&a, &b) == ISURUS_SKETCH_OK);
    for (i = 0; i < n_insert; i++) {
        snprintf(key, sizeof(key), "member-%d", i);
        assert(isurus_bloom_might_contain_str(&a, key) == 1);
    }
    for (i = 0; i < 500; i++) {
        snprintf(key, sizeof(key), "merged-%d", i);
        assert(isurus_bloom_might_contain_str(&a, key) == 1);
    }

    /* Clear resets all bits. */
    isurus_bloom_clear(&a);
    assert(a.count == 0);
    assert(isurus_bloom_might_contain_str(&a, "member-0") == 0);

    isurus_bloom_destroy(&a);
    isurus_bloom_destroy(&b);
    isurus_bloom_destroy(&bad);
    printf("PASS test_bloom_filter (fpr=%.4f)\n", fpr);
}

static void test_count_min_sketch(void) {
    isurus_cms_t cms, cms2, bad;
    char key[64];
    int i;
    uint64_t est_heavy, est_med, est_rare;

    assert(isurus_cms_init(&cms, 5, 1024) == ISURUS_SKETCH_OK);
    assert(isurus_cms_init(&cms2, 5, 1024) == ISURUS_SKETCH_OK);
    assert(isurus_cms_init(&bad, 4, 1024) == ISURUS_SKETCH_OK);

    /* Background noise: 500 distinct items with count 1 each. */
    for (i = 0; i < 500; i++) {
        snprintf(key, sizeof(key), "noise-%d", i);
        assert(isurus_cms_add_str(&cms, key, 1) == ISURUS_SKETCH_OK);
    }
    /* Heavy hitters. */
    assert(isurus_cms_add_str(&cms, "hot-key", 1000) == ISURUS_SKETCH_OK);
    assert(isurus_cms_add_str(&cms, "warm-key", 250) == ISURUS_SKETCH_OK);
    assert(isurus_cms_add_str(&cms, "cold-key", 5) == ISURUS_SKETCH_OK);

    /* Never underestimates! */
    for (i = 0; i < 500; i++) {
        snprintf(key, sizeof(key), "noise-%d", i);
        assert(isurus_cms_estimate_str(&cms, key) >= 1);
    }
    est_heavy = isurus_cms_estimate_str(&cms, "hot-key");
    est_med = isurus_cms_estimate_str(&cms, "warm-key");
    est_rare = isurus_cms_estimate_str(&cms, "cold-key");

    assert(est_heavy >= 1000 && est_heavy <= 1010);
    assert(est_med >= 250 && est_med <= 260);
    assert(est_rare >= 5 && est_rare <= 15);

    /* Merge. */
    assert(isurus_cms_add_str(&cms2, "hot-key", 500) == ISURUS_SKETCH_OK);
    assert(isurus_cms_merge(&cms, &bad) == ISURUS_SKETCH_ERR_MISMATCH);
    assert(isurus_cms_merge(&cms, &cms2) == ISURUS_SKETCH_OK);
    assert(isurus_cms_estimate_str(&cms, "hot-key") >= 1500);
    assert(isurus_cms_estimate_str(&cms, "hot-key") <= 1510);

    isurus_cms_clear(&cms);
    assert(cms.total == 0);
    assert(isurus_cms_estimate_str(&cms, "hot-key") == 0);

    isurus_cms_destroy(&cms);
    isurus_cms_destroy(&cms2);
    isurus_cms_destroy(&bad);
    printf("PASS test_count_min_sketch (heavy=%llu, med=%llu, rare=%llu)\n",
           (unsigned long long)est_heavy,
           (unsigned long long)est_med,
           (unsigned long long)est_rare);
}

static void test_hyperloglog(void) {
    isurus_hll_t hll, hll_a, hll_b;
    char key[64];
    int i;
    double est_small, est_10k, est_merged;

    assert(sizeof(isurus_hll_t) == 1024u);

    /* Empty & small-range linear counting. */
    isurus_hll_init(&hll);
    assert(isurus_hll_count(&hll) == 0.0);
    for (i = 0; i < 100; i++) {
        snprintf(key, sizeof(key), "small-%d", i);
        assert(isurus_hll_add_str(&hll, key) == ISURUS_SKETCH_OK);
    }
    est_small = isurus_hll_count(&hll);
    assert(est_small >= 85.0 && est_small <= 115.0);

    /* 10,000 distinct items (inserted twice each to verify idempotence). */
    isurus_hll_clear(&hll);
    for (i = 0; i < 10000; i++) {
        snprintf(key, sizeof(key), "item-%d", i);
        assert(isurus_hll_add_str(&hll, key) == ISURUS_SKETCH_OK);
        assert(isurus_hll_add_str(&hll, key) == ISURUS_SKETCH_OK);
    }
    est_10k = isurus_hll_count(&hll);
    assert(est_10k >= 9000.0 && est_10k <= 11000.0);

    /* Merge disjoint halves of 5,000 each. */
    isurus_hll_init(&hll_a);
    isurus_hll_init(&hll_b);
    for (i = 0; i < 5000; i++) {
        snprintf(key, sizeof(key), "part-a-%d", i);
        assert(isurus_hll_add_str(&hll_a, key) == ISURUS_SKETCH_OK);
        snprintf(key, sizeof(key), "part-b-%d", i);
        assert(isurus_hll_add_str(&hll_b, key) == ISURUS_SKETCH_OK);
    }
    assert(isurus_hll_merge(&hll_a, &hll_b) == ISURUS_SKETCH_OK);
    est_merged = isurus_hll_count(&hll_a);
    assert(est_merged >= 9000.0 && est_merged <= 11000.0);

    printf("PASS test_hyperloglog (small=%.1f, 10k=%.1f, merged=%.1f)\n",
           est_small, est_10k, est_merged);
}

static void test_latency_quantiles(void) {
    isurus_quantiles_t qs;
    isurus_quantile_summary_t s;
    int i;

    /* Exact case: values 1..1000 fit completely in reservoir of size 1000. */
    assert(isurus_quantiles_init(&qs, 1000) == ISURUS_SKETCH_OK);
    for (i = 1; i <= 1000; i++) {
        assert(isurus_quantiles_record(&qs, (double)i) == ISURUS_SKETCH_OK);
    }
    /* Reject NaN (constructed without <math.h>). */
    {
        double zero = 0.0;
        double nan_val = zero / zero;
        assert(isurus_quantiles_record(&qs, nan_val) == ISURUS_SKETCH_ERR_ARG);
    }
    assert(isurus_quantiles_snapshot(&qs, &s) == ISURUS_SKETCH_OK);
    assert(s.total_count == 1000);
    assert(s.sample_count == 1000);
    assert(abs_diff(s.min, 1.0) < 1e-9);
    assert(abs_diff(s.max, 1000.0) < 1e-9);
    assert(abs_diff(s.mean, 500.5) < 1e-9);
    assert(abs_diff(s.p50, 500.5) < 1e-6);
    assert(abs_diff(s.p90, 900.1) < 1e-6);
    assert(abs_diff(s.p95, 950.05) < 1e-6);
    assert(abs_diff(s.p99, 990.01) < 1e-6);
    assert(abs_diff(s.p99_9, 999.001) < 1e-6);

    /* Streaming reservoir case: 10,000 samples into bounded reservoir of 1,000. */
    isurus_quantiles_clear(&qs);
    for (i = 1; i <= 10000; i++) {
        assert(isurus_quantiles_record(&qs, (double)i) == ISURUS_SKETCH_OK);
    }
    assert(isurus_quantiles_snapshot(&qs, &s) == ISURUS_SKETCH_OK);
    assert(s.total_count == 10000);
    assert(s.sample_count == 1000);
    assert(abs_diff(s.min, 1.0) < 1e-9);
    assert(abs_diff(s.max, 10000.0) < 1e-9);
    assert(abs_diff(s.mean, 5000.5) < 1e-9);
    assert(s.p50 >= 4400.0 && s.p50 <= 5600.0);
    assert(s.p95 >= 8900.0 && s.p95 <= 9900.0);
    assert(s.p99 >= 9500.0 && s.p99 <= 10000.0);

    isurus_quantiles_destroy(&qs);
    printf("PASS test_latency_quantiles (stream p50=%.1f, p95=%.1f, p99=%.1f)\n",
           s.p50, s.p95, s.p99);
}

int main(void) {
    test_bloom_filter();
    test_count_min_sketch();
    test_hyperloglog();
    test_latency_quantiles();
    printf("ALL SKETCH TESTS PASSED\n");
    return 0;
}
