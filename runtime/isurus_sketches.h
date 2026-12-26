/* Streaming probabilistic data structures & latency quantiles for Isurus (strict ISO C99).
 *
 * Features:
 *   - Deterministic 64-bit mixing hash (FNV-1a + SplitMix64 double hashing)
 *   - Bloom Filter (configurable bit capacity & k hashes, add, might_contain,
 *     merge via bitwise OR, clear; 0% false negatives guaranteed)
 *   - Count-Min Sketch (configurable depth/width, saturating add, estimate
 *     guaranteed never to underestimate, merge via element-wise sum, clear)
 *   - HyperLogLog (fixed p=10, 1024 registers = 1 KB memory; harmonic mean,
 *     linear counting small-range correction, add, count, merge via max)
 *   - Bounded Reservoir Latency Quantiles (deterministic SplitMix64 Algorithm R,
 *     exact min/max/mean, sorted P50/P90/P95/P99/P99.9 snapshot)
 *   - Header-only, zero external dependencies, zero -lm dependency (pure C99 math)
 *   - Co-includable with isurus_rt.h; compiles cleanly under -std=c99 -Wall -Wextra -Werror
 */

#ifndef ISURUS_SKETCHES_H
#define ISURUS_SKETCHES_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ISURUS_SKETCH_OK           0
#define ISURUS_SKETCH_ERR_ARG      (-1)
#define ISURUS_SKETCH_ERR_NOMEM    (-2)
#define ISURUS_SKETCH_ERR_MISMATCH (-3)

/* ---- Pure C99 math helpers (no -lm required) ---- */

static inline double isurus_sketch_pow2_neg_(uint8_t r) {
    double v = 1.0;
    uint8_t i;
    for (i = 0; i < r; i++) {
        v *= 0.5;
    }
    return v;
}

static inline double isurus_sketch_ln_(double x) {
    static const double LN2 = 0.693147180559945309417232121458176568;
    static const double SQRT2 = 1.414213562373095048801688724209698079;
    static const double INV_SQRT2 = 0.707106781186547524400844362104849039;
    int e = 0;
    double t, t2, term, sum;
    int k;

    if (x <= 0.0) {
        return 0.0;
    }
    while (x > SQRT2) {
        x *= 0.5;
        e++;
    }
    while (x < INV_SQRT2) {
        x *= 2.0;
        e--;
    }

    t = (x - 1.0) / (x + 1.0);
    t2 = t * t;
    term = t;
    sum = term;
    for (k = 3; k <= 21; k += 2) {
        term *= t2;
        sum += term / (double)k;
    }
    return 2.0 * sum + (double)e * LN2;
}

/* ---- Deterministic 64-bit hashing (FNV-1a + SplitMix64 double hashing) ---- */

static inline uint64_t isurus_sketch_splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static inline uint64_t isurus_sketch_fnv1a64(const void* data, size_t len) {
    const unsigned char* p = (const unsigned char*)data;
    uint64_t h = 0xcbf29ce484222325ULL;
    size_t i;
    if (!data && len > 0) {
        return 0;
    }
    for (i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static inline void isurus_sketch_hash_pair(const void* data, size_t len,
                                           uint64_t* h1_out, uint64_t* h2_out) {
    uint64_t raw = isurus_sketch_fnv1a64(data, len);
    uint64_t h1 = isurus_sketch_splitmix64(raw ^ 0x9e3779b97f4a7c15ULL);
    uint64_t h2 = isurus_sketch_splitmix64(raw ^ 0xbf58476d1ce4e5b9ULL);
    if (h2 == 0) {
        h2 = 0x517cc1b727220a95ULL;
    }
    *h1_out = h1;
    *h2_out = h2;
}

/* ---- 1. Bloom Filter ---- */

typedef struct {
    uint8_t* bits;
    size_t num_bits;
    size_t num_bytes;
    uint32_t k;
    uint64_t count;
} isurus_bloom_t;

static inline int isurus_bloom_init(isurus_bloom_t* bf, size_t num_bits, uint32_t num_hashes) {
    size_t num_bytes;
    if (!bf || num_bits == 0 || num_hashes == 0) {
        return ISURUS_SKETCH_ERR_ARG;
    }
    num_bytes = (num_bits + 7u) / 8u;
    bf->bits = (uint8_t*)calloc(num_bytes, 1u);
    if (!bf->bits) {
        return ISURUS_SKETCH_ERR_NOMEM;
    }
    bf->num_bits = num_bits;
    bf->num_bytes = num_bytes;
    bf->k = num_hashes;
    bf->count = 0;
    return ISURUS_SKETCH_OK;
}

static inline void isurus_bloom_destroy(isurus_bloom_t* bf) {
    if (!bf) {
        return;
    }
    free(bf->bits);
    bf->bits = NULL;
    bf->num_bits = 0;
    bf->num_bytes = 0;
    bf->k = 0;
    bf->count = 0;
}

static inline void isurus_bloom_clear(isurus_bloom_t* bf) {
    if (!bf || !bf->bits) {
        return;
    }
    memset(bf->bits, 0, bf->num_bytes);
    bf->count = 0;
}

static inline int isurus_bloom_add(isurus_bloom_t* bf, const void* data, size_t len) {
    uint64_t h1, h2;
    uint32_t i;
    if (!bf || !bf->bits || (!data && len > 0)) {
        return ISURUS_SKETCH_ERR_ARG;
    }
    isurus_sketch_hash_pair(data, len, &h1, &h2);
    for (i = 0; i < bf->k; i++) {
        size_t idx = (size_t)((h1 + (uint64_t)i * h2) % (uint64_t)bf->num_bits);
        bf->bits[idx >> 3] |= (uint8_t)(1u << (idx & 7u));
    }
    bf->count++;
    return ISURUS_SKETCH_OK;
}

static inline int isurus_bloom_add_str(isurus_bloom_t* bf, const char* s) {
    if (!s) {
        return ISURUS_SKETCH_ERR_ARG;
    }
    return isurus_bloom_add(bf, s, strlen(s));
}

static inline int isurus_bloom_might_contain(const isurus_bloom_t* bf, const void* data, size_t len) {
    uint64_t h1, h2;
    uint32_t i;
    if (!bf || !bf->bits || (!data && len > 0)) {
        return 0;
    }
    isurus_sketch_hash_pair(data, len, &h1, &h2);
    for (i = 0; i < bf->k; i++) {
        size_t idx = (size_t)((h1 + (uint64_t)i * h2) % (uint64_t)bf->num_bits);
        if ((bf->bits[idx >> 3] & (uint8_t)(1u << (idx & 7u))) == 0) {
            return 0;
        }
    }
    return 1;
}

static inline int isurus_bloom_might_contain_str(const isurus_bloom_t* bf, const char* s) {
    if (!s) {
        return 0;
    }
    return isurus_bloom_might_contain(bf, s, strlen(s));
}

static inline int isurus_bloom_merge(isurus_bloom_t* dst, const isurus_bloom_t* src) {
    size_t i;
    if (!dst || !src || !dst->bits || !src->bits) {
        return ISURUS_SKETCH_ERR_ARG;
    }
    if (dst->num_bits != src->num_bits || dst->k != src->k) {
        return ISURUS_SKETCH_ERR_MISMATCH;
    }
    for (i = 0; i < dst->num_bytes; i++) {
        dst->bits[i] |= src->bits[i];
    }
    dst->count += src->count;
    return ISURUS_SKETCH_OK;
}

/* ---- 2. Count-Min Sketch ---- */

typedef struct {
    uint64_t* table;
    size_t depth;
    size_t width;
    uint64_t total;
} isurus_cms_t;

static inline int isurus_cms_init(isurus_cms_t* cms, size_t depth, size_t width) {
    size_t cells;
    if (!cms || depth == 0 || width == 0) {
        return ISURUS_SKETCH_ERR_ARG;
    }
    if (depth > SIZE_MAX / width) {
        return ISURUS_SKETCH_ERR_NOMEM;
    }
    cells = depth * width;
    cms->table = (uint64_t*)calloc(cells, sizeof(uint64_t));
    if (!cms->table) {
        return ISURUS_SKETCH_ERR_NOMEM;
    }
    cms->depth = depth;
    cms->width = width;
    cms->total = 0;
    return ISURUS_SKETCH_OK;
}

static inline void isurus_cms_destroy(isurus_cms_t* cms) {
    if (!cms) {
        return;
    }
    free(cms->table);
    cms->table = NULL;
    cms->depth = 0;
    cms->width = 0;
    cms->total = 0;
}

static inline void isurus_cms_clear(isurus_cms_t* cms) {
    if (!cms || !cms->table) {
        return;
    }
    memset(cms->table, 0, cms->depth * cms->width * sizeof(uint64_t));
    cms->total = 0;
}

static inline uint64_t isurus_cms_sat_add_(uint64_t a, uint64_t b) {
    return (UINT64_MAX - a < b) ? UINT64_MAX : (a + b);
}

static inline size_t isurus_cms_col_(const isurus_cms_t* cms, uint64_t h1, uint64_t h2, size_t row) {
    uint64_t mixed = isurus_sketch_splitmix64(
        h1 + (uint64_t)row * h2 + (uint64_t)row * 0x9e3779b97f4a7c15ULL);
    return (size_t)(mixed % (uint64_t)cms->width);
}

static inline int isurus_cms_add(isurus_cms_t* cms, const void* data, size_t len, uint64_t count) {
    uint64_t h1, h2;
    size_t r;
    if (!cms || !cms->table || (!data && len > 0)) {
        return ISURUS_SKETCH_ERR_ARG;
    }
    isurus_sketch_hash_pair(data, len, &h1, &h2);
    for (r = 0; r < cms->depth; r++) {
        size_t col = isurus_cms_col_(cms, h1, h2, r);
        size_t pos = r * cms->width + col;
        cms->table[pos] = isurus_cms_sat_add_(cms->table[pos], count);
    }
    cms->total = isurus_cms_sat_add_(cms->total, count);
    return ISURUS_SKETCH_OK;
}

static inline int isurus_cms_add_str(isurus_cms_t* cms, const char* s, uint64_t count) {
    if (!s) {
        return ISURUS_SKETCH_ERR_ARG;
    }
    return isurus_cms_add(cms, s, strlen(s), count);
}

static inline uint64_t isurus_cms_estimate(const isurus_cms_t* cms, const void* data, size_t len) {
    uint64_t h1, h2;
    uint64_t best = UINT64_MAX;
    size_t r;
    if (!cms || !cms->table || (!data && len > 0)) {
        return 0;
    }
    isurus_sketch_hash_pair(data, len, &h1, &h2);
    for (r = 0; r < cms->depth; r++) {
        size_t col = isurus_cms_col_(cms, h1, h2, r);
        uint64_t v = cms->table[r * cms->width + col];
        if (v < best) {
            best = v;
        }
    }
    return best;
}

static inline uint64_t isurus_cms_estimate_str(const isurus_cms_t* cms, const char* s) {
    if (!s) {
        return 0;
    }
    return isurus_cms_estimate(cms, s, strlen(s));
}

static inline int isurus_cms_merge(isurus_cms_t* dst, const isurus_cms_t* src) {
    size_t i, cells;
    if (!dst || !src || !dst->table || !src->table) {
        return ISURUS_SKETCH_ERR_ARG;
    }
    if (dst->depth != src->depth || dst->width != src->width) {
        return ISURUS_SKETCH_ERR_MISMATCH;
    }
    cells = dst->depth * dst->width;
    for (i = 0; i < cells; i++) {
        dst->table[i] = isurus_cms_sat_add_(dst->table[i], src->table[i]);
    }
    dst->total = isurus_cms_sat_add_(dst->total, src->total);
    return ISURUS_SKETCH_OK;
}

/* ---- 3. HyperLogLog (p=10, 1024 registers = 1 KB fixed memory) ---- */

#define ISURUS_HLL_P 10u
#define ISURUS_HLL_M (1u << ISURUS_HLL_P) /* 1024 */

typedef struct {
    uint8_t registers[ISURUS_HLL_M];
} isurus_hll_t;

static inline void isurus_hll_init(isurus_hll_t* hll) {
    if (!hll) {
        return;
    }
    memset(hll->registers, 0, sizeof(hll->registers));
}

static inline void isurus_hll_clear(isurus_hll_t* hll) {
    isurus_hll_init(hll);
}

static inline uint8_t isurus_hll_rho_(uint64_t w, uint32_t max_bits) {
    uint8_t rho = 1u;
    uint32_t i;
    for (i = 0; i < max_bits; i++) {
        if ((w & (1ULL << 63)) != 0) {
            return rho;
        }
        w <<= 1;
        rho++;
    }
    return rho;
}

static inline int isurus_hll_add(isurus_hll_t* hll, const void* data, size_t len) {
    uint64_t x, w;
    size_t idx;
    uint8_t rho;
    if (!hll || (!data && len > 0)) {
        return ISURUS_SKETCH_ERR_ARG;
    }
    x = isurus_sketch_splitmix64(isurus_sketch_fnv1a64(data, len) ^ 0x517cc1b727220a95ULL);
    idx = (size_t)(x >> (64u - ISURUS_HLL_P));
    w = x << ISURUS_HLL_P;
    rho = isurus_hll_rho_(w, 64u - ISURUS_HLL_P);
    if (rho > hll->registers[idx]) {
        hll->registers[idx] = rho;
    }
    return ISURUS_SKETCH_OK;
}

static inline int isurus_hll_add_str(isurus_hll_t* hll, const char* s) {
    if (!s) {
        return ISURUS_SKETCH_ERR_ARG;
    }
    return isurus_hll_add(hll, s, strlen(s));
}

static inline double isurus_hll_count(const isurus_hll_t* hll) {
    static const double m = (double)ISURUS_HLL_M;
    static const double alpha_m = 0.7213 / (1.0 + 1.079 / (double)ISURUS_HLL_M);
    double sum = 0.0;
    double est;
    size_t zeros = 0;
    size_t i;

    if (!hll) {
        return 0.0;
    }
    for (i = 0; i < ISURUS_HLL_M; i++) {
        uint8_t r = hll->registers[i];
        sum += isurus_sketch_pow2_neg_(r);
        if (r == 0) {
            zeros++;
        }
    }
    est = alpha_m * m * m / sum;
    if (est <= 2.5 * m && zeros > 0) {
        /* Small-range linear counting correction. */
        return m * isurus_sketch_ln_(m / (double)zeros);
    }
    return est;
}

static inline int isurus_hll_merge(isurus_hll_t* dst, const isurus_hll_t* src) {
    size_t i;
    if (!dst || !src) {
        return ISURUS_SKETCH_ERR_ARG;
    }
    for (i = 0; i < ISURUS_HLL_M; i++) {
        if (src->registers[i] > dst->registers[i]) {
            dst->registers[i] = src->registers[i];
        }
    }
    return ISURUS_SKETCH_OK;
}

/* ---- 4. Bounded Reservoir Latency Quantiles ---- */

typedef struct {
    double* samples;
    size_t capacity;
    size_t sample_count;
    uint64_t total_count;
    uint64_t rng_state;
    double sum;
    double min_val;
    double max_val;
} isurus_quantiles_t;

typedef struct {
    double p50;
    double p90;
    double p95;
    double p99;
    double p99_9;
    double min;
    double max;
    double mean;
    uint64_t total_count;
    size_t sample_count;
} isurus_quantile_summary_t;

static inline int isurus_quantiles_init(isurus_quantiles_t* qs, size_t capacity) {
    if (!qs || capacity == 0) {
        return ISURUS_SKETCH_ERR_ARG;
    }
    qs->samples = (double*)calloc(capacity, sizeof(double));
    if (!qs->samples) {
        return ISURUS_SKETCH_ERR_NOMEM;
    }
    qs->capacity = capacity;
    qs->sample_count = 0;
    qs->total_count = 0;
    qs->rng_state = 0x243f6a8885a308d3ULL;
    qs->sum = 0.0;
    qs->min_val = 0.0;
    qs->max_val = 0.0;
    return ISURUS_SKETCH_OK;
}

static inline void isurus_quantiles_destroy(isurus_quantiles_t* qs) {
    if (!qs) {
        return;
    }
    free(qs->samples);
    qs->samples = NULL;
    qs->capacity = 0;
    qs->sample_count = 0;
    qs->total_count = 0;
    qs->sum = 0.0;
    qs->min_val = 0.0;
    qs->max_val = 0.0;
}

static inline void isurus_quantiles_clear(isurus_quantiles_t* qs) {
    if (!qs) {
        return;
    }
    if (qs->samples) {
        memset(qs->samples, 0, qs->capacity * sizeof(double));
    }
    qs->sample_count = 0;
    qs->total_count = 0;
    qs->rng_state = 0x243f6a8885a308d3ULL;
    qs->sum = 0.0;
    qs->min_val = 0.0;
    qs->max_val = 0.0;
}

static inline int isurus_quantiles_record(isurus_quantiles_t* qs, double value) {
    if (!qs || !qs->samples) {
        return ISURUS_SKETCH_ERR_ARG;
    }
    /* Reject NaN using pure C99 check (value != value). */
    if (value != value) {
        return ISURUS_SKETCH_ERR_ARG;
    }
    if (qs->total_count == 0) {
        qs->min_val = value;
        qs->max_val = value;
    } else {
        if (value < qs->min_val) qs->min_val = value;
        if (value > qs->max_val) qs->max_val = value;
    }
    qs->sum += value;
    qs->total_count++;

    if (qs->sample_count < qs->capacity) {
        qs->samples[qs->sample_count++] = value;
    } else {
        /* Algorithm R deterministic reservoir sampling. */
        uint64_t r;
        qs->rng_state = isurus_sketch_splitmix64(qs->rng_state);
        r = qs->rng_state % qs->total_count;
        if (r < (uint64_t)qs->capacity) {
            qs->samples[(size_t)r] = value;
        }
    }
    return ISURUS_SKETCH_OK;
}

static inline int isurus_quantiles_cmp_(const void* a, const void* b) {
    double da = *(const double*)a;
    double db = *(const double*)b;
    if (da < db) return -1;
    if (da > db) return 1;
    return 0;
}

static inline double isurus_quantiles_interp_(const double* sorted, size_t n, double q) {
    double pos, frac;
    size_t lo, hi;
    if (n == 0) return 0.0;
    if (n == 1) return sorted[0];
    if (q <= 0.0) return sorted[0];
    if (q >= 1.0) return sorted[n - 1];
    pos = q * (double)(n - 1);
    lo = (size_t)pos;
    hi = (lo + 1 < n) ? (lo + 1) : lo;
    frac = pos - (double)lo;
    return sorted[lo] + frac * (sorted[hi] - sorted[lo]);
}

static inline int isurus_quantiles_snapshot(const isurus_quantiles_t* qs,
                                            isurus_quantile_summary_t* out) {
    double* sorted;
    if (!qs || !qs->samples || !out) {
        return ISURUS_SKETCH_ERR_ARG;
    }
    memset(out, 0, sizeof(*out));
    if (qs->sample_count == 0) {
        return ISURUS_SKETCH_OK;
    }
    sorted = (double*)malloc(qs->sample_count * sizeof(double));
    if (!sorted) {
        return ISURUS_SKETCH_ERR_NOMEM;
    }
    memcpy(sorted, qs->samples, qs->sample_count * sizeof(double));
    qsort(sorted, qs->sample_count, sizeof(double), isurus_quantiles_cmp_);

    out->p50 = isurus_quantiles_interp_(sorted, qs->sample_count, 0.50);
    out->p90 = isurus_quantiles_interp_(sorted, qs->sample_count, 0.90);
    out->p95 = isurus_quantiles_interp_(sorted, qs->sample_count, 0.95);
    out->p99 = isurus_quantiles_interp_(sorted, qs->sample_count, 0.99);
    out->p99_9 = isurus_quantiles_interp_(sorted, qs->sample_count, 0.999);
    out->min = qs->min_val;
    out->max = qs->max_val;
    out->mean = qs->sum / (double)qs->total_count;
    out->total_count = qs->total_count;
    out->sample_count = qs->sample_count;

    free(sorted);
    return ISURUS_SKETCH_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_SKETCHES_H */
