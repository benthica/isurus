#ifndef BENCH_RNG_H
#define BENCH_RNG_H

#include <stdint.h>

static inline int64_t lcg_next(int64_t state) {
    return ((state * 1103515245LL) + 12345LL) & 2147483647LL;
}

static inline int64_t mix_hash(int64_t h, int64_t v) {
    return ((h * 16777619LL) ^ (v & 2147483647LL)) & 2147483647LL;
}

static inline int64_t clamp_i64(int64_t v, int64_t lo, int64_t hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static inline int64_t abs_i64(int64_t v) {
    return v < 0 ? -v : v;
}

#endif
