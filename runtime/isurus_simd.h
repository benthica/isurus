#ifndef ISURUS_SIMD_H
#define ISURUS_SIMD_H

/*
 * Isurus v3.1 Portable C99 SIMD Header (Track 1: Peak Performance)
 * Zero external dependencies (ISO C99 headers only, no -lm required).
 *
 * Fast path: GCC/Clang __attribute__((vector_size(...))) extensions.
 * Fallback:  Strict ISO C99 struct-based scalar implementation
 *            (also selectable via -DISURUS_SIMD_SCALAR).
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if (defined(__GNUC__) || defined(__clang__)) && !defined(ISURUS_SIMD_SCALAR)
#define ISURUS_SIMD_VECTOR 1
#else
#define ISURUS_SIMD_VECTOR 0
#endif

#if defined(_MSC_VER)
#define ISURUS_SIMD_INLINE static __inline
#else
#define ISURUS_SIMD_INLINE static inline
#endif

#if ISURUS_SIMD_VECTOR
#if (defined(__x86_64__) || defined(__i386__)) && !defined(__AVX__)
#define ISURUS_SIMD_VEC8_NATIVE 0
#else
#define ISURUS_SIMD_VEC8_NATIVE 1
#endif
#else
#define ISURUS_SIMD_VEC8_NATIVE 0
#endif

/* ============================================================================
 * Type definitions
 * ============================================================================ */

#if ISURUS_SIMD_VECTOR

typedef float   isurus_vec4f __attribute__((vector_size(16), aligned(16)));
typedef int32_t  isurus_vec4i __attribute__((vector_size(16), aligned(16)));
typedef uint32_t isurus_vec4u __attribute__((vector_size(16), aligned(16)));

#if ISURUS_SIMD_VEC8_NATIVE
typedef float   isurus_vec8f __attribute__((vector_size(32), aligned(32)));
#else
/* Avoid -Wpsabi ABI warning on x86 without -mavx while keeping SSE2 fast path */
typedef struct isurus_vec8f {
    isurus_vec4f lo;
    isurus_vec4f hi;
} isurus_vec8f;
#endif

#else /* Strict ISO C99 scalar fallback */

typedef struct isurus_vec4f {
    float v[4];
} isurus_vec4f;

typedef struct isurus_vec8f {
    float v[8];
} isurus_vec8f;

typedef struct isurus_vec4i {
    int32_t v[4];
} isurus_vec4i;

#endif /* ISURUS_SIMD_VECTOR */

/* ============================================================================
 * isurus_vec4f (4 x float, 128-bit)
 * ============================================================================ */

ISURUS_SIMD_INLINE isurus_vec4f isurus_vec4f_splat(float x) {
#if ISURUS_SIMD_VECTOR
    isurus_vec4f r = { x, x, x, x };
    return r;
#else
    isurus_vec4f r;
    r.v[0] = x; r.v[1] = x; r.v[2] = x; r.v[3] = x;
    return r;
#endif
}

ISURUS_SIMD_INLINE isurus_vec4f isurus_vec4f_load(const float *ptr) {
    isurus_vec4f r;
    memcpy(&r, ptr, sizeof(r));
    return r;
}

ISURUS_SIMD_INLINE void isurus_vec4f_store(float *ptr, isurus_vec4f a) {
    memcpy(ptr, &a, sizeof(a));
}

ISURUS_SIMD_INLINE isurus_vec4f isurus_vec4f_add(isurus_vec4f a, isurus_vec4f b) {
#if ISURUS_SIMD_VECTOR
    return a + b;
#else
    isurus_vec4f r;
    r.v[0] = a.v[0] + b.v[0];
    r.v[1] = a.v[1] + b.v[1];
    r.v[2] = a.v[2] + b.v[2];
    r.v[3] = a.v[3] + b.v[3];
    return r;
#endif
}

ISURUS_SIMD_INLINE isurus_vec4f isurus_vec4f_sub(isurus_vec4f a, isurus_vec4f b) {
#if ISURUS_SIMD_VECTOR
    return a - b;
#else
    isurus_vec4f r;
    r.v[0] = a.v[0] - b.v[0];
    r.v[1] = a.v[1] - b.v[1];
    r.v[2] = a.v[2] - b.v[2];
    r.v[3] = a.v[3] - b.v[3];
    return r;
#endif
}

ISURUS_SIMD_INLINE isurus_vec4f isurus_vec4f_mul(isurus_vec4f a, isurus_vec4f b) {
#if ISURUS_SIMD_VECTOR
    return a * b;
#else
    isurus_vec4f r;
    r.v[0] = a.v[0] * b.v[0];
    r.v[1] = a.v[1] * b.v[1];
    r.v[2] = a.v[2] * b.v[2];
    r.v[3] = a.v[3] * b.v[3];
    return r;
#endif
}

ISURUS_SIMD_INLINE isurus_vec4f isurus_vec4f_fma(isurus_vec4f a, isurus_vec4f b, isurus_vec4f c) {
#if ISURUS_SIMD_VECTOR
    return a * b + c;
#else
    isurus_vec4f r;
    r.v[0] = a.v[0] * b.v[0] + c.v[0];
    r.v[1] = a.v[1] * b.v[1] + c.v[1];
    r.v[2] = a.v[2] * b.v[2] + c.v[2];
    r.v[3] = a.v[3] * b.v[3] + c.v[3];
    return r;
#endif
}

ISURUS_SIMD_INLINE float isurus_vec4f_hsum(isurus_vec4f a) {
#if ISURUS_SIMD_VECTOR
    return (a[0] + a[1]) + (a[2] + a[3]);
#else
    return (a.v[0] + a.v[1]) + (a.v[2] + a.v[3]);
#endif
}

ISURUS_SIMD_INLINE float isurus_vec4f_dot(isurus_vec4f a, isurus_vec4f b) {
    return isurus_vec4f_hsum(isurus_vec4f_mul(a, b));
}

/* ============================================================================
 * isurus_vec8f (8 x float, 256-bit)
 * ============================================================================ */

ISURUS_SIMD_INLINE isurus_vec8f isurus_vec8f_splat(float x) {
#if ISURUS_SIMD_VEC8_NATIVE
    isurus_vec8f r = { x, x, x, x, x, x, x, x };
    return r;
#elif ISURUS_SIMD_VECTOR
    isurus_vec8f r;
    r.lo = isurus_vec4f_splat(x);
    r.hi = isurus_vec4f_splat(x);
    return r;
#else
    isurus_vec8f r;
    size_t i;
    for (i = 0; i < 8; i++) r.v[i] = x;
    return r;
#endif
}

ISURUS_SIMD_INLINE isurus_vec8f isurus_vec8f_load(const float *ptr) {
    isurus_vec8f r;
    memcpy(&r, ptr, sizeof(r));
    return r;
}

ISURUS_SIMD_INLINE void isurus_vec8f_store(float *ptr, isurus_vec8f a) {
    memcpy(ptr, &a, sizeof(a));
}

ISURUS_SIMD_INLINE isurus_vec8f isurus_vec8f_add(isurus_vec8f a, isurus_vec8f b) {
#if ISURUS_SIMD_VEC8_NATIVE
    return a + b;
#elif ISURUS_SIMD_VECTOR
    isurus_vec8f r;
    r.lo = isurus_vec4f_add(a.lo, b.lo);
    r.hi = isurus_vec4f_add(a.hi, b.hi);
    return r;
#else
    isurus_vec8f r;
    size_t i;
    for (i = 0; i < 8; i++) r.v[i] = a.v[i] + b.v[i];
    return r;
#endif
}

ISURUS_SIMD_INLINE isurus_vec8f isurus_vec8f_sub(isurus_vec8f a, isurus_vec8f b) {
#if ISURUS_SIMD_VEC8_NATIVE
    return a - b;
#elif ISURUS_SIMD_VECTOR
    isurus_vec8f r;
    r.lo = isurus_vec4f_sub(a.lo, b.lo);
    r.hi = isurus_vec4f_sub(a.hi, b.hi);
    return r;
#else
    isurus_vec8f r;
    size_t i;
    for (i = 0; i < 8; i++) r.v[i] = a.v[i] - b.v[i];
    return r;
#endif
}

ISURUS_SIMD_INLINE isurus_vec8f isurus_vec8f_mul(isurus_vec8f a, isurus_vec8f b) {
#if ISURUS_SIMD_VEC8_NATIVE
    return a * b;
#elif ISURUS_SIMD_VECTOR
    isurus_vec8f r;
    r.lo = isurus_vec4f_mul(a.lo, b.lo);
    r.hi = isurus_vec4f_mul(a.hi, b.hi);
    return r;
#else
    isurus_vec8f r;
    size_t i;
    for (i = 0; i < 8; i++) r.v[i] = a.v[i] * b.v[i];
    return r;
#endif
}

ISURUS_SIMD_INLINE isurus_vec8f isurus_vec8f_fma(isurus_vec8f a, isurus_vec8f b, isurus_vec8f c) {
#if ISURUS_SIMD_VEC8_NATIVE
    return a * b + c;
#elif ISURUS_SIMD_VECTOR
    isurus_vec8f r;
    r.lo = isurus_vec4f_fma(a.lo, b.lo, c.lo);
    r.hi = isurus_vec4f_fma(a.hi, b.hi, c.hi);
    return r;
#else
    isurus_vec8f r;
    size_t i;
    for (i = 0; i < 8; i++) r.v[i] = a.v[i] * b.v[i] + c.v[i];
    return r;
#endif
}

ISURUS_SIMD_INLINE float isurus_vec8f_hsum(isurus_vec8f a) {
#if ISURUS_SIMD_VEC8_NATIVE
    float lo = (a[0] + a[1]) + (a[2] + a[3]);
    float hi = (a[4] + a[5]) + (a[6] + a[7]);
    return lo + hi;
#elif ISURUS_SIMD_VECTOR
    return isurus_vec4f_hsum(isurus_vec4f_add(a.lo, a.hi));
#else
    float lo = (a.v[0] + a.v[1]) + (a.v[2] + a.v[3]);
    float hi = (a.v[4] + a.v[5]) + (a.v[6] + a.v[7]);
    return lo + hi;
#endif
}

ISURUS_SIMD_INLINE float isurus_vec8f_dot(isurus_vec8f a, isurus_vec8f b) {
    return isurus_vec8f_hsum(isurus_vec8f_mul(a, b));
}

/* ============================================================================
 * isurus_vec4i (4 x int32_t, 128-bit)
 * ============================================================================ */

ISURUS_SIMD_INLINE isurus_vec4i isurus_vec4i_splat(int32_t x) {
#if ISURUS_SIMD_VECTOR
    isurus_vec4i r = { x, x, x, x };
    return r;
#else
    isurus_vec4i r;
    r.v[0] = x; r.v[1] = x; r.v[2] = x; r.v[3] = x;
    return r;
#endif
}

ISURUS_SIMD_INLINE isurus_vec4i isurus_vec4i_load(const int32_t *ptr) {
    isurus_vec4i r;
    memcpy(&r, ptr, sizeof(r));
    return r;
}

ISURUS_SIMD_INLINE void isurus_vec4i_store(int32_t *ptr, isurus_vec4i a) {
    memcpy(ptr, &a, sizeof(a));
}

ISURUS_SIMD_INLINE isurus_vec4i isurus_vec4i_add(isurus_vec4i a, isurus_vec4i b) {
#if ISURUS_SIMD_VECTOR
    isurus_vec4u ua, ub, ur;
    memcpy(&ua, &a, sizeof(ua));
    memcpy(&ub, &b, sizeof(ub));
    ur = ua + ub;
    memcpy(&a, &ur, sizeof(a));
    return a;
#else
    isurus_vec4i r;
    size_t i;
    for (i = 0; i < 4; i++) {
        r.v[i] = (int32_t)((uint32_t)a.v[i] + (uint32_t)b.v[i]);
    }
    return r;
#endif
}

ISURUS_SIMD_INLINE isurus_vec4i isurus_vec4i_sub(isurus_vec4i a, isurus_vec4i b) {
#if ISURUS_SIMD_VECTOR
    isurus_vec4u ua, ub, ur;
    memcpy(&ua, &a, sizeof(ua));
    memcpy(&ub, &b, sizeof(ub));
    ur = ua - ub;
    memcpy(&a, &ur, sizeof(a));
    return a;
#else
    isurus_vec4i r;
    size_t i;
    for (i = 0; i < 4; i++) {
        r.v[i] = (int32_t)((uint32_t)a.v[i] - (uint32_t)b.v[i]);
    }
    return r;
#endif
}

ISURUS_SIMD_INLINE isurus_vec4i isurus_vec4i_mul(isurus_vec4i a, isurus_vec4i b) {
#if ISURUS_SIMD_VECTOR
    isurus_vec4u ua, ub, ur;
    memcpy(&ua, &a, sizeof(ua));
    memcpy(&ub, &b, sizeof(ub));
    ur = ua * ub;
    memcpy(&a, &ur, sizeof(a));
    return a;
#else
    isurus_vec4i r;
    size_t i;
    for (i = 0; i < 4; i++) {
        r.v[i] = (int32_t)((uint32_t)a.v[i] * (uint32_t)b.v[i]);
    }
    return r;
#endif
}

ISURUS_SIMD_INLINE isurus_vec4i isurus_vec4i_fma(isurus_vec4i a, isurus_vec4i b, isurus_vec4i c) {
#if ISURUS_SIMD_VECTOR
    isurus_vec4u ua, ub, uc, ur;
    memcpy(&ua, &a, sizeof(ua));
    memcpy(&ub, &b, sizeof(ub));
    memcpy(&uc, &c, sizeof(uc));
    ur = ua * ub + uc;
    memcpy(&a, &ur, sizeof(a));
    return a;
#else
    isurus_vec4i r;
    size_t i;
    for (i = 0; i < 4; i++) {
        uint32_t prod = (uint32_t)a.v[i] * (uint32_t)b.v[i];
        r.v[i] = (int32_t)(prod + (uint32_t)c.v[i]);
    }
    return r;
#endif
}

ISURUS_SIMD_INLINE int32_t isurus_vec4i_hsum(isurus_vec4i a) {
#if ISURUS_SIMD_VECTOR
    uint32_t lo = (uint32_t)a[0] + (uint32_t)a[1];
    uint32_t hi = (uint32_t)a[2] + (uint32_t)a[3];
    return (int32_t)(lo + hi);
#else
    uint32_t lo = (uint32_t)a.v[0] + (uint32_t)a.v[1];
    uint32_t hi = (uint32_t)a.v[2] + (uint32_t)a.v[3];
    return (int32_t)(lo + hi);
#endif
}

ISURUS_SIMD_INLINE int32_t isurus_vec4i_dot(isurus_vec4i a, isurus_vec4i b) {
    return isurus_vec4i_hsum(isurus_vec4i_mul(a, b));
}

#endif /* ISURUS_SIMD_H */
