#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <math.h>
#include <string.h>
#include <limits.h>
#include "../runtime/isurus_simd.h"

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { fprintf(stderr, "FAIL: %s (line %d)\n", msg, __LINE__); fails++; } } while (0)

int main(void) {
    /* 1. Unaligned buffer load/store (offset +1, +3, +5 bytes) */
    uint8_t *raw = (uint8_t *)malloc(128);
    memset(raw, 0xA5, 128);
    for (int off = 1; off <= 7; off++) {
        float src[8] = {1.5f, -2.5f, 3.0f, 0.0f, -0.0f, 4.25f, 100.0f, -0.5f};
        float dst[8] = {0};
        memcpy(raw + off, src, sizeof(src));
        isurus_vec8f v = isurus_vec8f_load((const float *)(raw + off));
        isurus_vec8f_store((float *)(raw + off + 48), v);
        memcpy(dst, raw + off + 48, sizeof(dst));
        for (int i = 0; i < 8; i++) {
            CHECK(dst[i] == src[i], "unaligned vec8f roundtrip");
        }
    }
    free(raw);

    /* 2. NaN / Inf / -Inf / -0.0 propagation */
    float nan_v = (float)NAN;
    float inf_v = (float)INFINITY;
    float ninf_v = -(float)INFINITY;
    float edge_a[4] = {nan_v, inf_v, ninf_v, -0.0f};
    float edge_b[4] = {1.0f, 1.0f, 1.0f, -0.0f};
    isurus_vec4f va = isurus_vec4f_load(edge_a);
    isurus_vec4f vb = isurus_vec4f_load(edge_b);
    isurus_vec4f vsum = isurus_vec4f_add(va, vb);
    float out[4];
    isurus_vec4f_store(out, vsum);
    CHECK(isnan(out[0]), "NaN propagates through vec4f_add");
    CHECK(isinf(out[1]) && out[1] > 0, "+Inf propagates");
    CHECK(isinf(out[2]) && out[2] < 0, "-Inf propagates");
    CHECK(signbit(out[3]) && out[3] == 0.0f, "-0.0 + -0.0 keeps negative sign");

    /* 3. Signed integer overflow wrap in vec4i (must NOT trigger UBSan!) */
    int32_t ia[4] = {INT32_MAX, INT32_MIN, INT32_MAX, -1};
    int32_t ib[4] = {1, -1, INT32_MAX, INT32_MIN};
    int32_t io[4];
    isurus_vec4i vi_a = isurus_vec4i_load(ia);
    isurus_vec4i vi_b = isurus_vec4i_load(ib);
    isurus_vec4i vi_s = isurus_vec4i_add(vi_a, vi_b);
    isurus_vec4i_store(io, vi_s);
    CHECK(io[0] == INT32_MIN, "INT32_MAX + 1 wraps cleanly to INT32_MIN");
    CHECK(io[1] == INT32_MAX, "INT32_MIN - 1 wraps cleanly to INT32_MAX");

    /* 4. FMA and dot product cancellation */
    float ca[4] = {1e7f, 1.0f, -1e7f, 0.5f};
    float cb[4] = {1.0f, 1.0f, 1.0f, 2.0f};
    float d = isurus_vec4f_dot(isurus_vec4f_load(ca), isurus_vec4f_load(cb));
    CHECK(isfinite(d), "dot finite under cancellation");

    /* 5. Subnormal floats */
    float sub[4] = {1e-40f, 1e-42f, -1e-40f, 0.0f};
    float hs = isurus_vec4f_hsum(isurus_vec4f_load(sub));
    CHECK(isfinite(hs), "hsum finite on subnormals");

    printf("adv_simd finished: fails=%d\n", fails);
    return fails ? 1 : 0;
}
