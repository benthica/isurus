#include "physics.h"
#include "rng.h"
#include <stdlib.h>

SimState init_entities(int64_t seed_id, int64_t n) {
    SimState st;
    st.px = (int64_t *)malloc((size_t)n * sizeof(int64_t));
    st.py = (int64_t *)malloc((size_t)n * sizeof(int64_t));
    st.vx = (int64_t *)malloc((size_t)n * sizeof(int64_t));
    st.vy = (int64_t *)malloc((size_t)n * sizeof(int64_t));
    st.mass = (int64_t *)malloc((size_t)n * sizeof(int64_t));
    st.energy = (int64_t *)malloc((size_t)n * sizeof(int64_t));
    st.n = n;

    int64_t s = 10007LL + seed_id * 7919LL;
    for (int64_t i = 0; i < n; i++) {
        s = lcg_next(s);
        int64_t x = (s % 156LL + 2LL) * 4096LL;
        s = lcg_next(s);
        int64_t y = (s % 116LL + 2LL) * 4096LL;
        s = lcg_next(s);
        int64_t dx = (s % 4097LL) - 2048LL;
        s = lcg_next(s);
        int64_t dy = (s % 4097LL) - 2048LL;
        s = lcg_next(s);
        int64_t m = (s % 16LL) + 4LL;
        st.px[i] = x;
        st.py[i] = y;
        st.vx[i] = dx;
        st.vy[i] = dy;
        st.mass[i] = m;
        st.energy[i] = abs_i64(dx) + abs_i64(dy);
    }
    return st;
}

void free_entities(SimState *st) {
    free(st->px);
    free(st->py);
    free(st->vx);
    free(st->vy);
    free(st->mass);
    free(st->energy);
}

void step_physics(SimState * restrict st) {
    int64_t * restrict px = st->px;
    int64_t * restrict py = st->py;
    int64_t * restrict vx = st->vx;
    int64_t * restrict vy = st->vy;
    const int64_t * restrict mass = st->mass;
    int64_t * restrict energy = st->energy;
    int64_t n = st->n;

    const int64_t max_x = 160LL * 4096LL;
    const int64_t max_y = 120LL * 4096LL;

    for (int64_t i = 0; i < n; i++) {
        int64_t pxi = px[i];
        int64_t pyi = py[i];
        int64_t fx = 0;
        int64_t fy = 18;
        for (int64_t j = 0; j < n; j++) {
            if (j != i) {
                int64_t dx = px[j] - pxi;
                int64_t dy = py[j] - pyi;
                int64_t sx = dx / 16;
                int64_t sy = dy / 16;
                int64_t dist2 = sx * sx + sy * sy + 256;
                if (dist2 < 65536) {
                    int64_t f = (mass[j] * 64) / dist2;
                    if (dist2 < 4096) {
                        fx -= (dx * f) / 128;
                        fy -= (dy * f) / 128;
                    } else {
                        fx += (dx * f) / 256;
                        fy += (dy * f) / 256;
                    }
                }
            }
        }
        fx = clamp_i64(fx, -8192, 8192);
        fy = clamp_i64(fy, -8192, 8192);
        int64_t nvx = vx[i] - (vx[i] / 64) + (fx / 16);
        int64_t nvy = vy[i] - (vy[i] / 64) + (fy / 16);
        vx[i] = clamp_i64(nvx, -32768, 32768);
        vy[i] = clamp_i64(nvy, -32768, 32768);
    }

    for (int64_t k = 0; k < n; k++) {
        int64_t nx = px[k] + vx[k];
        int64_t ny = py[k] + vy[k];
        int64_t cur_vx = vx[k];
        int64_t cur_vy = vy[k];

        if (nx < 0) {
            nx = 0;
            cur_vx = -(cur_vx * 7) / 8;
        } else if (nx >= max_x) {
            nx = max_x - 1;
            cur_vx = -(cur_vx * 7) / 8;
        }

        if (ny < 0) {
            ny = 0;
            cur_vy = -(cur_vy * 7) / 8;
        } else if (ny >= max_y) {
            ny = max_y - 1;
            cur_vy = -(cur_vy * 7) / 8;
        }

        px[k] = nx;
        py[k] = ny;
        vx[k] = cur_vx;
        vy[k] = cur_vy;
        energy[k] = abs_i64(cur_vx) + abs_i64(cur_vy);
    }
}

int64_t hash_sim_state(
    const int64_t * restrict px,
    const int64_t * restrict py,
    const int64_t * restrict energy,
    int64_t n
) {
    int64_t h = 2166136261LL & 2147483647LL;
    for (int64_t i = 0; i < n; i++) {
        h = mix_hash(h, px[i]);
        h = mix_hash(h, py[i]);
        h = mix_hash(h, energy[i]);
    }
    return h;
}
