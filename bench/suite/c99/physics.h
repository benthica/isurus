#ifndef BENCH_PHYSICS_H
#define BENCH_PHYSICS_H

#include <stdint.h>

typedef struct {
    int64_t *px;
    int64_t *py;
    int64_t *vx;
    int64_t *vy;
    int64_t *mass;
    int64_t *energy;
    int64_t n;
} SimState;

SimState init_entities(int64_t seed_id, int64_t n);
void free_entities(SimState *st);
void step_physics(SimState * restrict st);
int64_t hash_sim_state(
    const int64_t * restrict px,
    const int64_t * restrict py,
    const int64_t * restrict energy,
    int64_t n
);

#endif
