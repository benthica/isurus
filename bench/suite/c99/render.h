#ifndef BENCH_RENDER_H
#define BENCH_RENDER_H

#include <stdint.h>

int64_t *make_framebuffer(int64_t width, int64_t height);
int64_t render_frame(
    int64_t * restrict fb,
    const int64_t * restrict px,
    const int64_t * restrict py,
    const int64_t * restrict energy,
    int64_t n,
    int64_t width,
    int64_t height,
    int64_t step_idx
);

#endif
