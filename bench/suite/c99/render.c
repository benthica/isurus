#include "render.h"
#include "rng.h"
#include <stdlib.h>

int64_t *make_framebuffer(int64_t width, int64_t height) {
    return (int64_t *)calloc((size_t)(width * height), sizeof(int64_t));
}

int64_t render_frame(
    int64_t * restrict fb,
    const int64_t * restrict px,
    const int64_t * restrict py,
    const int64_t * restrict energy,
    int64_t n,
    int64_t width,
    int64_t height,
    int64_t step_idx
) {
    for (int64_t y = 0; y < height; y++) {
        int64_t row_off = y * width;
        for (int64_t x = 0; x < width; x++) {
            fb[row_off + x] = (x * 3 + y * 5 + step_idx) & 255;
        }
    }

    for (int64_t i = 0; i < n; i++) {
        int64_t cx = px[i] / 4096;
        int64_t cy = py[i] / 4096;
        int64_t color = ((energy[i] / 64) + i * 7) & 255;
        for (int64_t dy = -2; dy <= 2; dy++) {
            int64_t py_pix = cy + dy;
            if (py_pix >= 0 && py_pix < height) {
                int64_t row = py_pix * width;
                for (int64_t dx = -2; dx <= 2; dx++) {
                    if (dx * dx + dy * dy <= 5) {
                        int64_t px_pix = cx + dx;
                        if (px_pix >= 0 && px_pix < width) {
                            int64_t idx = row + px_pix;
                            fb[idx] = (fb[idx] + color) & 65535;
                        }
                    }
                }
            }
        }
    }

    int64_t total = width * height;
    int64_t h = 1469598103LL & 2147483647LL;
    for (int64_t k = 0; k < total; k++) {
        h = mix_hash(h, fb[k]);
    }
    return h;
}
