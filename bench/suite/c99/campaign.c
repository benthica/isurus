#include "campaign.h"
#include "physics.h"
#include "render.h"
#include "rng.h"
#include <stdlib.h>

int64_t run_campaign(int64_t seed_id, int64_t n_entities, int64_t steps) {
    const int64_t width = 160;
    const int64_t height = 120;
    SimState st = init_entities(seed_id, n_entities);
    int64_t *fb = make_framebuffer(width, height);
    int64_t h = 373592855LL & 2147483647LL;

    for (int64_t s = 0; s < steps; s++) {
        step_physics(&st);
        int64_t fhash = render_frame(fb, st.px, st.py, st.energy, n_entities, width, height, s);
        h = mix_hash(h, fhash);
    }

    int64_t final_sim = hash_sim_state(st.px, st.py, st.energy, n_entities);
    h = mix_hash(h, final_sim);
    free(fb);
    free_entities(&st);
    return h;
}

int64_t run_five_campaigns(int64_t n_entities, int64_t steps) {
    int64_t total_hash = 987654321LL;
    for (int64_t c = 0; c < 5; c++) {
        int64_t ch = run_campaign(c, n_entities, steps);
        total_hash = mix_hash(total_hash, ch);
    }
    return total_hash;
}
