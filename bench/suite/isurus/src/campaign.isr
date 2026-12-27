mod campaign

import rng
import physics
import render

pub fn run_campaign(seed_id: i64, n_entities: i64, steps: i64) -> i64 {
    let width = 160
    let height = 120
    let mut st = init_entities(seed_id, n_entities)
    let mut fb = make_framebuffer(width, height)
    let mut h = 373592855 & 2147483647

    let mut s = 0
    while s < steps {
        st = step_physics(st, n_entities)
        let frame = render_frame(fb, st.px, st.py, st.energy, n_entities, width, height, s)
        fb = frame.fb
        h = mix_hash(h, frame.hash)
        s = s + 1
    }

    let final_sim = hash_sim_state(st.px, st.py, st.energy, n_entities)
    h = mix_hash(h, final_sim)
    return h
}

pub fn run_five_campaigns(n_entities: i64, steps: i64) -> i64 {
    let mut total_hash = 987654321
    let mut c = 0
    while c < 5 {
        let ch = run_campaign(c, n_entities, steps)
        total_hash = mix_hash(total_hash, ch)
        c = c + 1
    }
    return total_hash
}
