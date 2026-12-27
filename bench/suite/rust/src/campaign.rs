use crate::physics::{hash_sim_state, init_entities, step_physics};
use crate::render::{make_framebuffer, render_frame};
use crate::rng::mix_hash;

pub fn run_campaign(seed_id: i64, n_entities: usize, steps: i64) -> i64 {
    let width = 160usize;
    let height = 120usize;
    let mut st = init_entities(seed_id, n_entities);
    let mut fb = make_framebuffer(width, height);
    let mut h: i64 = 373_592_855 & 2_147_483_647;

    for s in 0..steps {
        st = step_physics(st, n_entities);
        let fhash = render_frame(&mut fb, &st.px, &st.py, &st.energy, n_entities, width, height, s);
        h = mix_hash(h, fhash);
    }

    let final_sim = hash_sim_state(&st.px, &st.py, &st.energy, n_entities);
    mix_hash(h, final_sim)
}

pub fn run_five_campaigns(n_entities: usize, steps: i64) -> i64 {
    let mut total_hash: i64 = 987_654_321;
    for c in 0..5 {
        let ch = run_campaign(c, n_entities, steps);
        total_hash = mix_hash(total_hash, ch);
    }
    total_hash
}
