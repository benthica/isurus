use crate::rng::{abs_i64, clamp_i64, lcg_next, mix_hash};

pub struct SimState {
    pub px: Vec<i64>,
    pub py: Vec<i64>,
    pub vx: Vec<i64>,
    pub vy: Vec<i64>,
    pub mass: Vec<i64>,
    pub energy: Vec<i64>,
}

pub fn init_entities(seed_id: i64, n: usize) -> SimState {
    let mut px = Vec::with_capacity(n);
    let mut py = Vec::with_capacity(n);
    let mut vx = Vec::with_capacity(n);
    let mut vy = Vec::with_capacity(n);
    let mut mass = Vec::with_capacity(n);
    let mut energy = Vec::with_capacity(n);
    let mut s = 10_007 + seed_id * 7_919;
    for _ in 0..n {
        s = lcg_next(s);
        let x = (s % 156 + 2) * 4096;
        s = lcg_next(s);
        let y = (s % 116 + 2) * 4096;
        s = lcg_next(s);
        let dx = (s % 4097) - 2048;
        s = lcg_next(s);
        let dy = (s % 4097) - 2048;
        s = lcg_next(s);
        let m = (s % 16) + 4;
        px.push(x);
        py.push(y);
        vx.push(dx);
        vy.push(dy);
        mass.push(m);
        energy.push(abs_i64(dx) + abs_i64(dy));
    }
    SimState {
        px,
        py,
        vx,
        vy,
        mass,
        energy,
    }
}

pub fn step_physics(mut st: SimState, n: usize) -> SimState {
    let max_x: i64 = 160 * 4096;
    let max_y: i64 = 120 * 4096;

    for i in 0..n {
        let pxi = st.px[i];
        let pyi = st.py[i];
        let mut fx: i64 = 0;
        let mut fy: i64 = 18;
        for j in 0..n {
            if j != i {
                let dx = st.px[j] - pxi;
                let dy = st.py[j] - pyi;
                let sx = dx / 16;
                let sy = dy / 16;
                let dist2 = sx * sx + sy * sy + 256;
                if dist2 < 65536 {
                    let f = (st.mass[j] * 64) / dist2;
                    if dist2 < 4096 {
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
        let nvx = st.vx[i] - (st.vx[i] / 64) + (fx / 16);
        let nvy = st.vy[i] - (st.vy[i] / 64) + (fy / 16);
        st.vx[i] = clamp_i64(nvx, -32768, 32768);
        st.vy[i] = clamp_i64(nvy, -32768, 32768);
    }

    for k in 0..n {
        let mut nx = st.px[k] + st.vx[k];
        let mut ny = st.py[k] + st.vy[k];
        let mut cur_vx = st.vx[k];
        let mut cur_vy = st.vy[k];

        if nx < 0 {
            nx = 0;
            cur_vx = -(cur_vx * 7) / 8;
        } else if nx >= max_x {
            nx = max_x - 1;
            cur_vx = -(cur_vx * 7) / 8;
        }

        if ny < 0 {
            ny = 0;
            cur_vy = -(cur_vy * 7) / 8;
        } else if ny >= max_y {
            ny = max_y - 1;
            cur_vy = -(cur_vy * 7) / 8;
        }

        st.px[k] = nx;
        st.py[k] = ny;
        st.vx[k] = cur_vx;
        st.vy[k] = cur_vy;
        st.energy[k] = abs_i64(cur_vx) + abs_i64(cur_vy);
    }

    st
}

pub fn hash_sim_state(px: &[i64], py: &[i64], energy: &[i64], n: usize) -> i64 {
    let mut h: i64 = 2_166_136_261 & 2_147_483_647;
    for i in 0..n {
        h = mix_hash(h, px[i]);
        h = mix_hash(h, py[i]);
        h = mix_hash(h, energy[i]);
    }
    h
}
