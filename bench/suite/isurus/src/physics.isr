mod physics

import rng

pub struct SimState {
    px: vec[i64],
    py: vec[i64],
    vx: vec[i64],
    vy: vec[i64],
    mass: vec[i64],
    energy: vec[i64],
}

pub fn init_entities(seed_id: i64, n: i64) -> SimState {
    let mut px: vec[i64] = []
    let mut py: vec[i64] = []
    let mut vx: vec[i64] = []
    let mut vy: vec[i64] = []
    let mut mass: vec[i64] = []
    let mut energy: vec[i64] = []
    let mut s = 10007 + seed_id * 7919
    let mut i = 0
    while i < n {
        s = lcg_next(s)
        let x = (s % 156 + 2) * 4096
        s = lcg_next(s)
        let y = (s % 116 + 2) * 4096
        s = lcg_next(s)
        let dx = (s % 4097) - 2048
        s = lcg_next(s)
        let dy = (s % 4097) - 2048
        s = lcg_next(s)
        let m = (s % 16) + 4
        px.push(x)
        py.push(y)
        vx.push(dx)
        vy.push(dy)
        mass.push(m)
        energy.push(abs_i64(dx) + abs_i64(dy))
        i = i + 1
    }
    return SimState {
        px: px,
        py: py,
        vx: vx,
        vy: vy,
        mass: mass,
        energy: energy,
    }
}

pub fn step_physics(st: SimState, n: i64) -> SimState {
    let mut px = st.px
    let mut py = st.py
    let mut vx = st.vx
    let mut vy = st.vy
    let mass = st.mass
    let mut energy = st.energy

    let max_x = 160 * 4096
    let max_y = 120 * 4096

    let mut i = 0
    while i < n {
        let pxi = px[i]
        let pyi = py[i]
        let mut fx = 0
        let mut fy = 18
        let mut j = 0
        while j < n {
            if j != i {
                let dx = px[j] - pxi
                let dy = py[j] - pyi
                let sx = dx / 16
                let sy = dy / 16
                let dist2 = sx * sx + sy * sy + 256
                if dist2 < 65536 {
                    let f = (mass[j] * 64) / dist2
                    if dist2 < 4096 {
                        fx = fx - (dx * f) / 128
                        fy = fy - (dy * f) / 128
                    } else {
                        fx = fx + (dx * f) / 256
                        fy = fy + (dy * f) / 256
                    }
                }
            }
            j = j + 1
        }
        fx = clamp_i64(fx, -8192, 8192)
        fy = clamp_i64(fy, -8192, 8192)
        let nvx = vx[i] - (vx[i] / 64) + (fx / 16)
        let nvy = vy[i] - (vy[i] / 64) + (fy / 16)
        vx[i] = clamp_i64(nvx, -32768, 32768)
        vy[i] = clamp_i64(nvy, -32768, 32768)
        i = i + 1
    }

    let mut k = 0
    while k < n {
        let mut nx = px[k] + vx[k]
        let mut ny = py[k] + vy[k]
        let mut cur_vx = vx[k]
        let mut cur_vy = vy[k]

        if nx < 0 {
            nx = 0
            cur_vx = -(cur_vx * 7) / 8
        } else if nx >= max_x {
            nx = max_x - 1
            cur_vx = -(cur_vx * 7) / 8
        }

        if ny < 0 {
            ny = 0
            cur_vy = -(cur_vy * 7) / 8
        } else if ny >= max_y {
            ny = max_y - 1
            cur_vy = -(cur_vy * 7) / 8
        }

        px[k] = nx
        py[k] = ny
        vx[k] = cur_vx
        vy[k] = cur_vy
        energy[k] = abs_i64(cur_vx) + abs_i64(cur_vy)
        k = k + 1
    }

    return SimState {
        px: px,
        py: py,
        vx: vx,
        vy: vy,
        mass: mass,
        energy: energy,
    }
}

pub fn hash_sim_state(px: vec[i64], py: vec[i64], energy: vec[i64], n: i64) -> i64 {
    let mut h = 2166136261 & 2147483647
    let mut i = 0
    while i < n {
        h = mix_hash(h, px[i])
        h = mix_hash(h, py[i])
        h = mix_hash(h, energy[i])
        i = i + 1
    }
    return h
}
