mod rng

pub fn lcg_next(state: i64) -> i64 {
    return ((state * 1103515245) + 12345) & 2147483647
}

pub fn mix_hash(h: i64, v: i64) -> i64 {
    return ((h * 16777619) ^ (v & 2147483647)) & 2147483647
}

pub fn clamp_i64(v: i64, lo: i64, hi: i64) -> i64 {
    if v < lo {
        return lo
    }
    if v > hi {
        return hi
    }
    return v
}

pub fn abs_i64(v: i64) -> i64 {
    if v < 0 {
        return -v
    }
    return v
}
