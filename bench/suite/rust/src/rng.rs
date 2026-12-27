#[inline]
pub fn lcg_next(state: i64) -> i64 {
    ((state * 1_103_515_245) + 12_345) & 2_147_483_647
}

#[inline]
pub fn mix_hash(h: i64, v: i64) -> i64 {
    ((h * 16_777_619) ^ (v & 2_147_483_647)) & 2_147_483_647
}

#[inline]
pub fn clamp_i64(v: i64, lo: i64, hi: i64) -> i64 {
    if v < lo {
        return lo;
    }
    if v > hi {
        return hi;
    }
    v
}

#[inline]
pub fn abs_i64(v: i64) -> i64 {
    if v < 0 {
        return -v;
    }
    v
}
