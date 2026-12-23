mod v06_math

pub struct Score {
    base: i64,
    bonus: i64,
}

pub fn total_score(s: Score) -> i64
    pre  s.base >= 0
    post (r) => r >= s.base
{
    return s.base + s.bonus
}
