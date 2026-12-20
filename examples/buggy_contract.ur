mod buggy_demo

pub fn broken_abs(x: i64) -> i64
    pre  x > -1000000
    post (r) => r >= 0
{
    if x < -10 {
        return -x
    }
    return x
}
