mod loop_invariant_proof

pub fn sum_to(n: i64) -> i64
    pre  n >= 0
    post (r) => r >= 0
{
    let mut acc: i64 = 0
    let mut i: i64 = 1
    while i <= n invariant acc >= 0 && i >= 1 {
        acc = acc + i
        i = i + 1
    }
    return acc
}
