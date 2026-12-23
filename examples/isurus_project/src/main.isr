mod isurus_project_demo

pub fn clamp_non_neg(x: i64) -> i64
    pre  x >= -1000
    post (r) => r >= 0
{
    if x < 0 {
        return 0
    }
    return x
}

pub fn main()
    uses [IO]
{
    print_i64(clamp_non_neg(-5))
    print_i64(clamp_non_neg(42))
}
