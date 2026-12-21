mod contracts

pub fn clamp_port(port: i64) -> i64
    pre port >= 0
    post (out) => out >= 1 && out <= 65535
{
    if port < 1 {
        return 1
    }
    if port > 65535 {
        return 65535
    }
    return port
}

pub fn sum_to(n: i64) -> i64
    pre n >= 0
    post (total) => total >= 0
{
    let mut i: i64 = 1
    let mut acc: i64 = 0
    while i <= n {
        acc = acc + i
        i = i + 1
    }
    return acc
}

pub fn main() -> i64
    uses [IO]
{
    let p = clamp_port(8080)
    let s = sum_to(10)
    print_i64(p)
    print_i64(s)
    return 0
}
