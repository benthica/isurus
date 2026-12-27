mod collatz

fn collatz_steps(start: i64) -> i64 {
    let mut n = start
    let mut steps = 0
    while n > 1 {
        if n % 2 == 0 {
            n = n / 2
        } else {
            n = 3 * n + 1
        }
        steps = steps + 1
    }
    return steps
}

pub fn main() -> i64
    uses [IO]
{
    let mut total = 0
    let mut i = 1
    while i <= 5000000 {
        total = total + collatz_steps(i)
        i = i + 1
    }
    print(i64_to_str(total))
    return 0
}
