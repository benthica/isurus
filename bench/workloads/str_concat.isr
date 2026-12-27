mod str_concat

fn build(appends: i64) -> str {
    let mut s = ""
    let mut i = 0
    while i < appends {
        s = str_concat(s, "abcdef")
        i = i + 1
    }
    return s
}

pub fn main() -> i64
    uses [IO]
{
    let mut total = 0
    let mut round = 0
    while round < 2200 {
        total = total + str_len(build(100000 + round))
        round = round + 1
    }
    print(i64_to_str(total))
    return 0
}
