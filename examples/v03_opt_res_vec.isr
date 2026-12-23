mod v03_demo

pub struct Item {
    id: i64,
    weight: i64,
}

pub fn parse_positive(n: i64) -> res[i64, str] {
    if n <= 0 {
        return Err("must be positive")
    }
    return Ok(n)
}

pub fn load_total(a: i64, b: i64) -> res[i64, str]
    post (out) => match out { Ok(v) => v > 0, Err(_) => true }
{
    let x = parse_positive(a)?
    let y = parse_positive(b)?
    return Ok(x + y)
}

pub fn first_plus_last(xs: vec[i64]) -> opt[i64] {
    let first = xs.get(0)?
    let last = xs.get(xs.len() - 1)?
    return Some(first + last)
}

pub fn test_perceus_rc() -> i64 {
    let mut xs = [10, 20, 30]
    xs.push(40)
    let alias = xs
    xs.push(50)
    let mut sum = 0
    for n in xs {
        sum = sum + n
    }
    let mut alias_sum = 0
    for n in alias {
        alias_sum = alias_sum + n
    }
    return sum * 1000 + alias_sum
}

pub fn main()
    uses [IO]
{
    let combined = test_perceus_rc()
    print_i64(combined)
    print_i64(rc_live())
    print_bool(rc_reuses() > 0)
    let ok_res = load_total(15, 27)
    match ok_res {
        Ok(v) => print_i64(v),
        Err(e) => print(e),
    }
    let err_res = load_total(15, -3)
    match err_res {
        Ok(v) => print_i64(v),
        Err(e) => print(e),
    }
    let nums = [5, 10, 15]
    match first_plus_last(nums) {
        Some(v) => print_i64(v),
        None => print("empty"),
    }
    let empty = vec[i64]()
    match first_plus_last(empty) {
        Some(v) => print_i64(v),
        None => print("empty"),
    }
}
