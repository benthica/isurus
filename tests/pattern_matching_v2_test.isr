mod pattern_matching_v2_test

struct Point {
    x: i64,
    y: i64,
}

enum Status {
    Ok,
    Created,
    BadRequest,
    NotFound,
}

enum Boxed {
    Wrapped(Point),
    Empty,
}

fn classify_opt(o: opt[i64]) -> i64
    uses []
{
    return match o {
        Some(x) if x > 10 => 3,
        Some(x) if x > 0 => 2,
        Some(x) if x == 0 => 1,
        Some(_) => -1,
        None => 0,
    }
}

fn classify_int_guard(n: i64) -> str
    uses []
{
    return match n {
        0 => "zero",
        k if k < 0 => "neg",
        k if k % 2 == 0 => "even",
        _ => "odd",
    }
}

fn classify_int_or(n: i64) -> i64
    uses []
{
    return match n {
        1 | 2 | 3 => 10,
        4 | 5 => 20,
        _ => 99,
    }
}

fn is_safe_method(m: str) -> bool
    uses []
{
    return match m {
        "get" | "head" | "options" => true,
        "post" | "put" => false,
        _ => false,
    }
}

fn is_success_status(s: Status) -> bool
    uses []
{
    return match s {
        Status.Ok | Status.Created => true,
        Status.BadRequest | Status.NotFound => false,
    }
}

fn unwrap_nested_res(r: res[opt[i64], str]) -> i64
    uses []
{
    return match r {
        Ok(Some(x)) if x > 100 => 1000,
        Ok(Some(x)) => x,
        Ok(None) => 0,
        Ok(_) => -2,
        Err(_) => -1,
    }
}

fn score_opt_point(p: opt[Point]) -> i64
    uses []
{
    return match p {
        Some(Point { x: 0, y }) if y > 0 => y * 10,
        Some(Point { x, y }) => x + y,
        None => -999,
    }
}

fn score_boxed_point(b: Boxed) -> i64
    uses []
{
    return match b {
        Boxed.Wrapped(Point { x, y }) if x == y => x * 2 + 100,
        Boxed.Wrapped(Point { x, y }) => x + y,
        Boxed.Empty => 0,
    }
}

fn stmt_match_guard(o: opt[i64]) -> i64
    uses []
{
    let mut out: i64 = 0
    match o {
        Some(v) if v > 50 => {
            out = v * 2
        }
        Some(v) => {
            out = v + 1
        }
        None => {
            out = -1
        }
    }
    return out
}

fn test_match_guards_and_fallthrough() -> bool
    uses []
{
    assert(classify_opt(Some(25)) == 3)
    assert(classify_opt(Some(5)) == 2)
    assert(classify_opt(Some(0)) == 1)
    assert(classify_opt(Some(-7)) == -1)
    assert(classify_opt(None) == 0)

    assert(classify_int_guard(0) == "zero")
    assert(classify_int_guard(-4) == "neg")
    assert(classify_int_guard(8) == "even")
    assert(classify_int_guard(7) == "odd")

    assert(stmt_match_guard(Some(60)) == 120)
    assert(stmt_match_guard(Some(10)) == 11)
    assert(stmt_match_guard(None) == -1)
    return true
}

fn test_or_patterns() -> bool
    uses []
{
    assert(classify_int_or(1) == 10)
    assert(classify_int_or(2) == 10)
    assert(classify_int_or(3) == 10)
    assert(classify_int_or(4) == 20)
    assert(classify_int_or(5) == 20)
    assert(classify_int_or(9) == 99)

    assert(is_safe_method("get") == true)
    assert(is_safe_method("head") == true)
    assert(is_safe_method("options") == true)
    assert(is_safe_method("post") == false)
    assert(is_safe_method("delete") == false)

    assert(is_success_status(Status.Ok) == true)
    assert(is_success_status(Status.Created) == true)
    assert(is_success_status(Status.BadRequest) == false)
    assert(is_success_status(Status.NotFound) == false)
    return true
}

fn test_nested_destructuring() -> bool
    uses []
{
    let r1: res[opt[i64], str] = Ok(Some(150))
    let r2: res[opt[i64], str] = Ok(Some(42))
    let r3: res[opt[i64], str] = Ok(None)
    let r4: res[opt[i64], str] = Err("boom")
    assert(unwrap_nested_res(r1) == 1000)
    assert(unwrap_nested_res(r2) == 42)
    assert(unwrap_nested_res(r3) == 0)
    assert(unwrap_nested_res(r4) == -1)

    let p1: opt[Point] = Some(Point { x: 0, y: 7 })
    let p2: opt[Point] = Some(Point { x: 3, y: 4 })
    let p3: opt[Point] = None
    assert(score_opt_point(p1) == 70)
    assert(score_opt_point(p2) == 7)
    assert(score_opt_point(p3) == -999)

    let b1: Boxed = Boxed.Wrapped(Point { x: 5, y: 5 })
    let b2: Boxed = Boxed.Wrapped(Point { x: 2, y: 9 })
    let b3: Boxed = Boxed.Empty
    assert(score_boxed_point(b1) == 110)
    assert(score_boxed_point(b2) == 11)
    assert(score_boxed_point(b3) == 0)
    return true
}
