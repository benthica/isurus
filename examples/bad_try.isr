mod bad_try

pub fn might_fail(n: i64) -> res[i64, str] {
    if n < 0 {
        return Err("neg")
    }
    return Ok(n)
}

pub fn bad_caller() -> i64 {
    let x = might_fail(5)?
    return x
}
