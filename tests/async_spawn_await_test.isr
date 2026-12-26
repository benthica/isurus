mod async_spawn_await_test

async fn add_async(a: i64, b: i64) -> i64 {
    return a + b
}

async fn is_even_async(n: i64) -> bool {
    return (n % 2) == 0
}

async fn make_greeting(prefix: str, n: i64) -> str {
    return f"{prefix}{n}"
}

async fn nested_compute(x: i64) -> i64 {
    let t1: Task[i64] = spawn add_async(x, 10)
    let r1: i64 = await t1
    let r2: i64 = await add_async(r1, x * 2)
    return r2
}

async fn nested_string_rc(tag: str, n: i64) -> str {
    let t1: Task[str] = spawn make_greeting(tag, n)
    let s1: str = await t1
    return str_concat(s1, "!")
}

fn test_basic_async_await() -> bool {
    let r_direct: i64 = await add_async(20, 22)
    let t: Task[i64] = spawn add_async(10, 32)
    let r_task: i64 = await t
    return r_direct == 42 && r_task == 42
}

fn test_parallel_fan_out_fan_in() -> bool {
    let t1: Task[i64] = spawn add_async(1, 2)
    let t2: Task[i64] = spawn add_async(3, 4)
    let t3: Task[bool] = spawn is_even_async(10)
    let t4: Task[bool] = spawn is_even_async(7)
    let t5: Task[str] = spawn make_greeting("task-", 5)

    let r1: i64 = await t1
    let r2: i64 = await t2
    let r3: bool = await t3
    let r4: bool = await t4
    let r5: str = await t5

    return r1 == 3 && r2 == 7 && r3 && !r4 && str_eq(r5, "task-5")
}

fn test_nested_async_and_str_rc() -> bool {
    let n: i64 = await nested_compute(5)
    let s: str = await nested_string_rc("ok-", 99)
    let t_s: Task[str] = spawn nested_string_rc("id-", 7)
    let s2: str = await t_s
    return n == 25 && str_eq(s, "ok-99!") && str_eq(s2, "id-7!")
}

fn main() uses [IO] {
    let ok1: bool = test_basic_async_await()
    let ok2: bool = test_parallel_fan_out_fan_in()
    let ok3: bool = test_nested_async_and_str_rc()
    if ok1 && ok2 && ok3 {
        print("ASYNC_SPAWN_AWAIT_PASS")
    } else {
        print("ASYNC_SPAWN_AWAIT_FAIL")
    }
}
