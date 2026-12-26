mod structured_async_isr_test

fn cancel_after_delay(tok: i64, delay_ms: i64) -> i64 {
    let dummy: i64 = cancel_token_new()
    let slept: bool = async_sleep_ms(delay_ms, dummy)
    cancel_token_cancel(tok)
    cancel_token_close(dummy)
    if slept {
        return 1
    }
    return 0
}

fn chan_producer(ch: i64, tok: i64) -> i64 {
    let ok1: bool = async_chan_send(ch, 10, tok)
    let ok2: bool = async_chan_send(ch, 20, tok)
    let ok3: bool = async_chan_send(ch, 30, tok)
    async_chan_close(ch)
    if ok1 && ok2 && ok3 {
        return 3
    }
    return 0
}

fn slow_value(delay_ms: i64, val: i64) -> i64 {
    let tok: i64 = cancel_token_new()
    let slept: bool = async_sleep_ms(delay_ms, tok)
    cancel_token_close(tok)
    if slept {
        return val
    }
    return -val
}

fn test_cancel_cascade() -> bool {
    let parent: i64 = cancel_token_new()
    let child: i64 = cancel_token_child(parent)
    let grandchild: i64 = cancel_token_child(child)
    let before: bool = !cancel_token_is_cancelled(parent)
        && !cancel_token_is_cancelled(child)
        && !cancel_token_is_cancelled(grandchild)
    cancel_token_cancel(parent)
    let after: bool = cancel_token_is_cancelled(parent)
        && cancel_token_is_cancelled(child)
        && cancel_token_is_cancelled(grandchild)
    // Close parent before child to verify safe out-of-order cleanup
    cancel_token_close(parent)
    cancel_token_close(grandchild)
    cancel_token_close(child)
    return before && after
}

fn test_sleep_interrupt() -> bool {
    let tok: i64 = cancel_token_new()
    let canceller: Task[i64] = spawn cancel_after_delay(tok, 25)
    let finished_full: bool = async_sleep_ms(500, tok)
    let done: i64 = await canceller
    cancel_token_close(tok)
    return !finished_full && done == 1
}

fn test_async_chan() -> bool {
    let tok: i64 = cancel_token_new()
    let ch: i64 = async_chan_new(2)
    let prod: Task[i64] = spawn chan_producer(ch, tok)

    let o1: opt[i64] = async_chan_recv(ch, tok)
    let o2: opt[i64] = async_chan_recv(ch, tok)
    let o3: opt[i64] = async_chan_recv(ch, tok)
    let o4: opt[i64] = async_chan_recv(ch, tok)
    let sent: i64 = await prod

    let v1: i64 = match o1 {
        Some(v) => v,
        None => -1,
    }
    let v2: i64 = match o2 {
        Some(v) => v,
        None => -1,
    }
    let v3: i64 = match o3 {
        Some(v) => v,
        None => -1,
    }
    let closed_is_none: bool = match o4 {
        Some(_) => false,
        None => true,
    }

    async_chan_free(ch)
    cancel_token_close(tok)
    return sent == 3 && v1 == 10 && v2 == 20 && v3 == 30 && closed_is_none
}

fn test_timeout_task() -> bool {
    let fast: Task[i64] = spawn slow_value(10, 77)
    let fast_res: opt[i64] = async_timeout_task(fast, 500)
    let fast_ok: bool = match fast_res {
        Some(v) => v == 77,
        None => false,
    }

    let slow: Task[i64] = spawn slow_value(150, 99)
    let slow_res: opt[i64] = async_timeout_task(slow, 20)
    let slow_timed_out: bool = match slow_res {
        Some(_) => false,
        None => true,
    }
    return fast_ok && slow_timed_out
}

fn test_race_2() -> bool {
    let slow: Task[i64] = spawn slow_value(120, 111)
    let fast: Task[i64] = spawn slow_value(10, 222)
    let winner: i64 = async_race_2(slow, fast)
    return winner == 222
}

fn main() uses [IO] {
    assert(test_cancel_cascade())
    assert(test_sleep_interrupt())
    assert(test_async_chan())
    assert(test_timeout_task())
    assert(test_race_2())
    print("structured_async_isr_test: ok")
}
