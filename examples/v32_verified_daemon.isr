mod v32_verified_daemon

#[no_heap]
pub fn clamp_budget(requested: i64, max_budget: i64) -> i64
    pre requested >= 0 && max_budget > 0
    post (out) => out >= 0 && out <= max_budget
{
    if requested > max_budget {
        return max_budget
    }
    return requested
}

#[no_heap]
pub fn next_backoff_ms(current_ms: i64, cap_ms: i64) -> i64
    pre current_ms >= 0 && cap_ms >= 100
    post (out) => out >= 0 && out <= cap_ms
{
    let doubled: i64 = current_ms * 2
    let mut candidate: i64 = doubled
    if candidate < 100 {
        candidate = 100
    }
    if candidate > cap_ms {
        return cap_ms
    }
    return candidate
}

#[no_heap]
pub fn step_token_bucket(tokens: i64, refill: i64, capacity: i64, cost: i64) -> i64
    pre tokens >= 0 && refill >= 0 && capacity > 0 && cost >= 0
    post (remaining) => remaining >= 0 && remaining <= capacity
{
    let mut topped: i64 = tokens + refill
    if topped > capacity {
        topped = capacity
    }
    if topped >= cost {
        return topped - cost
    }
    return topped
}

#[no_heap]
pub fn clamp_ratio(x: f64) -> f64
    pre x >= 0.0
    post (r) => r >= 0.0 && r <= 1.0
{
    if x < 0.0 {
        return 0.0
    }
    if x > 1.0 {
        return 1.0
    }
    return x
}

#[no_heap]
pub fn blend_thermal(prev_c: f64, sample_c: f64) -> f64
    pre prev_c >= 0.0 && prev_c <= 100.0 && sample_c >= 0.0 && sample_c <= 100.0
    post (out) => out >= 0.0 && out <= 100.0
{
    return prev_c * 0.5 + sample_c * 0.5
}

#[no_heap]
pub fn decide_throttle(temp_c: f64, load_ratio: f64, base_budget: i64) -> i64
    pre temp_c >= 0.0 && temp_c <= 100.0 && load_ratio >= 0.0 && base_budget > 0
    post (budget) => budget >= 0 && budget <= base_budget
{
    let r: f64 = clamp_ratio(load_ratio)
    if temp_c >= 85.0 {
        return 0
    }
    if r >= 0.8 {
        let half: i64 = base_budget / 2
        return clamp_budget(half, base_budget)
    }
    return clamp_budget(base_budget, base_budget)
}

pub fn main() -> i64
    uses [IO]
{
    let capacity: i64 = 100
    let mut tokens: i64 = 40
    let mut backoff_ms: i64 = 0
    let mut temp_c: f64 = 42.0
    let mut tick: i64 = 0
    let mut tick_f: f64 = 0.0
    let mut last_budget: i64 = 0

    while tick < 6 {
        let sample_c: f64 = 40.0 + 10.0 * tick_f
        temp_c = blend_thermal(temp_c, sample_c)
        let load_ratio: f64 = clamp_ratio(0.25 + 0.15 * tick_f)
        last_budget = decide_throttle(temp_c, load_ratio, capacity)
        tokens = step_token_bucket(tokens, 20, capacity, last_budget)
        if last_budget < capacity {
            backoff_ms = next_backoff_ms(backoff_ms, 5000)
        } else {
            backoff_ms = 0
        }
        tick = tick + 1
        tick_f = tick_f + 1.0
    }

    print("v32_verified_daemon: ok")
    print_i64(last_budget)
    print_i64(tokens)
    print_i64(backoff_ms)
    print_f64(temp_c)
    return 0
}
