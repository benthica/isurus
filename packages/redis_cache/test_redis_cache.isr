mod test_redis_cache

import lib

pub fn test_build_cache_key_valid() -> bool {
    let mut ok = true
    match build_cache_key("app", "user", "42") {
        Ok(k) => { if !str_eq(k, "app:user:42") { ok = false } }
        Err(_) => { ok = false }
    }
    match build_lock_key("app", "order", "99") {
        Ok(k) => { if !str_eq(k, "app:lock:order:99") { ok = false } }
        Err(_) => { ok = false }
    }
    match build_ratelimit_key("api", "login", "ip_10_0_0_1") {
        Ok(k) => { if !str_eq(k, "api:rl:login:ip_10_0_0_1") { ok = false } }
        Err(_) => { ok = false }
    }
    return ok
}

pub fn test_build_cache_key_rejects_invalid_segments() -> bool {
    let mut ok = true
    match build_cache_key("", "user", "42") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_cache_key("app", "", "42") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_cache_key("app", "user", "") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_cache_key("app name", "user", "42") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_cache_key("app", "user\t1", "42") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_cache_key("app", "user", "42\r\nFLUSHALL") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_cache_key("app", "user\n", "42") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_cache_key("a:b", "user", "42") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_lock_key("app", "ord:er", "1") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_ratelimit_key("app", "login", "bad key") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}

pub fn test_ttl_clamping() -> bool {
    let mut ok = true
    match clamp_ttl(5, 10, 60) {
        Ok(v) => { if v != 10 { ok = false } }
        Err(_) => { ok = false }
    }
    match clamp_ttl(30, 10, 60) {
        Ok(v) => { if v != 30 { ok = false } }
        Err(_) => { ok = false }
    }
    match clamp_ttl(120, 10, 60) {
        Ok(v) => { if v != 60 { ok = false } }
        Err(_) => { ok = false }
    }
    match clamp_ttl(10, -1, 60) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match clamp_ttl(10, 60, 10) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}

pub fn test_ttl_jitter_bounds_and_apply() -> bool {
    let mut ok = true
    match ttl_jitter_bounds(100, 10, 120, 20) {
        Ok(b) => {
            if b.lower_seconds != 80 || b.upper_seconds != 120 {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }
    // Clamped to min/max when jitter overshoots
    match ttl_jitter_bounds(100, 95, 105, 50) {
        Ok(b) => {
            if b.lower_seconds != 95 || b.upper_seconds != 105 {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }
    match ttl_policy_new(100, 10, 200, 20) {
        Ok(p) => {
            match apply_ttl_jitter(p, 0) {
                Ok(v) => { if v != 80 { ok = false } }
                Err(_) => { ok = false }
            }
            match apply_ttl_jitter(p, 500) {
                Ok(v) => { if v != 100 { ok = false } }
                Err(_) => { ok = false }
            }
            match apply_ttl_jitter(p, 1000) {
                Ok(v) => { if v != 120 { ok = false } }
                Err(_) => { ok = false }
            }
            match apply_ttl_jitter(p, 1001) {
                Ok(_) => { ok = false }
                Err(_) => {}
            }
            match apply_ttl_jitter(p, -1) {
                Ok(_) => { ok = false }
                Err(_) => {}
            }
        }
        Err(_) => { ok = false }
    }
    match ttl_policy_new(100, 10, 200, 101) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match ttl_policy_new(-5, 10, 200, 10) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}

pub fn test_sliding_window_commands_valid() -> bool {
    let mut ok = true
    match build_sliding_window_commands("api:rl:login:u1", 60000, 10, 1700000000000, "req_1") {
        Ok(cmds) => {
            if !str_contains(cmds.zremrangebyscore, "ZREMRANGEBYSCORE") { ok = false }
            if !str_contains(cmds.zremrangebyscore, "-inf") { ok = false }
            if !str_contains(cmds.zremrangebyscore, "1699999940000") { ok = false }
            if !str_contains(cmds.zadd, "ZADD") { ok = false }
            if !str_contains(cmds.zadd, "1700000000000") { ok = false }
            if !str_contains(cmds.zadd, "req_1") { ok = false }
            if !str_eq(cmds.zcard, "*2\r\n$5\r\nZCARD\r\n$15\r\napi:rl:login:u1\r\n") { ok = false }
            if !str_contains(cmds.pexpire, "PEXPIRE") { ok = false }
            if !str_contains(cmds.pexpire, "60000") { ok = false }
        }
        Err(_) => { ok = false }
    }
    // window_start clamps at 0 when now_ms < window_ms
    match build_sliding_window_commands("api:rl:login:u1", 60000, 5, 1000, "m1") {
        Ok(cmds) => {
            if !str_contains(cmds.zremrangebyscore, "$1\r\n0\r\n") { ok = false }
        }
        Err(_) => { ok = false }
    }
    if !sliding_window_allowed(5, 5) { ok = false }
    if sliding_window_allowed(6, 5) { ok = false }
    if sliding_window_allowed(1, 0) { ok = false }
    if sliding_window_remaining(3, 5) != 2 { ok = false }
    if sliding_window_remaining(7, 5) != 0 { ok = false }
    if sliding_window_remaining(-1, 5) != 0 { ok = false }
    return ok
}

pub fn test_sliding_window_rejects_invalid() -> bool {
    let mut ok = true
    match build_sliding_window_commands("", 60000, 5, 1000, "m1") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_sliding_window_commands("k\r\nFLUSHALL", 60000, 5, 1000, "m1") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_sliding_window_commands("k", 0, 5, 1000, "m1") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_sliding_window_commands("k", 60000, 0, 1000, "m1") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_sliding_window_commands("k", 60000, 5, -1, "m1") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_sliding_window_commands("k", 60000, 5, 1000, "bad\nmember") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_sliding_window_commands("k", 60000, 5, 1000, "") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}

pub fn test_lock_token_validation_and_commands() -> bool {
    let mut ok = true
    let tok = "tok_0123456789abcdef"
    let wrong = "tok_0123456789abcdeg"
    if !is_valid_lock_token(tok) { ok = false }
    if is_valid_lock_token("short") { ok = false }
    if is_valid_lock_token("") { ok = false }
    if is_valid_lock_token("tok_0123456789 abc") { ok = false }
    if is_valid_lock_token("tok_0123456789\r\nx") { ok = false }

    if !verify_lock_token(tok, tok) { ok = false }
    if verify_lock_token(tok, wrong) { ok = false }
    if verify_lock_token("", "") { ok = false }
    if verify_lock_token("short", "short") { ok = false }

    match build_lock_acquire_cmd("app:lock:job:1", tok, 30000) {
        Ok(cmd) => {
            if !str_contains(cmd, "SET") { ok = false }
            if !str_contains(cmd, "app:lock:job:1") { ok = false }
            if !str_contains(cmd, tok) { ok = false }
            if !str_contains(cmd, "NX") { ok = false }
            if !str_contains(cmd, "PX") { ok = false }
            if !str_contains(cmd, "30000") { ok = false }
        }
        Err(_) => { ok = false }
    }
    match build_lock_acquire_cmd("app:lock:job:1", tok, 0) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match build_lock_acquire_cmd("app:lock:job:1", "weak", 30000) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match validate_lock_release("app:lock:job:1", tok, tok) {
        Ok(cmd) => {
            if !str_contains(cmd, "EVAL") { ok = false }
            if !str_contains(cmd, "redis.call") { ok = false }
            if !str_contains(cmd, tok) { ok = false }
        }
        Err(_) => { ok = false }
    }
    match validate_lock_release("app:lock:job:1", tok, wrong) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match validate_lock_release("bad key", tok, tok) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}

pub fn test_cache_aside_decisions() -> bool {
    let mut ok = true
    // Hit: found and age < soft_ttl
    match cache_aside_decide(true, "payload", 1000, 5000, 10000) {
        Ok(d) => {
            if !is_cache_hit(d) || is_cache_miss(d) || is_cache_stale(d) { ok = false }
            if d.should_refresh || !str_eq(d.value, "payload") || d.remaining_ttl_ms != 9000 { ok = false }
        }
        Err(_) => { ok = false }
    }
    // Stale: found and soft_ttl <= age < hard_ttl
    match cache_aside_decide(true, "payload", 5000, 5000, 10000) {
        Ok(d) => {
            if !is_cache_stale(d) || is_cache_hit(d) || is_cache_miss(d) { ok = false }
            if !d.should_refresh || !str_eq(d.value, "payload") || d.remaining_ttl_ms != 5000 { ok = false }
        }
        Err(_) => { ok = false }
    }
    // Miss: expired past hard_ttl
    match cache_aside_decide(true, "payload", 10000, 5000, 10000) {
        Ok(d) => {
            if !is_cache_miss(d) || !d.should_refresh || !str_eq(d.value, "") || d.remaining_ttl_ms != 0 { ok = false }
        }
        Err(_) => { ok = false }
    }
    // Miss: not found
    match cache_aside_decide(false, "ignored", 0, 5000, 10000) {
        Ok(d) => {
            if !is_cache_miss(d) || !d.should_refresh || !str_eq(d.value, "") || d.remaining_ttl_ms != 0 { ok = false }
        }
        Err(_) => { ok = false }
    }
    // Invalid TTL/age inputs
    match cache_aside_decide(true, "x", -1, 5000, 10000) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match cache_aside_decide(true, "x", 0, -1, 10000) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match cache_aside_decide(true, "x", 0, 10000, 5000) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}

pub fn test_encode_resp_command_crlf_rejected() -> bool {
    let mut ok = true
    match encode_resp_command("", ["k"]) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match encode_resp_command("GET\r\n", ["k"]) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match encode_resp_command("GET", ["k\nEVIL"]) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}
