mod test_cli_args

import lib

pub fn test_long_and_short_flags() -> bool {
    let mut argv: vec[str] = []
    argv.push("--verbose")
    argv.push("-q")
    argv.push("input.txt")
    let vf: vec[str] = []

    let r = parse_args(argv, vf)
    return r.ok
        && has_flag(r, "verbose")
        && has_flag(r, "q")
        && !has_flag(r, "debug")
        && positional_count(r) == 1
        && match get_positional(r, 0) { Some(p) => str_eq(p, "input.txt"), None => false }
}

pub fn test_key_value_and_space_options() -> bool {
    let mut argv: vec[str] = []
    argv.push("--host=127.0.0.1")
    argv.push("--port")
    argv.push("8080")
    argv.push("-c")
    argv.push("/etc/app.toml")

    let mut vf: vec[str] = []
    vf.push("port")
    vf.push("c")

    let r = parse_args(argv, vf)
    return r.ok
        && str_eq(get_option_or(r, "host", ""), "127.0.0.1")
        && str_eq(get_option_or(r, "port", ""), "8080")
        && str_eq(get_option_or(r, "c", ""), "/etc/app.toml")
        && str_eq(get_option_or(r, "missing", "fallback"), "fallback")
}

pub fn test_negated_flags_override_previous() -> bool {
    let mut argv: vec[str] = []
    argv.push("--color")
    argv.push("--no-color")
    let vf: vec[str] = []

    let r = parse_args(argv, vf)
    let mut ok = r.ok && !has_flag(r, "color") && has_flag(r, "no-color")

    let mut argv2: vec[str] = []
    argv2.push("--no-color")
    argv2.push("--color")
    let r2 = parse_args(argv2, vf)
    if !r2.ok || !has_flag(r2, "color") || has_flag(r2, "no-color") {
        ok = false
    }
    return ok
}

pub fn test_double_dash_separator_and_negative_numbers() -> bool {
    let mut argv: vec[str] = []
    argv.push("-42")
    argv.push("--")
    argv.push("--not-a-flag")
    argv.push("-x")
    let vf: vec[str] = []

    let r = parse_args(argv, vf)
    if !r.ok || has_flag(r, "not-a-flag") || has_flag(r, "x") || positional_count(r) != 3 {
        return false
    }
    let p0 = match get_positional(r, 0) { Some(v) => str_eq(v, "-42"), None => false }
    let p1 = match get_positional(r, 1) { Some(v) => str_eq(v, "--not-a-flag"), None => false }
    let p2 = match get_positional(r, 2) { Some(v) => str_eq(v, "-x"), None => false }
    return p0 && p1 && p2
}

pub fn test_subcommand_extraction() -> bool {
    let mut argv: vec[str] = []
    argv.push("--verbose")
    argv.push("serve")
    argv.push("--port=9000")
    argv.push("api")
    let vf: vec[str] = []

    let r = parse_args_with_subcommand(argv, vf)
    return r.ok
        && str_eq(r.subcommand, "serve")
        && has_flag(r, "verbose")
        && str_eq(get_option_or(r, "port", ""), "9000")
        && positional_count(r) == 1
        && match get_positional(r, 0) { Some(v) => str_eq(v, "api"), None => false }
}

pub fn test_repeatable_options_and_last_wins() -> bool {
    let mut argv: vec[str] = []
    argv.push("--tag=alpha")
    argv.push("--tag")
    argv.push("beta")
    argv.push("--tag=gamma")

    let mut vf: vec[str] = []
    vf.push("tag")

    let r = parse_args(argv, vf)
    let all = get_option_all(r, "tag")
    return r.ok
        && str_eq(get_option_or(r, "tag", ""), "gamma")
        && all.len() == 3
        && str_eq(all[0], "alpha")
        && str_eq(all[1], "beta")
        && str_eq(all[2], "gamma")
}

pub fn test_missing_option_value_fails_closed() -> bool {
    let mut argv: vec[str] = []
    argv.push("--port")
    let mut vf: vec[str] = []
    vf.push("port")

    let r = parse_args(argv, vf)
    return !r.ok && str_len(r.error) > 0 && !has_flag(r, "port")
}

pub fn test_i64_and_bool_option_parsing() -> bool {
    let mut argv: vec[str] = []
    argv.push("--workers=8")
    argv.push("--offset=-15")
    argv.push("--tls=true")
    argv.push("--dry=0")
    argv.push("--huge=9999999999999999999999")
    argv.push("--badbool=maybe")
    let vf: vec[str] = []

    let r = parse_args(argv, vf)
    let mut ok = r.ok
    match get_option_i64(r, "workers") {
        Ok(v) => { if v != 8 { ok = false } }
        Err(_) => { ok = false }
    }
    match get_option_i64(r, "offset") {
        Ok(v) => { if v != -15 { ok = false } }
        Err(_) => { ok = false }
    }
    match get_option_i64(r, "huge") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match get_option_bool(r, "tls", false) {
        Ok(v) => { if !v { ok = false } }
        Err(_) => { ok = false }
    }
    match get_option_bool(r, "dry", true) {
        Ok(v) => { if v { ok = false } }
        Err(_) => { ok = false }
    }
    match get_option_bool(r, "unset", true) {
        Ok(v) => { if !v { ok = false } }
        Err(_) => { ok = false }
    }
    match get_option_bool(r, "badbool", false) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}

pub fn test_validate_required_options() -> bool {
    let mut argv: vec[str] = []
    argv.push("--config=prod.toml")
    let vf: vec[str] = []
    let r = parse_args(argv, vf)

    let mut req1: vec[str] = []
    req1.push("config")
    let mut ok = match validate_required_options(r, req1) {
        Ok(v) => v
        Err(_) => false
    }

    let mut req2: vec[str] = []
    req2.push("config")
    req2.push("token")
    match validate_required_options(r, req2) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}

pub fn test_empty_argv_and_bounds() -> bool {
    let argv: vec[str] = []
    let vf: vec[str] = []
    let r = parse_args(argv, vf)
    let none_neg = match get_positional(r, -1) { Some(_) => false, None => true }
    let none_oob = match get_positional(r, 0) { Some(_) => false, None => true }
    return r.ok && positional_count(r) == 0 && none_neg && none_oob
}
