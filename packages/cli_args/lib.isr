mod cli_args

// Pure, zero-capability POSIX/GNU CLI argument parser for Isurus services and tools.
// Supports long flags (--verbose), short flags (-v), negated flags (--no-color),
// key=value options (--port=8080), space-separated options (--port 8080, -p 8080),
// repeatable options, subcommands, and the "--" end-of-options separator.

pub struct CliOption {
    name: str,
    value: str,
}

pub struct CliParseResult {
    ok: bool,
    error: str,
    subcommand: str,
    flags: vec[str],
    options: vec[CliOption],
    positionals: vec[str],
}

fn is_ascii_digit(ch: str) -> bool {
    return str_eq(ch, "0") || str_eq(ch, "1") || str_eq(ch, "2")
        || str_eq(ch, "3") || str_eq(ch, "4") || str_eq(ch, "5")
        || str_eq(ch, "6") || str_eq(ch, "7") || str_eq(ch, "8")
        || str_eq(ch, "9")
}

fn digit_value(ch: str) -> i64 {
    if str_eq(ch, "0") { return 0 }
    if str_eq(ch, "1") { return 1 }
    if str_eq(ch, "2") { return 2 }
    if str_eq(ch, "3") { return 3 }
    if str_eq(ch, "4") { return 4 }
    if str_eq(ch, "5") { return 5 }
    if str_eq(ch, "6") { return 6 }
    if str_eq(ch, "7") { return 7 }
    if str_eq(ch, "8") { return 8 }
    if str_eq(ch, "9") { return 9 }
    return -1
}

fn vec_contains_str(xs: vec[str], needle: str) -> bool {
    let n = xs.len()
    let mut i: i64 = 0
    while i < n {
        if str_eq(xs[i], needle) {
            return true
        }
        i = i + 1
    }
    return false
}

fn find_char(s: str, target: str) -> i64 {
    let n = str_len(s)
    let mut i: i64 = 0
    while i < n {
        if str_eq(str_slice(s, i, i + 1), target) {
            return i
        }
        i = i + 1
    }
    return -1
}

fn is_valid_flag_name(name: str) -> bool {
    let n = str_len(name)
    if n == 0 || n > 128 {
        return false
    }
    let mut i: i64 = 0
    while i < n {
        let ch = str_slice(name, i, i + 1)
        if str_eq(ch, " ") || str_eq(ch, "\t") || str_eq(ch, "\r") || str_eq(ch, "\n") || str_eq(ch, "=") {
            return false
        }
        i = i + 1
    }
    return true
}

fn is_negative_number(tok: str) -> bool {
    let n = str_len(tok)
    if n < 2 {
        return false
    }
    if !str_eq(str_slice(tok, 0, 1), "-") {
        return false
    }
    return is_ascii_digit(str_slice(tok, 1, 2))
}

fn remove_flag(flags: vec[str], name: str) -> vec[str] {
    let mut out: vec[str] = []
    let n = flags.len()
    let mut i: i64 = 0
    while i < n {
        let f = flags[i]
        if !str_eq(f, name) {
            out.push(f)
        }
        i = i + 1
    }
    return out
}

fn make_error(msg: str) -> CliParseResult {
    return CliParseResult {
        ok: false,
        error: msg,
        subcommand: "",
        flags: [],
        options: [],
        positionals: [],
    }
}

fn parse_internal(argv: vec[str], value_flags: vec[str], extract_subcommand: bool) -> CliParseResult {
    let mut flags: vec[str] = []
    let mut options: vec[CliOption] = []
    let mut positionals: vec[str] = []
    let mut subcommand = ""
    let mut after_sep = false

    let argc = argv.len()
    let mut i: i64 = 0
    while i < argc {
        let tok = argv[i]
        let tlen = str_len(tok)

        if after_sep {
            positionals.push(tok)
            i = i + 1
            continue
        }

        if str_eq(tok, "--") {
            after_sep = true
            i = i + 1
            continue
        }

        // Long option or flag: --name, --name=value, --no-name
        if tlen > 2 && str_eq(str_slice(tok, 0, 2), "--") {
            let body = str_slice(tok, 2, tlen)
            let eq_pos = find_char(body, "=")
            if eq_pos >= 0 {
                let name = str_slice(body, 0, eq_pos)
                let val = str_slice(body, eq_pos + 1, str_len(body))
                if !is_valid_flag_name(name) {
                    return make_error(str_concat("invalid option name: ", tok))
                }
                options.push(CliOption { name: name, value: val })
                i = i + 1
                continue
            }

            if !is_valid_flag_name(body) {
                return make_error(str_concat("invalid flag name: ", tok))
            }

            if vec_contains_str(value_flags, body) {
                if i + 1 >= argc {
                    return make_error(str_concat("missing value for option --", body))
                }
                let val = argv[i + 1]
                options.push(CliOption { name: body, value: val })
                i = i + 2
                continue
            }

            // Support --no-<flag> negation for boolean flags
            if str_len(body) > 3 && str_eq(str_slice(body, 0, 3), "no-") {
                let base = str_slice(body, 3, str_len(body))
                flags = remove_flag(flags, base)
                if !vec_contains_str(flags, body) {
                    flags.push(body)
                }
                i = i + 1
                continue
            }

            flags = remove_flag(flags, str_concat("no-", body))
            if !vec_contains_str(flags, body) {
                flags.push(body)
            }
            i = i + 1
            continue
        }

        // Short option or flag: -f, -p 8080, -p=8080 (excluding "-" and negative numbers like "-42")
        if tlen >= 2 && str_eq(str_slice(tok, 0, 1), "-") && !is_negative_number(tok) {
            let body = str_slice(tok, 1, tlen)
            let eq_pos = find_char(body, "=")
            if eq_pos >= 0 {
                let name = str_slice(body, 0, eq_pos)
                let val = str_slice(body, eq_pos + 1, str_len(body))
                if !is_valid_flag_name(name) {
                    return make_error(str_concat("invalid short option: ", tok))
                }
                options.push(CliOption { name: name, value: val })
                i = i + 1
                continue
            }

            if !is_valid_flag_name(body) {
                return make_error(str_concat("invalid short flag: ", tok))
            }

            if vec_contains_str(value_flags, body) {
                if i + 1 >= argc {
                    return make_error(str_concat("missing value for option -", body))
                }
                let val = argv[i + 1]
                options.push(CliOption { name: body, value: val })
                i = i + 2
                continue
            }

            if !vec_contains_str(flags, body) {
                flags.push(body)
            }
            i = i + 1
            continue
        }

        // Positional or subcommand
        if extract_subcommand && str_len(subcommand) == 0 && positionals.len() == 0 {
            subcommand = tok
        } else {
            positionals.push(tok)
        }
        i = i + 1
    }

    return CliParseResult {
        ok: true,
        error: "",
        subcommand: subcommand,
        flags: flags,
        options: options,
        positionals: positionals,
    }
}

// Parses CLI arguments (without program name).
// `value_flags` lists flag names (without leading dashes, e.g. "port", "p", "config")
// that consume the next argument token as their value when not using "=" syntax.
pub fn parse_args(argv: vec[str], value_flags: vec[str]) -> CliParseResult {
    return parse_internal(argv, value_flags, false)
}

// Parses CLI arguments and captures the first positional token before "--" as `subcommand`.
pub fn parse_args_with_subcommand(argv: vec[str], value_flags: vec[str]) -> CliParseResult {
    return parse_internal(argv, value_flags, true)
}

// Returns true if boolean flag `name` (without leading dashes) is set.
pub fn has_flag(r: CliParseResult, name: str) -> bool {
    if !r.ok {
        return false
    }
    return vec_contains_str(r.flags, name)
}

// Returns the last value supplied for option `name`, or None if absent.
pub fn get_option(r: CliParseResult, name: str) -> opt[str] {
    if !r.ok {
        return None
    }
    let n = r.options.len()
    let mut i = n - 1
    while i >= 0 {
        let item = r.options[i]
        if str_eq(item.name, name) {
            return Some(item.value)
        }
        i = i - 1
    }
    return None
}

// Returns all values supplied for repeatable option `name` in order of appearance.
pub fn get_option_all(r: CliParseResult, name: str) -> vec[str] {
    let mut out: vec[str] = []
    if !r.ok {
        return out
    }
    let n = r.options.len()
    let mut i: i64 = 0
    while i < n {
        let item = r.options[i]
        if str_eq(item.name, name) {
            out.push(item.value)
        }
        i = i + 1
    }
    return out
}

// Returns the option value for `name`, or `default_val` if not present.
pub fn get_option_or(r: CliParseResult, name: str, default_val: str) -> str {
    match get_option(r, name) {
        Some(v) => { return v }
        None => { return default_val }
    }
}

// Strictly parses a signed 64-bit integer string without overflow.
pub fn parse_i64_strict(raw: str) -> res[i64, str] {
    let n = str_len(raw)
    if n == 0 {
        return Err("integer value must not be empty")
    }
    let mut i: i64 = 0
    let mut neg = false
    if str_eq(str_slice(raw, 0, 1), "-") {
        neg = true
        i = 1
    } else if str_eq(str_slice(raw, 0, 1), "+") {
        i = 1
    }
    if i >= n {
        return Err("integer value has no digits")
    }
    // Cap at 18 digits (<= 999_999_999_999_999_999) to guarantee zero i64 overflow in C99.
    let mut digits: i64 = 0
    let mut acc: i64 = 0
    while i < n {
        let d = digit_value(str_slice(raw, i, i + 1))
        if d < 0 {
            return Err("integer value must contain only ASCII digits")
        }
        if acc > 0 || d > 0 {
            digits = digits + 1
            if digits > 18 {
                return Err("integer value out of safe i64 range")
            }
        }
        acc = acc * 10 + d
        i = i + 1
    }
    if neg {
        return Ok(0 - acc)
    }
    return Ok(acc)
}

// Retrieves option `name` and parses it strictly as an i64.
pub fn get_option_i64(r: CliParseResult, name: str) -> res[i64, str] {
    match get_option(r, name) {
        Some(v) => { return parse_i64_strict(v) }
        None => { return Err(str_concat("missing required integer option: ", name)) }
    }
}

// Retrieves option `name` as boolean ("true"/"1"/"yes" or "false"/"0"/"no"),
// returning `default_val` if absent.
pub fn get_option_bool(r: CliParseResult, name: str, default_val: bool) -> res[bool, str] {
    match get_option(r, name) {
        None => { return Ok(default_val) }
        Some(v) => {
            if str_eq(v, "true") || str_eq(v, "TRUE") || str_eq(v, "1") || str_eq(v, "yes") {
                return Ok(true)
            }
            if str_eq(v, "false") || str_eq(v, "FALSE") || str_eq(v, "0") || str_eq(v, "no") {
                return Ok(false)
            }
            return Err(str_concat("invalid boolean option value: ", v))
        }
    }
}

// Validates that every option name in `required` was provided.
pub fn validate_required_options(r: CliParseResult, required: vec[str]) -> res[bool, str] {
    if !r.ok {
        return Err(r.error)
    }
    let n = required.len()
    let mut i: i64 = 0
    while i < n {
        let name = required[i]
        match get_option(r, name) {
            Some(_) => {}
            None => { return Err(str_concat("missing required option: --", name)) }
        }
        i = i + 1
    }
    return Ok(true)
}

pub fn positional_count(r: CliParseResult) -> i64 {
    if !r.ok {
        return 0
    }
    return r.positionals.len()
}

pub fn get_positional(r: CliParseResult, idx: i64) -> opt[str] {
    if !r.ok || idx < 0 || idx >= r.positionals.len() {
        return None
    }
    return Some(r.positionals[idx])
}
