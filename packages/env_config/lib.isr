mod env_config

pub struct ServiceConfig {
    host: str,
    port: i64,
    database_url: str,
    api_token: str,
    log_level: str,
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

// Strictly parses a TCP/UDP port string in the range 1..=65535.
// Rejects empty strings, leading/trailing whitespace, signs, decimals,
// non-ASCII-digit characters, and out-of-range values without i64 overflow.
pub fn parse_port(raw: str) -> res[i64, str] {
    let n = str_len(raw)
    if n == 0 {
        return Err("port must not be empty")
    }
    let mut i = 0
    let mut acc: i64 = 0
    while i < n {
        let ch = str_slice(raw, i, i + 1)
        let d = digit_value(ch)
        if d < 0 {
            return Err("port must contain only ASCII digits 0-9")
        }
        // Safe: acc <= 65535 before this step, so acc * 10 + d <= 655359.
        acc = acc * 10 + d
        if acc > 65535 {
            return Err("port out of range: must be 1..=65535")
        }
        i = i + 1
    }
    if acc < 1 {
        return Err("port out of range: must be 1..=65535")
    }
    return Ok(acc)
}

fn char_eq_ci(ch: str, lower: str, upper: str) -> bool {
    return str_eq(ch, lower) || str_eq(ch, upper)
}

fn is_word_ci4(s: str, l0: str, u0: str, l1: str, u1: str, l2: str, u2: str, l3: str, u3: str) -> bool {
    if str_len(s) != 4 {
        return false
    }
    return char_eq_ci(str_slice(s, 0, 1), l0, u0)
        && char_eq_ci(str_slice(s, 1, 2), l1, u1)
        && char_eq_ci(str_slice(s, 2, 3), l2, u2)
        && char_eq_ci(str_slice(s, 3, 4), l3, u3)
}

fn is_word_ci5(
    s: str,
    l0: str, u0: str,
    l1: str, u1: str,
    l2: str, u2: str,
    l3: str, u3: str,
    l4: str, u4: str,
) -> bool {
    if str_len(s) != 5 {
        return false
    }
    return char_eq_ci(str_slice(s, 0, 1), l0, u0)
        && char_eq_ci(str_slice(s, 1, 2), l1, u1)
        && char_eq_ci(str_slice(s, 2, 3), l2, u2)
        && char_eq_ci(str_slice(s, 3, 4), l3, u3)
        && char_eq_ci(str_slice(s, 4, 5), l4, u4)
}

// Validates a log level and returns its canonical lowercase value.
// Accepts only: debug, info, warn, error (ASCII case-insensitive, trimmed).
pub fn validate_log_level(raw: str) -> res[str, str] {
    let trimmed = str_trim(raw)
    if is_word_ci5(trimmed, "d", "D", "e", "E", "b", "B", "u", "U", "g", "G") {
        return Ok("debug")
    }
    if is_word_ci4(trimmed, "i", "I", "n", "N", "f", "F", "o", "O") {
        return Ok("info")
    }
    if is_word_ci4(trimmed, "w", "W", "a", "A", "r", "R", "n", "N") {
        return Ok("warn")
    }
    if is_word_ci5(trimmed, "e", "E", "r", "R", "r", "R", "o", "O", "r", "R") {
        return Ok("error")
    }
    return Err("invalid log_level: expected debug, info, warn, or error")
}

fn has_ascii_whitespace(s: str) -> bool {
    return str_contains(s, " ")
        || str_contains(s, "\t")
        || str_contains(s, "\r")
        || str_contains(s, "\n")
}

// Validates startup service configuration in a fail-closed manner.
// Rejects empty/whitespace-only host, database_url, or api_token,
// whitespace inside host, invalid/out-of-range port, or unknown log level.
pub fn validate_config(
    host: str,
    port_raw: str,
    database_url: str,
    api_token: str,
    log_level: str,
) -> res[ServiceConfig, str] {
    let clean_host = str_trim(host)
    if str_len(clean_host) == 0 {
        return Err("host must not be empty")
    }
    if has_ascii_whitespace(clean_host) {
        return Err("host must not contain whitespace")
    }
    let clean_db = str_trim(database_url)
    if str_len(clean_db) == 0 {
        return Err("database_url must not be empty")
    }
    let clean_token = str_trim(api_token)
    if str_len(clean_token) == 0 {
        return Err("api_token must not be empty")
    }
    match parse_port(port_raw) {
        Ok(port) => {
            match validate_log_level(log_level) {
                Ok(level) => {
                    return Ok(ServiceConfig {
                        host: clean_host,
                        port: port,
                        database_url: clean_db,
                        api_token: clean_token,
                        log_level: level,
                    })
                }
                Err(msg) => {
                    return Err(msg)
                }
            }
        }
        Err(msg) => {
            return Err(msg)
        }
    }
}

fn find_substr_from(s: str, needle: str, start: i64) -> i64 {
    let s_len = str_len(s)
    let n_len = str_len(needle)
    if n_len == 0 || start < 0 || start + n_len > s_len {
        return -1
    }
    let mut i = start
    while i + n_len <= s_len {
        if str_eq(str_slice(s, i, i + n_len), needle) {
            return i
        }
        i = i + 1
    }
    return -1
}

// Redacts any password or userinfo token in a database URL.
// Uses the last '@' inside the authority component so passwords containing '@'
// never leak a trailing suffix. Opaque strings without '://' are fully redacted.
fn redact_database_url(url: str) -> str {
    let scheme_idx = find_substr_from(url, "://", 0)
    if scheme_idx < 0 {
        return "[REDACTED]"
    }
    let auth_start = scheme_idx + 3
    let total_len = str_len(url)

    // Find end of authority section (first '/', '?', or '#').
    let mut auth_end = total_len
    let slash_idx = find_substr_from(url, "/", auth_start)
    if slash_idx >= 0 && slash_idx < auth_end {
        auth_end = slash_idx
    }
    let q_idx = find_substr_from(url, "?", auth_start)
    if q_idx >= 0 && q_idx < auth_end {
        auth_end = q_idx
    }
    let hash_idx = find_substr_from(url, "#", auth_start)
    if hash_idx >= 0 && hash_idx < auth_end {
        auth_end = hash_idx
    }

    // Find the last '@' within [auth_start, auth_end).
    let mut last_at = -1
    let mut i = auth_start
    while i < auth_end {
        if str_eq(str_slice(url, i, i + 1), "@") {
            last_at = i
        }
        i = i + 1
    }

    let mut suffix = str_slice(url, auth_end, total_len)
    // Also redact query strings in case credentials appear as query parameters.
    let suffix_q = find_substr_from(suffix, "?", 0)
    if suffix_q >= 0 {
        suffix = str_concat(str_slice(suffix, 0, suffix_q), "?[REDACTED]")
    }

    if last_at < 0 {
        return str_concat(str_slice(url, 0, auth_end), suffix)
    }

    let prefix = str_slice(url, 0, auth_start)
    let userinfo = str_slice(url, auth_start, last_at)
    let host_part = str_slice(url, last_at, auth_end)
    let colon_idx = find_substr_from(userinfo, ":", 0)
    let mut redacted_userinfo = "[REDACTED]"
    if colon_idx >= 0 {
        redacted_userinfo = str_concat(str_slice(userinfo, 0, colon_idx + 1), "[REDACTED]")
    }
    return str_concat(str_concat(prefix, redacted_userinfo), str_concat(host_part, suffix))
}

// Formats a safe, loggable configuration summary.
// Never exposes raw `api_token` or `database_url` credentials/query strings.
pub fn config_summary_redacted(cfg: ServiceConfig) -> str {
    let p1 = str_concat("host=", cfg.host)
    let p2 = str_concat(p1, " port=")
    let p3 = str_concat(p2, i64_to_str(cfg.port))
    let p4 = str_concat(p3, " log_level=")
    let p5 = str_concat(p4, cfg.log_level)
    let p6 = str_concat(p5, " database_url=")
    let p7 = str_concat(p6, redact_database_url(cfg.database_url))
    return str_concat(p7, " api_token=[REDACTED]")
}
