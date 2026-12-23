mod test_env_config

import lib

pub fn test_parse_port_valid() -> bool {
    let mut ok = true
    match parse_port("1") {
        Ok(p) => { if p != 1 { ok = false } }
        Err(_) => { ok = false }
    }
    match parse_port("80") {
        Ok(p) => { if p != 80 { ok = false } }
        Err(_) => { ok = false }
    }
    match parse_port("443") {
        Ok(p) => { if p != 443 { ok = false } }
        Err(_) => { ok = false }
    }
    match parse_port("8080") {
        Ok(p) => { if p != 8080 { ok = false } }
        Err(_) => { ok = false }
    }
    match parse_port("65535") {
        Ok(p) => { if p != 65535 { ok = false } }
        Err(_) => { ok = false }
    }
    match parse_port("00080") {
        Ok(p) => { if p != 80 { ok = false } }
        Err(_) => { ok = false }
    }
    return ok
}

pub fn test_parse_port_rejects_invalid() -> bool {
    let mut ok = true
    match parse_port("") { Ok(_) => { ok = false } Err(_) => {} }
    match parse_port("0") { Ok(_) => { ok = false } Err(_) => {} }
    match parse_port("0000") { Ok(_) => { ok = false } Err(_) => {} }
    match parse_port("65536") { Ok(_) => { ok = false } Err(_) => {} }
    match parse_port("99999999999999999999") { Ok(_) => { ok = false } Err(_) => {} }
    match parse_port("-1") { Ok(_) => { ok = false } Err(_) => {} }
    match parse_port("+8080") { Ok(_) => { ok = false } Err(_) => {} }
    match parse_port("abc") { Ok(_) => { ok = false } Err(_) => {} }
    match parse_port("80a") { Ok(_) => { ok = false } Err(_) => {} }
    match parse_port("80.0") { Ok(_) => { ok = false } Err(_) => {} }
    match parse_port(" 8080 ") { Ok(_) => { ok = false } Err(_) => {} }
    match parse_port("80 80") { Ok(_) => { ok = false } Err(_) => {} }
    return ok
}

pub fn test_validate_log_level() -> bool {
    let mut ok = true
    match validate_log_level("debug") {
        Ok(v) => { if !str_eq(v, "debug") { ok = false } }
        Err(_) => { ok = false }
    }
    match validate_log_level("INFO") {
        Ok(v) => { if !str_eq(v, "info") { ok = false } }
        Err(_) => { ok = false }
    }
    match validate_log_level("  Warn  ") {
        Ok(v) => { if !str_eq(v, "warn") { ok = false } }
        Err(_) => { ok = false }
    }
    match validate_log_level("Error") {
        Ok(v) => { if !str_eq(v, "error") { ok = false } }
        Err(_) => { ok = false }
    }
    match validate_log_level("") { Ok(_) => { ok = false } Err(_) => {} }
    match validate_log_level("   ") { Ok(_) => { ok = false } Err(_) => {} }
    match validate_log_level("trace") { Ok(_) => { ok = false } Err(_) => {} }
    match validate_log_level("verbose") { Ok(_) => { ok = false } Err(_) => {} }
    match validate_log_level("warning") { Ok(_) => { ok = false } Err(_) => {} }
    return ok
}

pub fn test_validate_config_valid() -> bool {
    match validate_config(
        "127.0.0.1",
        "8080",
        "postgres://app:supersecret@db.internal:5432/prod",
        "tok_live_987654",
        "INFO",
    ) {
        Ok(cfg) => {
            return str_eq(cfg.host, "127.0.0.1")
                && cfg.port == 8080
                && str_eq(cfg.database_url, "postgres://app:supersecret@db.internal:5432/prod")
                && str_eq(cfg.api_token, "tok_live_987654")
                && str_eq(cfg.log_level, "info")
        }
        Err(_) => {
            return false
        }
    }
}

pub fn test_validate_config_rejects_empty_and_invalid() -> bool {
    let mut ok = true
    match validate_config("", "8080", "postgres://u:p@h/db", "tok", "info") {
        Ok(_) => { ok = false } Err(_) => {}
    }
    match validate_config("   ", "8080", "postgres://u:p@h/db", "tok", "info") {
        Ok(_) => { ok = false } Err(_) => {}
    }
    match validate_config("bad host", "8080", "postgres://u:p@h/db", "tok", "info") {
        Ok(_) => { ok = false } Err(_) => {}
    }
    match validate_config("localhost", "0", "postgres://u:p@h/db", "tok", "info") {
        Ok(_) => { ok = false } Err(_) => {}
    }
    match validate_config("localhost", "8080", "", "tok", "info") {
        Ok(_) => { ok = false } Err(_) => {}
    }
    match validate_config("localhost", "8080", "   ", "tok", "info") {
        Ok(_) => { ok = false } Err(_) => {}
    }
    match validate_config("localhost", "8080", "postgres://u:p@h/db", "", "info") {
        Ok(_) => { ok = false } Err(_) => {}
    }
    match validate_config("localhost", "8080", "postgres://u:p@h/db", "  \t ", "info") {
        Ok(_) => { ok = false } Err(_) => {}
    }
    match validate_config("localhost", "8080", "postgres://u:p@h/db", "tok", "trace") {
        Ok(_) => { ok = false } Err(_) => {}
    }
    return ok
}

pub fn test_config_summary_redacts_secrets() -> bool {
    let mut ok = true
    match validate_config(
        "0.0.0.0",
        "8443",
        "postgres://svc:p@ss:word@db.internal:5432/app?password=leakme",
        "tok_secret_abcdef",
        "warn",
    ) {
        Ok(cfg) => {
            let s = config_summary_redacted(cfg)
            if str_contains(s, "p@ss:word") { ok = false }
            if str_contains(s, "ss:word") { ok = false }
            if str_contains(s, "leakme") { ok = false }
            if str_contains(s, "tok_secret_abcdef") { ok = false }
            if !str_contains(s, "postgres://svc:[REDACTED]@db.internal:5432/app?[REDACTED]") { ok = false }
            if !str_contains(s, "api_token=[REDACTED]") { ok = false }
            if !str_contains(s, "host=0.0.0.0") { ok = false }
            if !str_contains(s, "port=8443") { ok = false }
            if !str_contains(s, "log_level=warn") { ok = false }
        }
        Err(_) => {
            ok = false
        }
    }

    // Opaque non-URI database_url must also be fully redacted.
    match validate_config("localhost", "8080", "raw-secret-dsn", "tok_xyz", "debug") {
        Ok(cfg) => {
            let s = config_summary_redacted(cfg)
            if str_contains(s, "raw-secret-dsn") { ok = false }
            if str_contains(s, "tok_xyz") { ok = false }
            if !str_contains(s, "database_url=[REDACTED]") { ok = false }
        }
        Err(_) => {
            ok = false
        }
    }

    // Userinfo without ':' (token-in-username) must also be redacted.
    match validate_config("localhost", "8080", "redis://my-redis-token@cache:6379/0", "tok_xyz", "error") {
        Ok(cfg) => {
            let s = config_summary_redacted(cfg)
            if str_contains(s, "my-redis-token") { ok = false }
            if !str_contains(s, "redis://[REDACTED]@cache:6379/0") { ok = false }
        }
        Err(_) => {
            ok = false
        }
    }

    return ok
}
