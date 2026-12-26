mod isurus_config_12factor

#[derive(Json)]
pub struct EnvEntry {
    key: str,
    value: str,
    is_secret: bool,
}

pub fn is_secret_key(key: str) -> bool {
    return key.contains("SECRET") || key.contains("PASSWORD") || key.contains("TOKEN") || key.contains("API_KEY")
}

pub fn redact_value(key: str, val: str) -> str {
    if is_secret_key(key) {
        return "[REDACTED]"
    }
    return val
}

pub fn parse_env_line(line: str) -> opt[EnvEntry] {
    if line.is_empty() || line.starts_with("#") || !line.contains("=") {
        return None
    }
    let parts = str_split(line, "=")
    let k = parts.first().unwrap_or("")
    if k.is_empty() {
        return None
    }
    let v = parts.get(1).unwrap_or("")
    return Some(EnvEntry {
        key: k,
        value: v,
        is_secret: is_secret_key(k),
    })
}

pub fn parse_bool_env(raw: str, default_val: bool) -> bool {
    if str_eq(raw, "true") || str_eq(raw, "1") || str_eq(raw, "yes") {
        return true
    }
    if str_eq(raw, "false") || str_eq(raw, "0") || str_eq(raw, "no") {
        return false
    }
    return default_val
}

pub fn validate_port(port: i64) -> res[i64, str]
    pre port >= 0
{
    if port < 1 || port > 65535 {
        return Err("port must be in 1..=65535")
    }
    return Ok(port)
}

pub fn test_env_line_parsing_and_secrets() {
    assert(parse_env_line("# comment").is_none())
    assert(parse_env_line("").is_none())
    let e1 = parse_env_line("PORT=8080")
    assert(e1.is_some())
    match e1 {
        Some(entry) => {
            assert_str_eq(entry.key, "PORT")
            assert_str_eq(entry.value, "8080")
            assert(!entry.is_secret)
            assert_str_eq(redact_value(entry.key, entry.value), "8080")
        }
        None => assert(false),
    }
    let e2 = parse_env_line("JWT_SECRET=supersecret")
    match e2 {
        Some(entry) => {
            assert(entry.is_secret)
            assert_str_eq(redact_value(entry.key, entry.value), "[REDACTED]")
        }
        None => assert(false),
    }
}

pub fn test_bool_and_port_validation() {
    assert(parse_bool_env("true", false))
    assert(parse_bool_env("1", false))
    assert(!parse_bool_env("false", true))
    assert(parse_bool_env("unknown", true))
    assert_eq(validate_port(8080).unwrap_or(0), 8080)
    assert(validate_port(0).is_err())
    assert(validate_port(70000).is_err())
}

pub fn test_env_entry_json() {
    let e = EnvEntry { key: "APP_ENV", value: "prod", is_secret: false }
    let j = EnvEntry_to_json(e)
    assert(j.contains("\"key\":\"APP_ENV\""))
    assert(j.contains("\"value\":\"prod\""))
}
