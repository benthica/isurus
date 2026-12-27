mod test_isurus_config_12factor
import lib

pub fn test_secret_redaction_and_bool() -> bool {
    if !is_secret_key("DB_PASSWORD") { return false }
    if is_secret_key("APP_PORT") { return false }
    if str_eq(redact_value("API_SECRET", "topsecret"), "topsecret") { return false }
    if !parse_bool_env("true", false) { return false }
    return !parse_bool_env("0", true)
}
