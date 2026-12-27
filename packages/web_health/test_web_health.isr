mod test_web_health
import lib

pub fn test_health_body() -> bool {
    let ok_json = health_body("api", true)
    if !str_contains(ok_json, "api") { return false }
    let bad_json = health_body("api", false)
    return str_contains(bad_json, "api")
}
