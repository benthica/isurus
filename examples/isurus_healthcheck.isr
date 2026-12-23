mod isurus_healthcheck

pub fn parse_health(body: str) -> res[str, str] {
    match json_get(body, "status") {
        Some(st) => {
            if str_eq(st, "ok") {
                return Ok(str_concat("HEALTHY: ", st))
            }
            return Err(str_concat("UNHEALTHY: ", st))
        }
        None => return Err("MISSING_STATUS"),
    }
    return Err("MISSING_STATUS")
}

pub fn test_health_parser() {
    match parse_health("{\"status\":\"ok\",\"version\":\"1.0.0\"}") {
        Ok(msg) => assert_str_eq(msg, "HEALTHY: ok"),
        Err(_) => assert(false),
    }
    match parse_health("{\"status\":\"degraded\"}") {
        Ok(_) => assert(false),
        Err(e) => assert_str_eq(e, "UNHEALTHY: degraded"),
    }
}

pub fn check_endpoint() -> res[str, str]
    uses [Env, Net.Http]
{
    match env_get("ISURUS_HEALTH_URL") {
        Some(url) => {
            let body = http_get(url)?
            return parse_health(body)
        }
        None => return Ok("NO_URL_CONFIGURED"),
    }
    return Ok("NO_URL_CONFIGURED")
}

pub fn main()
    uses [IO, Env, Net.Http]
{
    match check_endpoint() {
        Ok(msg) => print(msg),
        Err(e) => print(e),
    }
}
