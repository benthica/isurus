mod web_health

pub fn health_body(service: str, ok: bool) -> str {
    let left = str_concat("{\"service\":", json_quote(service))
    let right = str_concat("\"ok\":", str_concat(json_encode_bool(ok), "}"))
    return str_concat(str_concat(left, ","), right)
}

pub fn health_serve_once(port: i64, service: str) -> res[str, str]
    uses [Net.Listen]
{
    return http_serve_once(port, health_body(service, true))
}
