mod test_http_server
import lib

pub fn test_responses() -> bool {
    let r1 = text_response(200, "ok")
    if r1.status != 200 { return false }
    if !str_eq(r1.body, "ok") { return false }
    let r2 = json_response(201, "{\"ok\":true}")
    return r2.status == 201
}
