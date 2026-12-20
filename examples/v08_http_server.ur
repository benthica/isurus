mod v08_http_server

pub fn serve(port: i64) -> res[str, str]
    uses [Net.Listen]
{
    return http_serve_once(port, "{\"status\":\"ok\",\"service\":\"ur\"}")
}

pub fn main()
    uses [IO, Net.Listen]
{
    match serve(18088) {
        Ok(path) => print(path),
        Err(e) => print(e),
    }
}
