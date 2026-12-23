mod test_redis_live_e2e
import redis_client

fn redis_roundtrip(fd: i64, cmd: str) -> res[RespValue, str]
    uses [Net.Listen]
{
    match tcp_write_all_timeout(fd, cmd, 2000) {
        Ok(_) => {
        }
        Err(e) => return Err(e),
    }
    match tcp_read_timeout(fd, 4096, 2000) {
        Ok(chunk) => {
            let raw: str = trust(chunk)
            return parse_resp(raw)
        }
        Err(e) => return Err(e),
    }
}

fn connect_redis() -> i64
    uses [Net.Listen]
{
    return tcp_connect_timeout("127.0.0.1", 6379, 2000)
}

pub fn test_redis_live_connect() -> bool
    uses [Net.Listen]
{
    let fd: i64 = connect_redis()
    if fd < 0 {
        return false
    }
    tcp_close(fd)
    return true
}

pub fn test_redis_live_ping() -> bool
    uses [Net.Listen]
{
    let fd: i64 = connect_redis()
    if fd < 0 {
        return false
    }
    let mut ok = false
    match cmd_ping() {
        Ok(wire) => {
            match redis_roundtrip(fd, wire) {
                Ok(v) => ok = str_eq(v.kind, "simple_string") && str_eq(v.str_val, "PONG") && !v.is_null,
                Err(_) => {
                }
            }
        }
        Err(_) => {
        }
    }
    tcp_close(fd)
    return ok
}

pub fn test_redis_live_set_get_del() -> bool
    uses [Net.Listen]
{
    let fd: i64 = connect_redis()
    if fd < 0 {
        return false
    }
    let mut ok = true
    match cmd_set("isurus:e2e:key", "hello") {
        Ok(wire) => {
            match redis_roundtrip(fd, wire) {
                Ok(v) => {
                    if !str_eq(v.kind, "simple_string") || !str_eq(v.str_val, "OK") {
                        ok = false
                    }
                }
                Err(_) => ok = false,
            }
        }
        Err(_) => ok = false,
    }
    match cmd_get("isurus:e2e:key") {
        Ok(wire) => {
            match redis_roundtrip(fd, wire) {
                Ok(v) => {
                    if !str_eq(v.kind, "bulk_string") || !str_eq(v.str_val, "hello") {
                        ok = false
                    }
                }
                Err(_) => ok = false,
            }
        }
        Err(_) => ok = false,
    }
    match cmd_del("isurus:e2e:key") {
        Ok(wire) => {
            match redis_roundtrip(fd, wire) {
                Ok(v) => {
                    if !str_eq(v.kind, "integer") || v.int_val != 1 {
                        ok = false
                    }
                }
                Err(_) => ok = false,
            }
        }
        Err(_) => ok = false,
    }
    tcp_close(fd)
    return ok
}
