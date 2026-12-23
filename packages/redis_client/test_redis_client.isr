mod test_redis_client

import redis_client

pub fn test_simple_string_roundtrip() -> bool {
    let mut ok = true
    match encode_simple_string("OK") {
        Ok(wire) => {
            if !str_eq(wire, "+OK\r\n") { ok = false }
            match parse_resp(wire) {
                Ok(v) => {
                    if !str_eq(v.kind, "simple_string") || !str_eq(v.str_val, "OK") || !resp_is_ok(v) || v.is_null {
                        ok = false
                    }
                }
                Err(_) => { ok = false }
            }
        }
        Err(_) => { ok = false }
    }
    // Empty simple string
    match encode_simple_string("") {
        Ok(wire) => {
            if !str_eq(wire, "+\r\n") { ok = false }
            match parse_resp(wire) {
                Ok(v) => {
                    if !str_eq(v.kind, "simple_string") || !str_eq(v.str_val, "") || resp_is_ok(v) {
                        ok = false
                    }
                }
                Err(_) => { ok = false }
            }
        }
        Err(_) => { ok = false }
    }
    // CRLF rejected
    match encode_simple_string("OK\r\n+EVIL") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}

pub fn test_error_reply_roundtrip_and_crlf() -> bool {
    let mut ok = true
    match encode_error("ERR unknown command 'FOO'") {
        Ok(wire) => {
            if !str_eq(wire, "-ERR unknown command 'FOO'\r\n") { ok = false }
            match parse_resp(wire) {
                Ok(v) => {
                    if !str_eq(v.kind, "error")
                        || !resp_is_error(v)
                        || !str_eq(v.str_val, "ERR unknown command 'FOO'") {
                        ok = false
                    }
                }
                Err(_) => { ok = false }
            }
        }
        Err(_) => { ok = false }
    }
    match encode_error("ERR bad\nmsg") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}

pub fn test_integer_roundtrip_and_invalid() -> bool {
    let mut ok = true
    let cases = [0, 1, 42, -7, 123456789]
    let mut i = 0
    while i < cases.len() {
        let n = cases[i]
        let wire = encode_integer(n)
        match parse_resp(wire) {
            Ok(v) => {
                if !str_eq(v.kind, "integer") || v.int_val != n || v.is_null {
                    ok = false
                }
            }
            Err(_) => { ok = false }
        }
        i = i + 1
    }
    if !str_eq(encode_integer(-7), ":-7\r\n") { ok = false }
    // Malformed integers must fail
    match parse_resp(":abc\r\n") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match parse_resp(":-\r\n") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match parse_resp(":\r\n") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}

pub fn test_bulk_string_roundtrip_and_null() -> bool {
    let mut ok = true
    let wire = encode_bulk_string("hello world")
    if !str_eq(wire, "$11\r\nhello world\r\n") { ok = false }
    match parse_resp(wire) {
        Ok(v) => {
            if !str_eq(v.kind, "bulk_string") || !str_eq(v.str_val, "hello world") || v.is_null {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }
    // Empty bulk string
    let empty_wire = encode_bulk_string("")
    if !str_eq(empty_wire, "$0\r\n\r\n") { ok = false }
    match parse_resp(empty_wire) {
        Ok(v) => {
            if !str_eq(v.kind, "bulk_string") || !str_eq(v.str_val, "") || v.is_null {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }
    // Bulk string containing embedded CRLF is length-prefixed and parses cleanly
    let ml_wire = encode_bulk_string("a\r\nb")
    if !str_eq(ml_wire, "$4\r\na\r\nb\r\n") { ok = false }
    match parse_resp(ml_wire) {
        Ok(v) => {
            if !str_eq(v.kind, "bulk_string") || !str_eq(v.str_val, "a\r\nb") {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }
    // Null bulk string
    let null_wire = encode_null_bulk()
    if !str_eq(null_wire, "$-1\r\n") { ok = false }
    match parse_resp(null_wire) {
        Ok(v) => {
            if !str_eq(v.kind, "null_bulk") || !resp_is_null(v) {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }
    // Truncated / malformed bulk strings must fail
    match parse_resp("$5\r\nabc\r\n") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match parse_resp("$3\r\nabcXX") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match parse_resp("$-2\r\n") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}

pub fn test_array_roundtrip_nested_and_null() -> bool {
    let mut ok = true
    let frames = [
        encode_bulk_string("SET"),
        encode_bulk_string("k"),
        encode_integer(99),
        encode_null_bulk(),
    ]
    let wire = encode_array_raw(frames)
    let expected = "*4\r\n$3\r\nSET\r\n$1\r\nk\r\n:99\r\n$-1\r\n"
    if !str_eq(wire, expected) { ok = false }
    match parse_resp(wire) {
        Ok(v) => {
            if !str_eq(v.kind, "array") || v.items.len() != 4 || v.is_null {
                ok = false
            } else {
                match parse_resp(v.items[2]) {
                    Ok(elem) => {
                        if !str_eq(elem.kind, "integer") || elem.int_val != 99 {
                            ok = false
                        }
                    }
                    Err(_) => { ok = false }
                }
                match parse_resp(v.items[3]) {
                    Ok(elem) => {
                        if !resp_is_null(elem) { ok = false }
                    }
                    Err(_) => { ok = false }
                }
            }
        }
        Err(_) => { ok = false }
    }
    // Null array
    let null_arr = encode_null_array()
    if !str_eq(null_arr, "*-1\r\n") { ok = false }
    match parse_resp(null_arr) {
        Ok(v) => {
            if !str_eq(v.kind, "null_array") || !resp_is_null(v) { ok = false }
        }
        Err(_) => { ok = false }
    }
    // Empty array
    let empty_arr = encode_array_raw([])
    if !str_eq(empty_arr, "*0\r\n") { ok = false }
    match parse_resp(empty_arr) {
        Ok(v) => {
            if !str_eq(v.kind, "array") || v.items.len() != 0 || v.is_null { ok = false }
        }
        Err(_) => { ok = false }
    }
    return ok
}

pub fn test_crlf_injection_rejected() -> bool {
    let mut ok = true
    if has_crlf("safe-key:123") { ok = false }
    if !has_crlf("bad\rkey") { ok = false }
    if !has_crlf("bad\nkey") { ok = false }

    match encode_command("", []) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match encode_command("GET\r\nFLUSHALL", ["k"]) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match encode_command("GET", ["k\r\nFLUSHALL"]) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match cmd_get("user:1\r\nFLUSHDB") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match cmd_set("k", "v\nX") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match cmd_set_opts("k\r", "v", 60, true) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match cmd_hset("hash", "field\r\n", "val") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match cmd_publish("chan\n1", "hello") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match cmd_get("") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match cmd_set_opts("k", "v", -1, false) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match cmd_expire("k", -5) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}

pub fn test_command_builders() -> bool {
    let mut ok = true
    match cmd_ping() {
        Ok(w) => { if !str_eq(w, "*1\r\n$4\r\nPING\r\n") { ok = false } }
        Err(_) => { ok = false }
    }
    match cmd_ping_msg("hi") {
        Ok(w) => { if !str_eq(w, "*2\r\n$4\r\nPING\r\n$2\r\nhi\r\n") { ok = false } }
        Err(_) => { ok = false }
    }
    match cmd_get("session:1") {
        Ok(w) => { if !str_eq(w, "*2\r\n$3\r\nGET\r\n$9\r\nsession:1\r\n") { ok = false } }
        Err(_) => { ok = false }
    }
    match cmd_set("k", "val") {
        Ok(w) => { if !str_eq(w, "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$3\r\nval\r\n") { ok = false } }
        Err(_) => { ok = false }
    }
    match cmd_set_opts("k", "val", 60, true) {
        Ok(w) => {
            let exp = "*6\r\n$3\r\nSET\r\n$1\r\nk\r\n$3\r\nval\r\n$2\r\nEX\r\n$2\r\n60\r\n$2\r\nNX\r\n"
            if !str_eq(w, exp) { ok = false }
        }
        Err(_) => { ok = false }
    }
    match cmd_set_opts("k", "val", 0, false) {
        Ok(w) => {
            if !str_eq(w, "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$3\r\nval\r\n") { ok = false }
        }
        Err(_) => { ok = false }
    }
    match cmd_del("k") {
        Ok(w) => { if !str_eq(w, "*2\r\n$3\r\nDEL\r\n$1\r\nk\r\n") { ok = false } }
        Err(_) => { ok = false }
    }
    match cmd_expire("k", 120) {
        Ok(w) => { if !str_eq(w, "*3\r\n$6\r\nEXPIRE\r\n$1\r\nk\r\n$3\r\n120\r\n") { ok = false } }
        Err(_) => { ok = false }
    }
    match cmd_incr("hits") {
        Ok(w) => { if !str_eq(w, "*2\r\n$4\r\nINCR\r\n$4\r\nhits\r\n") { ok = false } }
        Err(_) => { ok = false }
    }
    match cmd_hget("user:1", "name") {
        Ok(w) => { if !str_eq(w, "*3\r\n$4\r\nHGET\r\n$6\r\nuser:1\r\n$4\r\nname\r\n") { ok = false } }
        Err(_) => { ok = false }
    }
    match cmd_hset("user:1", "name", "alice") {
        Ok(w) => {
            let exp = "*4\r\n$4\r\nHSET\r\n$6\r\nuser:1\r\n$4\r\nname\r\n$5\r\nalice\r\n"
            if !str_eq(w, exp) { ok = false }
        }
        Err(_) => { ok = false }
    }
    match cmd_lpush("jobs", "j1") {
        Ok(w) => { if !str_eq(w, "*3\r\n$5\r\nLPUSH\r\n$4\r\njobs\r\n$2\r\nj1\r\n") { ok = false } }
        Err(_) => { ok = false }
    }
    match cmd_rpop("jobs") {
        Ok(w) => { if !str_eq(w, "*2\r\n$4\r\nRPOP\r\n$4\r\njobs\r\n") { ok = false } }
        Err(_) => { ok = false }
    }
    match cmd_publish("events", "ready") {
        Ok(w) => {
            let exp = "*3\r\n$7\r\nPUBLISH\r\n$6\r\nevents\r\n$5\r\nready\r\n"
            if !str_eq(w, exp) { ok = false }
        }
        Err(_) => { ok = false }
    }
    return ok
}

pub fn test_stream_parse_and_unknown_prefix() -> bool {
    let mut ok = true
    let stream = "+PONG\r\n:5\r\n"
    match parse_resp_at(stream, 0) {
        Ok(p1) => {
            if !str_eq(p1.value.str_val, "PONG") { ok = false }
            match parse_resp_at(stream, p1.next_pos) {
                Ok(p2) => {
                    if p2.value.int_val != 5 || p2.next_pos != str_len(stream) { ok = false }
                }
                Err(_) => { ok = false }
            }
        }
        Err(_) => { ok = false }
    }
    match parse_resp("?bad\r\n") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match parse_resp("") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}
