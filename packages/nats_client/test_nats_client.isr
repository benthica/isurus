mod test_nats_client

import nats_client

pub fn test_subject_validation_and_wildcards() -> bool {
    let mut ok = true
    if !is_valid_publish_subject("orders.created") { ok = false }
    if !is_valid_publish_subject("a") { ok = false }
    if is_valid_publish_subject("") { ok = false }
    if is_valid_publish_subject(".leading") { ok = false }
    if is_valid_publish_subject("trailing.") { ok = false }
    if is_valid_publish_subject("a..b") { ok = false }
    if is_valid_publish_subject("orders.*") { ok = false }
    if is_valid_publish_subject("orders.>") { ok = false }
    if is_valid_publish_subject("bad subject") { ok = false }
    if is_valid_publish_subject("bad\r\nsub") { ok = false }

    if !is_valid_subject("orders.*", true) { ok = false }
    if !is_valid_subject("orders.>", true) { ok = false }
    if is_valid_subject("orders.>.more", true) { ok = false }
    if is_valid_subject("orders.a*b", true) { ok = false }

    if !subject_matches("orders.*", "orders.created") { ok = false }
    if subject_matches("orders.*", "orders.us.created") { ok = false }
    if !subject_matches("orders.>", "orders.us.created") { ok = false }
    if !subject_matches("orders.>", "orders.created") { ok = false }
    if subject_matches("orders.>", "orders") { ok = false }
    if !subject_matches("a.*.c", "a.b.c") { ok = false }
    if subject_matches("a.*.c", "a.b.d") { ok = false }
    return ok
}

pub fn test_encode_commands_and_injection_defense() -> bool {
    let mut ok = true
    if !str_eq(encode_ping(), "PING\r\n") { ok = false }
    if !str_eq(encode_pong(), "PONG\r\n") { ok = false }

    match encode_connect("{\"verbose\":false,\"pedantic\":true}") {
        Ok(w) => {
            if !str_eq(w, "CONNECT {\"verbose\":false,\"pedantic\":true}\r\n") { ok = false }
        }
        Err(_) => { ok = false }
    }
    match encode_connect("{\"a\":1}\r\nPING") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }

    match encode_pub("events.login", "", "hello") {
        Ok(w) => {
            if !str_eq(w, "PUB events.login 5\r\nhello\r\n") { ok = false }
        }
        Err(_) => { ok = false }
    }
    match encode_pub("events.login", "inbox.1", "hi") {
        Ok(w) => {
            if !str_eq(w, "PUB events.login inbox.1 2\r\nhi\r\n") { ok = false }
        }
        Err(_) => { ok = false }
    }
    match encode_pub("events.login\r\nPUB evil 0", "", "x") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }

    let hdrs = "NATS/1.0\r\nX-Trace: abc\r\n\r\n"
    match encode_hpub("events.login", "", hdrs, "body") {
        Ok(w) => {
            let expected = str_concat("HPUB events.login 26 30\r\n", str_concat(hdrs, "body\r\n"))
            if !str_eq(w, expected) { ok = false }
        }
        Err(_) => { ok = false }
    }
    match encode_hpub("events.login", "", "BAD-HDR\r\n\r\n", "body") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }

    match encode_sub("orders.>", "workers", "1") {
        Ok(w) => {
            if !str_eq(w, "SUB orders.> workers 1\r\n") { ok = false }
        }
        Err(_) => { ok = false }
    }
    match encode_unsub("1", 10) {
        Ok(w) => {
            if !str_eq(w, "UNSUB 1 10\r\n") { ok = false }
        }
        Err(_) => { ok = false }
    }
    match encode_unsub("1", 0) {
        Ok(w) => {
            if !str_eq(w, "UNSUB 1\r\n") { ok = false }
        }
        Err(_) => { ok = false }
    }
    return ok
}

pub fn test_parse_server_frames() -> bool {
    let mut ok = true

    match parse_server_frame("INFO {\"server_id\":\"N1\"}\r\n") {
        Ok(r) => {
            if !str_eq(r.frame.kind, "INFO") || !str_eq(r.frame.info_json, "{\"server_id\":\"N1\"}") {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }

    match parse_server_frame("+OK\r\n") {
        Ok(r) => { if !str_eq(r.frame.kind, "OK") { ok = false } }
        Err(_) => { ok = false }
    }

    match parse_server_frame("-ERR 'Authorization Violation'\r\n") {
        Ok(r) => {
            if !str_eq(r.frame.kind, "ERR") || !str_eq(r.frame.err_msg, "'Authorization Violation'") {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }

    let stream = "MSG foo.bar 9 inbox.42 5\r\nhello\r\nPING\r\n"
    match parse_server_frame_at(stream, 0, 1024) {
        Ok(r1) => {
            if !str_eq(r1.frame.kind, "MSG") || !str_eq(r1.frame.subject, "foo.bar")
                || !str_eq(r1.frame.sid, "9") || !str_eq(r1.frame.reply_to, "inbox.42")
                || !str_eq(r1.frame.payload, "hello") {
                ok = false
            }
            match parse_server_frame_at(stream, r1.next_pos, 1024) {
                Ok(r2) => {
                    if !str_eq(r2.frame.kind, "PING") { ok = false }
                }
                Err(_) => { ok = false }
            }
        }
        Err(_) => { ok = false }
    }

    let hraw = "HMSG foo.bar 2 26 30\r\nNATS/1.0\r\nX-Trace: abc\r\n\r\nbody\r\n"
    match parse_server_frame(hraw) {
        Ok(rh) => {
            if !str_eq(rh.frame.kind, "HMSG")
                || !str_eq(rh.frame.headers, "NATS/1.0\r\nX-Trace: abc\r\n\r\n")
                || !str_eq(rh.frame.payload, "body") {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }

    // Payload limit enforced
    match parse_server_frame_at("MSG a 1 5\r\nhello\r\n", 0, 4) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}
