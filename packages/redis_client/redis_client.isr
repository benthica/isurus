mod redis_client

// Tagged representation of a parsed RESP2 wire-protocol value.
// `kind` is one of:
//   "simple_string", "error", "integer", "bulk_string",
//   "null_bulk", "array", "null_array"
// For "array", `items` holds the raw encoded RESP2 frame for each element.
pub struct RespValue {
    kind: str,
    str_val: str,
    int_val: i64,
    items: vec[str],
    is_null: bool,
}

// Parsed RESP2 value paired with the byte offset immediately after the frame.
pub struct ParseResult {
    value: RespValue,
    next_pos: i64,
}

// Returns true if `s` contains CR ('\r') or LF ('\n').
// Used for strict CRLF-injection defense on keys, commands, arguments, and inline frames.
pub fn has_crlf(s: str) -> bool {
    return str_contains(s, "\r") || str_contains(s, "\n")
}

fn find_crlf(raw: str, start: i64) -> i64 {
    let n = str_len(raw)
    let mut i = start
    while i + 1 < n {
        if str_eq(str_slice(raw, i, i + 1), "\r") && str_eq(str_slice(raw, i + 1, i + 2), "\n") {
            return i
        }
        i = i + 1
    }
    return -1
}

fn digit_to_i64(ch: str) -> i64 {
    if str_eq(ch, "0") { return 0 }
    if str_eq(ch, "1") { return 1 }
    if str_eq(ch, "2") { return 2 }
    if str_eq(ch, "3") { return 3 }
    if str_eq(ch, "4") { return 4 }
    if str_eq(ch, "5") { return 5 }
    if str_eq(ch, "6") { return 6 }
    if str_eq(ch, "7") { return 7 }
    if str_eq(ch, "8") { return 8 }
    if str_eq(ch, "9") { return 9 }
    return -1
}

// Strictly parses a base-10 signed 64-bit integer string.
// Accepts optional leading '-' followed by one or more ASCII digits.
pub fn parse_i64(s: str) -> opt[i64] {
    let n = str_len(s)
    if n == 0 {
        return None
    }
    let mut i = 0
    let mut neg = false
    if str_eq(str_slice(s, 0, 1), "-") {
        if n == 1 {
            return None
        }
        neg = true
        i = 1
    }
    let mut acc = 0
    while i < n {
        let d = digit_to_i64(str_slice(s, i, i + 1))
        if d < 0 {
            return None
        }
        acc = (acc * 10) + d
        i = i + 1
    }
    if neg {
        return Some(0 - acc)
    }
    return Some(acc)
}

// ---------------------------------------------------------------------------
// RESP2 Encoders
// ---------------------------------------------------------------------------

// Encodes a RESP2 Simple String (`+<s\r\n>`). Rejects CR/LF injection.
pub fn encode_simple_string(s: str) -> res[str, str] {
    if has_crlf(s) {
        return Err("encode_simple_string: CRLF injection detected")
    }
    return Ok(str_concat(str_concat("+", s), "\r\n"))
}

// Encodes a RESP2 Error (`-<msg>\r\n`). Rejects CR/LF injection.
pub fn encode_error(msg: str) -> res[str, str] {
    if has_crlf(msg) {
        return Err("encode_error: CRLF injection detected")
    }
    return Ok(str_concat(str_concat("-", msg), "\r\n"))
}

// Encodes a RESP2 Integer (`:<n>\r\n`).
pub fn encode_integer(n: i64) -> str {
    return str_concat(str_concat(":", i64_to_str(n)), "\r\n")
}

// Encodes a RESP2 Bulk String (`$<len>\r\n<s>\r\n`).
// Length-prefixed encoding preserves binary/multiline payloads safely.
pub fn encode_bulk_string(s: str) -> str {
    let len_str = i64_to_str(str_len(s))
    let p1 = str_concat(str_concat("$", len_str), "\r\n")
    let p2 = str_concat(p1, s)
    return str_concat(p2, "\r\n")
}

// Encodes a RESP2 Null Bulk String (`$-1\r\n`).
pub fn encode_null_bulk() -> str {
    return "$-1\r\n"
}

// Encodes a RESP2 Null Array (`*-1\r\n`).
pub fn encode_null_array() -> str {
    return "*-1\r\n"
}

// Encodes a RESP2 Array from pre-encoded raw RESP2 element frames.
pub fn encode_array_raw(raw_frames: vec[str]) -> str {
    let mut out = str_concat(str_concat("*", i64_to_str(raw_frames.len())), "\r\n")
    let mut i = 0
    while i < raw_frames.len() {
        out = str_concat(out, raw_frames[i])
        i = i + 1
    }
    return out
}

// Encodes a Redis command as a RESP2 Array of Bulk Strings.
// Strictly rejects empty command names and any CR/LF characters in `cmd` or `args`.
pub fn encode_command(cmd: str, args: vec[str]) -> res[str, str] {
    if str_len(cmd) == 0 {
        return Err("encode_command: empty command")
    }
    if has_crlf(cmd) {
        return Err("encode_command: CRLF injection detected in command")
    }
    let total = 1 + args.len()
    let mut out = str_concat(str_concat("*", i64_to_str(total)), "\r\n")
    out = str_concat(out, encode_bulk_string(cmd))
    let mut i = 0
    while i < args.len() {
        let arg = args[i]
        if has_crlf(arg) {
            return Err("encode_command: CRLF injection detected in argument")
        }
        out = str_concat(out, encode_bulk_string(arg))
        i = i + 1
    }
    return Ok(out)
}

// ---------------------------------------------------------------------------
// Redis Command Builders (strict CRLF-injection defense on all inputs)
// ---------------------------------------------------------------------------

pub fn cmd_ping() -> res[str, str] {
    let args: vec[str] = []
    return encode_command("PING", args)
}

pub fn cmd_ping_msg(msg: str) -> res[str, str] {
    return encode_command("PING", [msg])
}

pub fn cmd_get(key: str) -> res[str, str] {
    if str_len(key) == 0 {
        return Err("cmd_get: empty key")
    }
    return encode_command("GET", [key])
}

pub fn cmd_set(key: str, value: str) -> res[str, str] {
    if str_len(key) == 0 {
        return Err("cmd_set: empty key")
    }
    return encode_command("SET", [key, value])
}

// Builds `SET key value [EX ex_seconds] [NX]`.
// Passing `ex_seconds == 0` omits the EX option; `ex_seconds < 0` returns Err.
pub fn cmd_set_opts(key: str, value: str, ex_seconds: i64, nx: bool) -> res[str, str] {
    if str_len(key) == 0 {
        return Err("cmd_set_opts: empty key")
    }
    if ex_seconds < 0 {
        return Err("cmd_set_opts: negative EX seconds")
    }
    let mut args = [key, value]
    if ex_seconds > 0 {
        args.push("EX")
        args.push(i64_to_str(ex_seconds))
    }
    if nx {
        args.push("NX")
    }
    return encode_command("SET", args)
}

pub fn cmd_del(key: str) -> res[str, str] {
    if str_len(key) == 0 {
        return Err("cmd_del: empty key")
    }
    return encode_command("DEL", [key])
}

pub fn cmd_expire(key: str, seconds: i64) -> res[str, str] {
    if str_len(key) == 0 {
        return Err("cmd_expire: empty key")
    }
    if seconds < 0 {
        return Err("cmd_expire: negative seconds")
    }
    return encode_command("EXPIRE", [key, i64_to_str(seconds)])
}

pub fn cmd_incr(key: str) -> res[str, str] {
    if str_len(key) == 0 {
        return Err("cmd_incr: empty key")
    }
    return encode_command("INCR", [key])
}

pub fn cmd_hget(key: str, field: str) -> res[str, str] {
    if str_len(key) == 0 {
        return Err("cmd_hget: empty key")
    }
    if str_len(field) == 0 {
        return Err("cmd_hget: empty field")
    }
    return encode_command("HGET", [key, field])
}

pub fn cmd_hset(key: str, field: str, value: str) -> res[str, str] {
    if str_len(key) == 0 {
        return Err("cmd_hset: empty key")
    }
    if str_len(field) == 0 {
        return Err("cmd_hset: empty field")
    }
    return encode_command("HSET", [key, field, value])
}

pub fn cmd_lpush(key: str, value: str) -> res[str, str] {
    if str_len(key) == 0 {
        return Err("cmd_lpush: empty key")
    }
    return encode_command("LPUSH", [key, value])
}

pub fn cmd_rpop(key: str) -> res[str, str] {
    if str_len(key) == 0 {
        return Err("cmd_rpop: empty key")
    }
    return encode_command("RPOP", [key])
}

pub fn cmd_publish(channel: str, message: str) -> res[str, str] {
    if str_len(channel) == 0 {
        return Err("cmd_publish: empty channel")
    }
    return encode_command("PUBLISH", [channel, message])
}

// ---------------------------------------------------------------------------
// RESP2 Parser
// ---------------------------------------------------------------------------

// Parses a single RESP2 frame starting at byte offset `start`.
// Supports Simple String (`+`), Error (`-`), Integer (`:`), Bulk String (`$`
// including null `$-1`), and Array (`*` including null `*-1`).
pub fn parse_resp_at(raw: str, start: i64) -> res[ParseResult, str] {
    let total_len = str_len(raw)
    if start < 0 || start >= total_len {
        return Err("parse_resp: unexpected end of input")
    }
    let prefix = str_slice(raw, start, start + 1)
    let crlf = find_crlf(raw, start + 1)
    if crlf < 0 {
        return Err("parse_resp: missing CRLF terminator")
    }
    let line = str_slice(raw, start + 1, crlf)
    let empty_items: vec[str] = []

    if str_eq(prefix, "+") {
        return Ok(ParseResult {
            value: RespValue {
                kind: "simple_string",
                str_val: line,
                int_val: 0,
                items: empty_items,
                is_null: false,
            },
            next_pos: crlf + 2,
        })
    }

    if str_eq(prefix, "-") {
        return Ok(ParseResult {
            value: RespValue {
                kind: "error",
                str_val: line,
                int_val: 0,
                items: empty_items,
                is_null: false,
            },
            next_pos: crlf + 2,
        })
    }

    if str_eq(prefix, ":") {
        match parse_i64(line) {
            Some(n) => {
                return Ok(ParseResult {
                    value: RespValue {
                        kind: "integer",
                        str_val: "",
                        int_val: n,
                        items: empty_items,
                        is_null: false,
                    },
                    next_pos: crlf + 2,
                })
            }
            None => {
                return Err("parse_resp: invalid integer")
            }
        }
    }

    if str_eq(prefix, "$") {
        match parse_i64(line) {
            Some(blen) => {
                if blen == -1 {
                    return Ok(ParseResult {
                        value: RespValue {
                            kind: "null_bulk",
                            str_val: "",
                            int_val: 0,
                            items: empty_items,
                            is_null: true,
                        },
                        next_pos: crlf + 2,
                    })
                }
                if blen < -1 {
                    return Err("parse_resp: invalid negative bulk string length")
                }
                let data_start = crlf + 2
                let data_end = data_start + blen
                if data_end + 2 > total_len {
                    return Err("parse_resp: truncated bulk string")
                }
                if !str_eq(str_slice(raw, data_end, data_end + 2), "\r\n") {
                    return Err("parse_resp: missing bulk string CRLF terminator")
                }
                let payload = str_slice(raw, data_start, data_end)
                return Ok(ParseResult {
                    value: RespValue {
                        kind: "bulk_string",
                        str_val: payload,
                        int_val: 0,
                        items: empty_items,
                        is_null: false,
                    },
                    next_pos: data_end + 2,
                })
            }
            None => {
                return Err("parse_resp: invalid bulk string length")
            }
        }
    }

    if str_eq(prefix, "*") {
        match parse_i64(line) {
            Some(count) => {
                if count == -1 {
                    return Ok(ParseResult {
                        value: RespValue {
                            kind: "null_array",
                            str_val: "",
                            int_val: 0,
                            items: empty_items,
                            is_null: true,
                        },
                        next_pos: crlf + 2,
                    })
                }
                if count < -1 {
                    return Err("parse_resp: invalid negative array length")
                }
                let mut pos = crlf + 2
                let mut parsed_items: vec[str] = []
                let mut i = 0
                while i < count {
                    match parse_resp_at(raw, pos) {
                        Ok(elem) => {
                            let frame = str_slice(raw, pos, elem.next_pos)
                            parsed_items.push(frame)
                            pos = elem.next_pos
                        }
                        Err(e) => {
                            return Err(e)
                        }
                    }
                    i = i + 1
                }
                return Ok(ParseResult {
                    value: RespValue {
                        kind: "array",
                        str_val: "",
                        int_val: count,
                        items: parsed_items,
                        is_null: false,
                    },
                    next_pos: pos,
                })
            }
            None => {
                return Err("parse_resp: invalid array length")
            }
        }
    }

    return Err("parse_resp: unknown RESP2 type prefix")
}

// Parses a single RESP2 value from the beginning of `raw`.
pub fn parse_resp(raw: str) -> res[RespValue, str] {
    match parse_resp_at(raw, 0) {
        Ok(pr) => { return Ok(pr.value) }
        Err(e) => { return Err(e) }
    }
}

pub fn resp_is_ok(v: RespValue) -> bool {
    return str_eq(v.kind, "simple_string") && str_eq(v.str_val, "OK")
}

pub fn resp_is_null(v: RespValue) -> bool {
    return v.is_null
}

pub fn resp_is_error(v: RespValue) -> bool {
    return str_eq(v.kind, "error")
}
