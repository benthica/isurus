mod nats_client

// Pure-Isurus NATS Core Wire Protocol Codec & Subject Matcher
// Matches runtime/isurus_nats_wire.h semantics:
//   - Encoders: CONNECT, PUB, HPUB, SUB, UNSUB, PING, PONG
//   - Server frame parser: INFO, MSG, HMSG, PING, PONG, +OK, -ERR
//   - Wildcard subject validator & matcher ('*' single token, '>' tail)
//   - Strict CRLF / whitespace / control-character injection rejection

pub struct NatsFrame {
    kind: str,
    subject: str,
    sid: str,
    reply_to: str,
    headers: str,
    payload: str,
    info_json: str,
    err_msg: str,
}

pub struct NatsParseResult {
    frame: NatsFrame,
    next_pos: i64,
}

// Returns true if `s` contains CR, LF, space, tab, or ASCII control characters.
pub fn has_wire_injection(s: str) -> bool {
    let n = str_len(s)
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if str_eq(ch, "\r") || str_eq(ch, "\n") || str_eq(ch, " ") || str_eq(ch, "\t")
            || str_eq(ch, "\0") || str_eq(ch, "\x0b") || str_eq(ch, "\x0c") {
            return true
        }
        i = i + 1
    }
    return false
}

// Returns true if `s` contains CR or LF.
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

fn parse_nonneg_i64(s: str) -> opt[i64] {
    let n = str_len(s)
    if n == 0 {
        return None
    }
    let mut i = 0
    let mut acc = 0
    while i < n {
        let d = digit_to_i64(str_slice(s, i, i + 1))
        if d < 0 {
            return None
        }
        acc = (acc * 10) + d
        i = i + 1
    }
    return Some(acc)
}

fn split_dot_tokens(s: str) -> vec[str] {
    let mut out: vec[str] = []
    let n = str_len(s)
    let mut start = 0
    let mut i = 0
    while i < n {
        if str_eq(str_slice(s, i, i + 1), ".") {
            out.push(str_slice(s, start, i))
            start = i + 1
        }
        i = i + 1
    }
    out.push(str_slice(s, start, n))
    return out
}

fn split_spaces(line: str) -> vec[str] {
    let mut out: vec[str] = []
    let n = str_len(line)
    let mut i = 0
    while i < n {
        while i < n && (str_eq(str_slice(line, i, i + 1), " ") || str_eq(str_slice(line, i, i + 1), "\t")) {
            i = i + 1
        }
        let start = i
        while i < n && !str_eq(str_slice(line, i, i + 1), " ") && !str_eq(str_slice(line, i, i + 1), "\t") {
            i = i + 1
        }
        if i > start {
            out.push(str_slice(line, start, i))
        }
    }
    return out
}

// Validates a NATS subject (wildcards '*' and '>' allowed when `allow_wildcards` is true).
pub fn is_valid_subject(subject: str, allow_wildcards: bool) -> bool {
    let n = str_len(subject)
    if n == 0 || has_wire_injection(subject) {
        return false
    }
    let toks = split_dot_tokens(subject)
    let count = toks.len()
    if count == 0 {
        return false
    }
    let mut i = 0
    while i < count {
        let tok = toks[i]
        if str_len(tok) == 0 {
            return false
        }
        if str_eq(tok, "*") {
            if !allow_wildcards {
                return false
            }
        } else if str_eq(tok, ">") {
            if !allow_wildcards || i != count - 1 {
                return false
            }
        } else {
            // Wildcard characters cannot be mixed inside a literal token.
            if str_contains(tok, "*") || str_contains(tok, ">") {
                return false
            }
        }
        i = i + 1
    }
    return true
}

// Validates a concrete publish subject (no wildcards allowed).
pub fn is_valid_publish_subject(subject: str) -> bool {
    return is_valid_subject(subject, false)
}

// Matches a concrete NATS `subject` against a subscription `pattern` supporting '*' and '>'.
pub fn subject_matches(pattern: str, subject: str) -> bool {
    if !is_valid_subject(pattern, true) || !is_valid_subject(subject, false) {
        return false
    }
    let p_toks = split_dot_tokens(pattern)
    let s_toks = split_dot_tokens(subject)
    let pn = p_toks.len()
    let sn = s_toks.len()
    let mut i = 0
    while i < pn {
        let pt = p_toks[i]
        if str_eq(pt, ">") {
            return i < sn
        }
        if i >= sn {
            return false
        }
        if !str_eq(pt, "*") && !str_eq(pt, s_toks[i]) {
            return false
        }
        i = i + 1
    }
    return pn == sn
}

// =========================================================================
// Wire Encoders
// =========================================================================

pub fn encode_ping() -> str {
    return "PING\r\n"
}

pub fn encode_pong() -> str {
    return "PONG\r\n"
}

pub fn encode_connect(options_json: str) -> res[str, str] {
    if str_len(options_json) == 0 || has_crlf(options_json) {
        return Err("invalid CONNECT options JSON")
    }
    if !str_starts_with(options_json, "{") || !str_ends_with(options_json, "}") {
        return Err("CONNECT options must be a JSON object")
    }
    return Ok(str_concat("CONNECT ", str_concat(options_json, "\r\n")))
}

pub fn encode_pub(subject: str, reply_to: str, payload: str) -> res[str, str] {
    if !is_valid_publish_subject(subject) {
        return Err("invalid publish subject")
    }
    if str_len(reply_to) > 0 && !is_valid_publish_subject(reply_to) {
        return Err("invalid reply_to subject")
    }
    let plen = str_len(payload)
    let mut line = str_concat("PUB ", subject)
    if str_len(reply_to) > 0 {
        line = str_concat(line, str_concat(" ", reply_to))
    }
    line = str_concat(line, str_concat(" ", str_concat(i64_to_str(plen), "\r\n")))
    return Ok(str_concat(line, str_concat(payload, "\r\n")))
}

pub fn encode_hpub(subject: str, reply_to: str, headers_block: str, payload: str) -> res[str, str] {
    if !is_valid_publish_subject(subject) {
        return Err("invalid publish subject")
    }
    if str_len(reply_to) > 0 && !is_valid_publish_subject(reply_to) {
        return Err("invalid reply_to subject")
    }
    if !str_starts_with(headers_block, "NATS/1.0") || !str_ends_with(headers_block, "\r\n\r\n") {
        return Err("HPUB headers must start with NATS/1.0 and end with CRLFCRLF")
    }
    let hlen = str_len(headers_block)
    let total_len = hlen + str_len(payload)
    let mut line = str_concat("HPUB ", subject)
    if str_len(reply_to) > 0 {
        line = str_concat(line, str_concat(" ", reply_to))
    }
    line = str_concat(line, str_concat(" ", i64_to_str(hlen)))
    line = str_concat(line, str_concat(" ", str_concat(i64_to_str(total_len), "\r\n")))
    return Ok(str_concat(line, str_concat(headers_block, str_concat(payload, "\r\n"))))
}

pub fn encode_sub(subject: str, queue_group: str, sid: str) -> res[str, str] {
    if !is_valid_subject(subject, true) {
        return Err("invalid subscription subject")
    }
    if str_len(sid) == 0 || has_wire_injection(sid) {
        return Err("invalid subscription sid")
    }
    if str_len(queue_group) > 0 && has_wire_injection(queue_group) {
        return Err("invalid queue group")
    }
    let mut line = str_concat("SUB ", subject)
    if str_len(queue_group) > 0 {
        line = str_concat(line, str_concat(" ", queue_group))
    }
    line = str_concat(line, str_concat(" ", str_concat(sid, "\r\n")))
    return Ok(line)
}

pub fn encode_unsub(sid: str, max_msgs: i64) -> res[str, str] {
    if str_len(sid) == 0 || has_wire_injection(sid) {
        return Err("invalid sid")
    }
    if max_msgs < 0 {
        return Err("max_msgs must be >= 0")
    }
    if max_msgs == 0 {
        return Ok(str_concat("UNSUB ", str_concat(sid, "\r\n")))
    }
    return Ok(str_concat("UNSUB ", str_concat(sid, str_concat(" ", str_concat(i64_to_str(max_msgs), "\r\n")))))
}

// =========================================================================
// Server Frame Parser
// =========================================================================

fn empty_frame(kind: str) -> NatsFrame {
    return NatsFrame {
        kind: kind,
        subject: "",
        sid: "",
        reply_to: "",
        headers: "",
        payload: "",
        info_json: "",
        err_msg: "",
    }
}

pub fn parse_server_frame_at(raw: str, pos: i64, max_payload_bytes: i64) -> res[NatsParseResult, str] {
    let n = str_len(raw)
    if pos < 0 || pos >= n {
        return Err("need more data")
    }
    let crlf = find_crlf(raw, pos)
    if crlf < 0 {
        return Err("need more data")
    }
    let line = str_slice(raw, pos, crlf)
    let after_line = crlf + 2

    if str_eq(line, "PING") {
        return Ok(NatsParseResult { frame: empty_frame("PING"), next_pos: after_line })
    }
    if str_eq(line, "PONG") {
        return Ok(NatsParseResult { frame: empty_frame("PONG"), next_pos: after_line })
    }
    if str_eq(line, "+OK") {
        return Ok(NatsParseResult { frame: empty_frame("OK"), next_pos: after_line })
    }
    if str_starts_with(line, "-ERR ") {
        let mut f = empty_frame("ERR")
        f.err_msg = str_slice(line, 5, str_len(line))
        return Ok(NatsParseResult { frame: f, next_pos: after_line })
    }
    if str_starts_with(line, "INFO ") {
        let mut f = empty_frame("INFO")
        f.info_json = str_slice(line, 5, str_len(line))
        return Ok(NatsParseResult { frame: f, next_pos: after_line })
    }

    let parts = split_spaces(line)
    let pcnt = parts.len()
    if pcnt >= 4 && str_eq(parts[0], "MSG") {
        if pcnt != 4 && pcnt != 5 {
            return Err("malformed MSG header")
        }
        let subj = parts[1]
        let sid = parts[2]
        let mut reply_to = ""
        let mut len_str = parts[3]
        if pcnt == 5 {
            reply_to = parts[3]
            len_str = parts[4]
        }
        match parse_nonneg_i64(len_str) {
            None => { return Err("invalid MSG payload length") }
            Some(plen) => {
                if plen > max_payload_bytes {
                    return Err("MSG payload exceeds limit")
                }
                if after_line + plen + 2 > n {
                    return Err("need more data")
                }
                if !str_eq(str_slice(raw, after_line + plen, after_line + plen + 2), "\r\n") {
                    return Err("missing CRLF after MSG payload")
                }
                let mut f = empty_frame("MSG")
                f.subject = subj
                f.sid = sid
                f.reply_to = reply_to
                f.payload = str_slice(raw, after_line, after_line + plen)
                return Ok(NatsParseResult { frame: f, next_pos: after_line + plen + 2 })
            }
        }
    }

    if pcnt >= 5 && str_eq(parts[0], "HMSG") {
        if pcnt != 5 && pcnt != 6 {
            return Err("malformed HMSG header")
        }
        let subj = parts[1]
        let sid = parts[2]
        let mut reply_to = ""
        let mut hlen_str = parts[3]
        let mut tlen_str = parts[4]
        if pcnt == 6 {
            reply_to = parts[3]
            hlen_str = parts[4]
            tlen_str = parts[5]
        }
        match parse_nonneg_i64(hlen_str) {
            None => { return Err("invalid HMSG header length") }
            Some(hlen) => {
                match parse_nonneg_i64(tlen_str) {
                    None => { return Err("invalid HMSG total length") }
                    Some(tlen) => {
                        if hlen > tlen || tlen > max_payload_bytes {
                            return Err("invalid HMSG length bounds")
                        }
                        if after_line + tlen + 2 > n {
                            return Err("need more data")
                        }
                        if !str_eq(str_slice(raw, after_line + tlen, after_line + tlen + 2), "\r\n") {
                            return Err("missing CRLF after HMSG payload")
                        }
                        let mut f = empty_frame("HMSG")
                        f.subject = subj
                        f.sid = sid
                        f.reply_to = reply_to
                        f.headers = str_slice(raw, after_line, after_line + hlen)
                        f.payload = str_slice(raw, after_line + hlen, after_line + tlen)
                        return Ok(NatsParseResult { frame: f, next_pos: after_line + tlen + 2 })
                    }
                }
            }
        }
    }

    return Err("unknown NATS server frame")
}

pub fn parse_server_frame(raw: str) -> res[NatsParseResult, str] {
    return parse_server_frame_at(raw, 0, 1048576)
}
