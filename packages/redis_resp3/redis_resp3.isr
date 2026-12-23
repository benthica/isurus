mod redis_resp3

pub struct VerbatimString {
    encoding: str,
    data: str,
}

pub struct PubSubState {
    channels: vec[str],
    patterns: vec[str],
    active: bool,
}

// ---------------------------------------------------------------------------
// Internal pure helpers
// ---------------------------------------------------------------------------

fn is_ascii_digit(ch: str) -> bool {
    return str_eq(ch, "0")
        || str_eq(ch, "1")
        || str_eq(ch, "2")
        || str_eq(ch, "3")
        || str_eq(ch, "4")
        || str_eq(ch, "5")
        || str_eq(ch, "6")
        || str_eq(ch, "7")
        || str_eq(ch, "8")
        || str_eq(ch, "9")
}

fn digit_value(ch: str) -> i64 {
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

fn is_nonneg_digits(s: str) -> bool {
    let n = str_len(s)
    if n == 0 {
        return false
    }
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if !is_ascii_digit(ch) {
            return false
        }
        i = i + 1
    }
    return true
}

fn parse_nonneg_i64(s: str) -> opt[i64] {
    if !is_nonneg_digits(s) {
        return None
    }
    let n = str_len(s)
    let mut acc: i64 = 0
    let mut i = 0
    while i < n {
        let d = digit_value(str_slice(s, i, i + 1))
        if d < 0 {
            return None
        }
        // Guard against i64 overflow (INT64_MAX = 9223372036854775807)
        if acc > 922337203685477580 {
            return None
        }
        if acc == 922337203685477580 && d > 7 {
            return None
        }
        acc = acc * 10 + d
        i = i + 1
    }
    return Some(acc)
}

fn find_crlf(s: str, start: i64) -> i64 {
    let n = str_len(s)
    let mut i = start
    while i + 1 < n {
        if str_eq(str_slice(s, i, i + 2), "\r\n") {
            return i
        }
        i = i + 1
    }
    return -1
}

fn is_valid_double_text(s: str) -> bool {
    let n = str_len(s)
    if n == 0 {
        return false
    }
    if str_contains(s, "\r") || str_contains(s, "\n") {
        return false
    }
    if str_eq(s, "inf") || str_eq(s, "-inf") || str_eq(s, "nan") {
        return true
    }
    let mut i = 0
    let first = str_slice(s, 0, 1)
    if str_eq(first, "-") || str_eq(first, "+") {
        i = 1
        if i >= n {
            return false
        }
    }
    let mut seen_digit = false
    let mut seen_dot = false
    let mut seen_exp = false
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if is_ascii_digit(ch) {
            seen_digit = true
        } else if str_eq(ch, ".") {
            if seen_dot || seen_exp {
                return false
            }
            seen_dot = true
        } else if str_eq(ch, "e") || str_eq(ch, "E") {
            if seen_exp || !seen_digit {
                return false
            }
            seen_exp = true
            seen_digit = false
            if i + 1 < n {
                let next = str_slice(s, i + 1, i + 2)
                if str_eq(next, "+") || str_eq(next, "-") {
                    i = i + 1
                }
            }
        } else {
            return false
        }
        i = i + 1
    }
    return seen_digit
}

fn is_valid_bignumber_text(s: str) -> bool {
    let n = str_len(s)
    if n == 0 {
        return false
    }
    let first = str_slice(s, 0, 1)
    if str_eq(first, "-") || str_eq(first, "+") {
        return is_nonneg_digits(str_slice(s, 1, n))
    }
    return is_nonneg_digits(s)
}

pub fn resp3_has_crlf(s: str) -> bool {
    return str_contains(s, "\r") || str_contains(s, "\n")
}

pub fn resp3_is_safe_channel(name: str) -> bool {
    if str_len(name) == 0 {
        return false
    }
    if resp3_has_crlf(name) {
        return false
    }
    return true
}

// ---------------------------------------------------------------------------
// RESP3 Frame Classification
// ---------------------------------------------------------------------------

pub fn resp3_classify(raw: str) -> str {
    if str_len(raw) == 0 {
        return "unknown"
    }
    let prefix = str_slice(raw, 0, 1)
    if str_eq(prefix, "_") { return "null" }
    if str_eq(prefix, "#") { return "boolean" }
    if str_eq(prefix, ",") { return "double" }
    if str_eq(prefix, "(") { return "bignumber" }
    if str_eq(prefix, ">") { return "push" }
    if str_eq(prefix, "%") { return "map" }
    if str_eq(prefix, "~") { return "set" }
    if str_eq(prefix, "=") { return "verbatim" }
    if str_eq(prefix, "+") { return "simple_string" }
    if str_eq(prefix, "-") { return "simple_error" }
    if str_eq(prefix, ":") { return "integer" }
    if str_eq(prefix, "$") { return "bulk_string" }
    if str_eq(prefix, "*") { return "array" }
    if str_eq(prefix, "!") { return "bulk_error" }
    return "unknown"
}

pub fn resp3_is_aggregate(raw: str) -> bool {
    let kind = resp3_classify(raw)
    return str_eq(kind, "array")
        || str_eq(kind, "map")
        || str_eq(kind, "set")
        || str_eq(kind, "push")
}

pub fn resp3_has_crlf_end(raw: str) -> bool {
    return str_ends_with(raw, "\r\n")
}

// ---------------------------------------------------------------------------
// RESP3 Encoders
// ---------------------------------------------------------------------------

pub fn resp3_encode_null() -> str {
    return "_\r\n"
}

pub fn resp3_encode_bool(value: bool) -> str {
    if value {
        return "#t\r\n"
    }
    return "#f\r\n"
}

pub fn resp3_encode_double(value_text: str) -> opt[str] {
    if !is_valid_double_text(value_text) {
        return None
    }
    return Some(str_concat(str_concat(",", value_text), "\r\n"))
}

pub fn resp3_encode_bignumber(digits: str) -> opt[str] {
    if !is_valid_bignumber_text(digits) {
        return None
    }
    return Some(str_concat(str_concat("(", digits), "\r\n"))
}

pub fn resp3_encode_bulk_string(data: str) -> str {
    let len_str = i64_to_str(str_len(data))
    let head = str_concat(str_concat("$", len_str), "\r\n")
    return str_concat(str_concat(head, data), "\r\n")
}

pub fn resp3_encode_verbatim(encoding: str, data: str) -> opt[str] {
    if str_len(encoding) != 3 {
        return None
    }
    if resp3_has_crlf(encoding) || str_contains(encoding, ":") {
        return None
    }
    let body = str_concat(str_concat(encoding, ":"), data)
    let len_str = i64_to_str(str_len(body))
    let head = str_concat(str_concat("=", len_str), "\r\n")
    return Some(str_concat(str_concat(head, body), "\r\n"))
}

fn encode_header(prefix: str, count: i64) -> opt[str] {
    if count < 0 {
        return None
    }
    return Some(str_concat(str_concat(prefix, i64_to_str(count)), "\r\n"))
}

pub fn resp3_encode_array_header(count: i64) -> opt[str] {
    return encode_header("*", count)
}

pub fn resp3_encode_map_header(pair_count: i64) -> opt[str] {
    return encode_header("%", pair_count)
}

pub fn resp3_encode_set_header(count: i64) -> opt[str] {
    return encode_header("~", count)
}

pub fn resp3_encode_push_header(count: i64) -> opt[str] {
    return encode_header(">", count)
}

pub fn resp3_encode_map(keys: vec[str], raw_vals: vec[str]) -> opt[str] {
    let n = keys.len()
    if n != raw_vals.len() {
        return None
    }
    let mut out = str_concat(str_concat("%", i64_to_str(n)), "\r\n")
    let mut i = 0
    while i < n {
        out = str_concat(out, resp3_encode_bulk_string(keys[i]))
        out = str_concat(out, raw_vals[i])
        i = i + 1
    }
    return Some(out)
}

pub fn resp3_encode_set(raw_items: vec[str]) -> str {
    let n = raw_items.len()
    let mut out = str_concat(str_concat("~", i64_to_str(n)), "\r\n")
    let mut i = 0
    while i < n {
        out = str_concat(out, raw_items[i])
        i = i + 1
    }
    return out
}

pub fn resp3_encode_push(raw_items: vec[str]) -> str {
    let n = raw_items.len()
    let mut out = str_concat(str_concat(">", i64_to_str(n)), "\r\n")
    let mut i = 0
    while i < n {
        out = str_concat(out, raw_items[i])
        i = i + 1
    }
    return out
}

pub fn resp3_encode_hello3() -> str {
    return "*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n"
}

// ---------------------------------------------------------------------------
// RESP3 Decoders (fail-closed)
// ---------------------------------------------------------------------------

pub fn resp3_decode_null(frame: str) -> bool {
    return str_eq(frame, "_\r\n")
}

pub fn resp3_decode_bool(frame: str) -> opt[bool] {
    if str_eq(frame, "#t\r\n") {
        return Some(true)
    }
    if str_eq(frame, "#f\r\n") {
        return Some(false)
    }
    return None
}

pub fn resp3_decode_double(frame: str) -> opt[str] {
    if !str_starts_with(frame, ",") || !str_ends_with(frame, "\r\n") {
        return None
    }
    let n = str_len(frame)
    if n < 4 {
        return None
    }
    let payload = str_slice(frame, 1, n - 2)
    if !is_valid_double_text(payload) {
        return None
    }
    return Some(payload)
}

pub fn resp3_decode_bignumber(frame: str) -> opt[str] {
    if !str_starts_with(frame, "(") || !str_ends_with(frame, "\r\n") {
        return None
    }
    let n = str_len(frame)
    if n < 4 {
        return None
    }
    let payload = str_slice(frame, 1, n - 2)
    if !is_valid_bignumber_text(payload) {
        return None
    }
    return Some(payload)
}

fn decode_header_count(frame: str, prefix: str) -> opt[i64] {
    if !str_starts_with(frame, prefix) {
        return None
    }
    let end = find_crlf(frame, 1)
    if end < 0 {
        return None
    }
    let num_str = str_slice(frame, 1, end)
    return parse_nonneg_i64(num_str)
}

pub fn resp3_decode_map_len(frame: str) -> opt[i64] {
    return decode_header_count(frame, "%")
}

pub fn resp3_decode_set_len(frame: str) -> opt[i64] {
    return decode_header_count(frame, "~")
}

pub fn resp3_decode_push_len(frame: str) -> opt[i64] {
    return decode_header_count(frame, ">")
}

pub fn resp3_decode_array_len(frame: str) -> opt[i64] {
    return decode_header_count(frame, "*")
}

pub fn resp3_decode_bulk_string(frame: str) -> opt[str] {
    if !str_starts_with(frame, "$") {
        return None
    }
    let head_end = find_crlf(frame, 1)
    if head_end < 0 {
        return None
    }
    let len_opt = parse_nonneg_i64(str_slice(frame, 1, head_end))
    let expected_len = match len_opt {
        Some(v) => v,
        None => -1,
    }
    if expected_len < 0 {
        return None
    }
    let body_start = head_end + 2
    let total_len = str_len(frame)
    if total_len != body_start + expected_len + 2 {
        return None
    }
    if !str_eq(str_slice(frame, body_start + expected_len, total_len), "\r\n") {
        return None
    }
    return Some(str_slice(frame, body_start, body_start + expected_len))
}

pub fn resp3_decode_verbatim(frame: str) -> opt[VerbatimString] {
    if !str_starts_with(frame, "=") {
        return None
    }
    let head_end = find_crlf(frame, 1)
    if head_end < 0 {
        return None
    }
    let len_opt = parse_nonneg_i64(str_slice(frame, 1, head_end))
    let expected_len = match len_opt {
        Some(v) => v,
        None => -1,
    }
    if expected_len < 4 {
        return None
    }
    let body_start = head_end + 2
    let total_len = str_len(frame)
    if total_len != body_start + expected_len + 2 {
        return None
    }
    if !str_eq(str_slice(frame, body_start + expected_len, total_len), "\r\n") {
        return None
    }
    let body = str_slice(frame, body_start, body_start + expected_len)
    if !str_eq(str_slice(body, 3, 4), ":") {
        return None
    }
    let enc = str_slice(body, 0, 3)
    if resp3_has_crlf(enc) {
        return None
    }
    let data = str_slice(body, 4, expected_len)
    return Some(VerbatimString { encoding: enc, data: data })
}

// ---------------------------------------------------------------------------
// Pub/Sub Command Builders (CRLF-injection defended)
// ---------------------------------------------------------------------------

fn encode_channel_command(cmd: str, args: vec[str], allow_empty: bool) -> opt[str] {
    let n = args.len()
    if n == 0 && !allow_empty {
        return None
    }
    let mut i = 0
    while i < n {
        if !resp3_is_safe_channel(args[i]) {
            return None
        }
        i = i + 1
    }
    let mut out = str_concat(str_concat("*", i64_to_str(n + 1)), "\r\n")
    out = str_concat(out, resp3_encode_bulk_string(cmd))
    let mut j = 0
    while j < n {
        out = str_concat(out, resp3_encode_bulk_string(args[j]))
        j = j + 1
    }
    return Some(out)
}

pub fn resp3_cmd_subscribe(channels: vec[str]) -> opt[str] {
    return encode_channel_command("SUBSCRIBE", channels, false)
}

pub fn resp3_cmd_unsubscribe(channels: vec[str]) -> opt[str] {
    return encode_channel_command("UNSUBSCRIBE", channels, true)
}

pub fn resp3_cmd_psubscribe(patterns: vec[str]) -> opt[str] {
    return encode_channel_command("PSUBSCRIBE", patterns, false)
}

pub fn resp3_cmd_punsubscribe(patterns: vec[str]) -> opt[str] {
    return encode_channel_command("PUNSUBSCRIBE", patterns, true)
}

pub fn resp3_cmd_publish(channel: str, message: str) -> opt[str] {
    if !resp3_is_safe_channel(channel) {
        return None
    }
    let mut out = "*3\r\n"
    out = str_concat(out, resp3_encode_bulk_string("PUBLISH"))
    out = str_concat(out, resp3_encode_bulk_string(channel))
    out = str_concat(out, resp3_encode_bulk_string(message))
    return Some(out)
}

// ---------------------------------------------------------------------------
// Pub/Sub Subscription State Machine
// ---------------------------------------------------------------------------

fn vec_contains_str(items: vec[str], target: str) -> bool {
    let mut i = 0
    while i < items.len() {
        if str_eq(items[i], target) {
            return true
        }
        i = i + 1
    }
    return false
}

fn vec_add_unique(items: vec[str], value: str) -> vec[str] {
    let mut out: vec[str] = []
    let mut found = false
    let mut i = 0
    while i < items.len() {
        if str_eq(items[i], value) {
            found = true
        }
        out.push(items[i])
        i = i + 1
    }
    if !found {
        out.push(value)
    }
    return out
}

fn vec_remove_str(items: vec[str], target: str) -> vec[str] {
    let mut out: vec[str] = []
    let mut i = 0
    while i < items.len() {
        if !str_eq(items[i], target) {
            out.push(items[i])
        }
        i = i + 1
    }
    return out
}

pub fn pubsub_new() -> PubSubState {
    let empty_ch: vec[str] = []
    let empty_pat: vec[str] = []
    return PubSubState {
        channels: empty_ch,
        patterns: empty_pat,
        active: false,
    }
}

pub fn pubsub_is_active(state: PubSubState) -> bool {
    return state.active
}

pub fn pubsub_subscription_count(state: PubSubState) -> i64 {
    return state.channels.len() + state.patterns.len()
}

pub fn pubsub_has_channel(state: PubSubState, channel: str) -> bool {
    return vec_contains_str(state.channels, channel)
}

pub fn pubsub_has_pattern(state: PubSubState, pattern: str) -> bool {
    return vec_contains_str(state.patterns, pattern)
}

pub fn pubsub_on_subscribe(state: PubSubState, channel: str) -> PubSubState {
    if !resp3_is_safe_channel(channel) {
        return state
    }
    let next_ch = vec_add_unique(state.channels, channel)
    let is_act = (next_ch.len() + state.patterns.len()) > 0
    return PubSubState {
        channels: next_ch,
        patterns: state.patterns,
        active: is_act,
    }
}

pub fn pubsub_on_unsubscribe(state: PubSubState, channel: str) -> PubSubState {
    let next_ch = vec_remove_str(state.channels, channel)
    let is_act = (next_ch.len() + state.patterns.len()) > 0
    return PubSubState {
        channels: next_ch,
        patterns: state.patterns,
        active: is_act,
    }
}

pub fn pubsub_on_psubscribe(state: PubSubState, pattern: str) -> PubSubState {
    if !resp3_is_safe_channel(pattern) {
        return state
    }
    let next_pat = vec_add_unique(state.patterns, pattern)
    let is_act = (state.channels.len() + next_pat.len()) > 0
    return PubSubState {
        channels: state.channels,
        patterns: next_pat,
        active: is_act,
    }
}

pub fn pubsub_on_punsubscribe(state: PubSubState, pattern: str) -> PubSubState {
    let next_pat = vec_remove_str(state.patterns, pattern)
    let is_act = (state.channels.len() + next_pat.len()) > 0
    return PubSubState {
        channels: state.channels,
        patterns: next_pat,
        active: is_act,
    }
}
