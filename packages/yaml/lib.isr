mod yaml

pub struct YamlError {
    line: i64,
    message: str,
}

struct YamlNode {
    json: str,
    next: i64,
}

struct YamlKey {
    found: bool,
    name: str,
    rest: str,
    offset: i64,
}

fn yaml_max_depth() -> i64 {
    return 64
}

// Duplicate keys are found with a linear scan, so the count is bounded.
fn yaml_max_keys() -> i64 {
    return 10000
}

fn yaml_fail(line: i64, message: str) -> YamlError {
    return YamlError { line: line + 1, message: message }
}

fn yaml_char(s: str, i: i64) -> str {
    return str_slice(s, i, i + 1)
}

fn yaml_is_digit(ch: str) -> bool {
    return str_len(ch) == 1 && str_contains("0123456789", ch)
}

fn yaml_is_space(ch: str) -> bool {
    return str_eq(ch, " ") || str_eq(ch, "\t")
}

fn yaml_trim_end(s: str) -> str {
    let mut end = str_len(s)
    while end >= 64 && str_eq(str_slice(s, end - 64, end), yaml_wide_gap()) {
        end = end - 64
    }
    while end > 0 && yaml_is_space(yaml_char(s, end - 1)) {
        end = end - 1
    }
    return str_slice(s, 0, end)
}

// str_slice reads the whole string, so long lines are cut in two steps.
fn yaml_chars(s: str) -> vec[str] {
    let mut out: vec[str] = []
    let size = str_len(s)
    let mut at = 0
    while at < size {
        let block = str_slice(s, at, at + 128)
        let width = str_len(block)
        let mut i = 0
        while i < width {
            out.push(yaml_char(block, i))
            i = i + 1
        }
        at = at + width
    }
    return out
}

fn yaml_at(chars: vec[str], i: i64) -> str {
    if i < 0 || i >= chars.len() {
        return ""
    }
    return chars[i]
}

fn yaml_text(chars: vec[str], from: i64, to: i64) -> str {
    let mut text = ""
    let mut i = from
    while i < to && i < chars.len() {
        text = str_concat(text, chars[i])
        i = i + 1
    }
    return text
}

fn yaml_skip_gap(chars: vec[str], from: i64) -> i64 {
    let mut i = from
    while yaml_is_space(yaml_at(chars, i)) {
        i = i + 1
    }
    return i
}

fn yaml_wide_gap() -> str {
    return "                                                                "
}

fn yaml_skip_spaces(s: str, from: i64) -> i64 {
    let mut i = from
    while str_eq(str_slice(s, i, i + 64), yaml_wide_gap()) {
        i = i + 64
    }
    while yaml_is_space(yaml_char(s, i)) {
        i = i + 1
    }
    return i
}

fn yaml_indent(line: str) -> i64 {
    let mut i = 0
    while str_eq(str_slice(line, i, i + 64), yaml_wide_gap()) {
        i = i + 64
    }
    while str_eq(yaml_char(line, i), " ") {
        i = i + 1
    }
    return i
}

fn yaml_is_blank(line: str) -> bool {
    let ch = yaml_char(line, yaml_skip_spaces(line, 0))
    return str_len(ch) == 0 || str_eq(ch, "#")
}

fn yaml_next(lines: vec[str], from: i64) -> i64 {
    let mut i = from
    while i < lines.len() && yaml_is_blank(lines[i]) {
        i = i + 1
    }
    return i
}

// "---" and "..." only count at the start of a line.
fn yaml_is_marker(line: str, marker: str) -> bool {
    if !str_starts_with(line, marker) {
        return false
    }
    let after = yaml_char(line, 3)
    return str_len(after) == 0 || yaml_is_space(after)
}

fn yaml_only_comment(s: str, from: i64) -> bool {
    let at = yaml_skip_spaces(s, from)
    let ch = yaml_char(s, at)
    return str_len(ch) == 0 || (str_eq(ch, "#") && at > from)
}

fn yaml_digits(s: str, from: i64) -> i64 {
    let mut i = from
    while yaml_is_digit(yaml_char(s, i)) {
        i = i + 1
    }
    return i
}

// Resolves a plain scalar with the YAML 1.2 core schema: "no" and "on" stay
// strings.
fn yaml_plain(s: str) -> res[str, str] {
    if str_len(s) == 0 || str_eq(s, "~") || str_eq(s, "null") || str_eq(s, "Null") || str_eq(s, "NULL") {
        return Ok("null")
    }
    if str_eq(s, "true") || str_eq(s, "True") || str_eq(s, "TRUE") {
        return Ok("true")
    }
    if str_eq(s, "false") || str_eq(s, "False") || str_eq(s, "FALSE") {
        return Ok("false")
    }
    let first = yaml_char(s, 0)
    let mut sign = ""
    let mut start = 0
    if str_eq(first, "-") || str_eq(first, "+") {
        start = 1
        if str_eq(first, "-") {
            sign = "-"
        }
    }
    let body = str_slice(s, start, str_len(s))
    if str_eq(body, ".inf") || str_eq(body, ".Inf") || str_eq(body, ".INF") {
        return Err("JSON has no infinity")
    }
    if start == 0 && (str_eq(s, ".nan") || str_eq(s, ".NaN") || str_eq(s, ".NAN")) {
        return Err("JSON has no NaN")
    }
    if start == 0 && (str_starts_with(s, "0x") || str_starts_with(s, "0o")) {
        return yaml_radix(s)
    }
    let whole_end = yaml_digits(body, 0)
    let mut whole = str_slice(body, 0, whole_end)
    let mut frac = ""
    let mut at = whole_end
    if str_eq(yaml_char(body, at), ".") {
        let frac_end = yaml_digits(body, at + 1)
        frac = str_slice(body, at + 1, frac_end)
        at = frac_end
    }
    let mut exponent = ""
    if str_len(whole) + str_len(frac) > 0 && (str_eq(yaml_char(body, at), "e") || str_eq(yaml_char(body, at), "E")) {
        let mut digits = at + 1
        if str_eq(yaml_char(body, digits), "-") || str_eq(yaml_char(body, digits), "+") {
            digits = digits + 1
        }
        let exponent_end = yaml_digits(body, digits)
        if exponent_end > digits {
            exponent = str_slice(body, at, exponent_end)
            at = exponent_end
        }
    }
    if str_len(whole) + str_len(frac) == 0 || at < str_len(body) {
        return Ok(json_quote(s))
    }
    while str_len(whole) > 1 && str_starts_with(whole, "0") {
        whole = str_slice(whole, 1, str_len(whole))
    }
    if str_len(whole) == 0 {
        whole = "0"
    }
    let mut number = str_concat(sign, whole)
    if str_len(frac) > 0 {
        number = str_concat(str_concat(number, "."), frac)
    }
    return Ok(str_concat(number, exponent))
}

fn yaml_radix(s: str) -> res[str, str] {
    let mut base = 16
    let mut digits = "0123456789abcdef"
    if str_starts_with(s, "0o") {
        base = 8
        digits = "01234567"
    }
    let lower = "ABCDEF"
    let mut value = 0
    let mut i = 2
    if str_len(s) == 2 {
        return Ok(json_quote(s))
    }
    while i < str_len(s) {
        let ch = yaml_char(s, i)
        let mut digit = yaml_find(digits, ch)
        if digit < 0 && base == 16 {
            let upper = yaml_find(lower, ch)
            if upper >= 0 {
                digit = upper + 10
            }
        }
        if digit < 0 {
            return Ok(json_quote(s))
        }
        if value > (9223372036854775807 - digit) / base {
            return Err("integer is too large")
        }
        value = value * base + digit
        i = i + 1
    }
    return Ok(i64_to_str(value))
}

fn yaml_find(s: str, ch: str) -> i64 {
    let mut i = 0
    while i < str_len(s) {
        if str_eq(yaml_char(s, i), ch) {
            return i
        }
        i = i + 1
    }
    return -1
}

fn yaml_decode(literal: str) -> res[str, str] {
    let wrapped = str_concat(str_concat("{\"v\":", literal), "}")
    match json_get_str(wrapped, "v") {
        Some(text) => return Ok(text),
        None => return Err("bad escape in quoted string"),
    }
}

// Reads a quoted scalar that starts at `from`. `next` is the column after it.
fn yaml_quoted(chars: vec[str], from: i64) -> res[YamlNode, str] {
    let quote = yaml_at(chars, from)
    let mut i = from + 1
    if str_eq(quote, "'") {
        let mut text = ""
        while i < chars.len() {
            let ch = yaml_at(chars, i)
            if str_eq(ch, "'") {
                if !str_eq(yaml_at(chars, i + 1), "'") {
                    return Ok(YamlNode { json: json_quote(text), next: i + 1 })
                }
                i = i + 1
            }
            text = str_concat(text, ch)
            i = i + 1
        }
        return Err("quoted string must end on the same line")
    }
    // Rewritten as a JSON string literal, which the JSON decoder then checks.
    let mut literal = "\""
    while i < chars.len() {
        let ch = yaml_at(chars, i)
        if str_eq(ch, "\"") {
            let text = yaml_decode(str_concat(literal, "\""))?
            return Ok(YamlNode { json: json_quote(text), next: i + 1 })
        }
        if str_eq(ch, "\t") {
            literal = str_concat(literal, "\\t")
        } else if str_eq(ch, "\\") {
            i = i + 1
            let code = yaml_at(chars, i)
            if str_len(code) == 1 && str_contains("\"\\/bfnrt", code) {
                literal = str_concat(str_concat(literal, "\\"), code)
            } else if str_eq(code, "u") || str_eq(code, "x") {
                let mut width = 4
                if str_eq(code, "x") {
                    width = 2
                    literal = str_concat(literal, "\\u00")
                } else {
                    literal = str_concat(literal, "\\u")
                }
                let hex = yaml_text(chars, i + 1, i + 1 + width)
                if str_eq(hex, "0000") || str_eq(hex, "00") {
                    return Err("NUL characters are not supported")
                }
                literal = str_concat(literal, hex)
                i = i + width
            } else if str_eq(code, "e") {
                literal = str_concat(literal, "\\u001b")
            } else if str_eq(code, "a") {
                literal = str_concat(literal, "\\u0007")
            } else if str_eq(code, "v") {
                literal = str_concat(literal, "\\u000b")
            } else if str_eq(code, " ") {
                literal = str_concat(literal, " ")
            } else {
                return Err("unsupported escape in quoted string")
            }
        } else {
            literal = str_concat(literal, ch)
        }
        i = i + 1
    }
    return Err("quoted string must end on the same line")
}

fn yaml_reject_indicator(ch: str) -> res[bool, str] {
    if str_eq(ch, "&") || str_eq(ch, "*") {
        return Err("anchors and aliases are not supported")
    }
    if str_eq(ch, "!") {
        return Err("tags are not supported")
    }
    if str_eq(ch, "@") || str_eq(ch, "`") || str_eq(ch, "%") {
        return Err("a plain value can't start with this character")
    }
    return Ok(true)
}

fn yaml_flow_plain_end(chars: vec[str], from: i64) -> i64 {
    let mut i = from
    while i < chars.len() {
        let ch = yaml_at(chars, i)
        if str_contains(",[]{}", ch) {
            return i
        }
        if str_eq(ch, "#") && i > from && yaml_is_space(yaml_at(chars, i - 1)) {
            return i
        }
        if str_eq(ch, ":") {
            let after = yaml_at(chars, i + 1)
            if str_len(after) == 0 || yaml_is_space(after) || str_contains(",[]{}", after) {
                return i
            }
        }
        i = i + 1
    }
    return i
}

fn yaml_flow(chars: vec[str], from: i64, depth: i64) -> res[YamlNode, str] {
    if depth > yaml_max_depth() {
        return Err("nesting is too deep")
    }
    let start = yaml_skip_gap(chars, from)
    let ch = yaml_at(chars, start)
    if str_eq(ch, "\"") || str_eq(ch, "'") {
        return yaml_quoted(chars, start)
    }
    if str_eq(ch, "[") {
        return yaml_flow_seq(chars, start + 1, depth)
    }
    if str_eq(ch, "{") {
        return yaml_flow_map(chars, start + 1, depth)
    }
    if str_eq(ch, "#") && start > from {
        return Err("[] and {} must end on the same line")
    }
    let _ok = yaml_reject_indicator(ch)?
    if str_eq(ch, "|") || str_eq(ch, ">") {
        return Err("block strings are not allowed inside [] or {}")
    }
    let end = yaml_flow_plain_end(chars, start)
    let value = yaml_plain(yaml_trim_end(yaml_text(chars, start, end)))?
    return Ok(YamlNode { json: value, next: end })
}

fn yaml_flow_seq(chars: vec[str], from: i64, depth: i64) -> res[YamlNode, str] {
    let mut out = "["
    let mut i = yaml_skip_gap(chars, from)
    let mut count = 0
    while !str_eq(yaml_at(chars, i), "]") {
        if i >= chars.len() {
            return Err("[] must end on the same line")
        }
        if str_eq(yaml_at(chars, i), ",") {
            return Err("empty item in []")
        }
        let item = yaml_flow(chars, i, depth + 1)?
        if count > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, item.json)
        count = count + 1
        i = yaml_skip_gap(chars, item.next)
        let ch = yaml_at(chars, i)
        if str_eq(ch, ",") {
            i = yaml_skip_gap(chars, i + 1)
        } else if str_eq(ch, ":") {
            return Err("write key: value pairs inside [] with {}")
        } else if !str_eq(ch, "]") {
            return Err("[] must end on the same line")
        }
    }
    return Ok(YamlNode { json: str_concat(out, "]"), next: i + 1 })
}

fn yaml_flow_map(chars: vec[str], from: i64, depth: i64) -> res[YamlNode, str] {
    let mut out = "{"
    let mut seen = map[str, bool]()
    let mut i = yaml_skip_gap(chars, from)
    let mut count = 0
    while !str_eq(yaml_at(chars, i), "}") {
        if i >= chars.len() {
            return Err("{} must end on the same line")
        }
        let first = yaml_at(chars, i)
        let mut key = ""
        if str_eq(first, "\"") || str_eq(first, "'") {
            let quoted = yaml_quoted(chars, i)?
            key = yaml_decode(quoted.json)?
            i = yaml_skip_gap(chars, quoted.next)
        } else {
            if str_contains("[{?", first) {
                return Err("only plain and quoted keys are supported")
            }
            let _ok = yaml_reject_indicator(first)?
            let end = yaml_flow_plain_end(chars, i)
            key = yaml_trim_end(yaml_text(chars, i, end))
            if str_len(key) == 0 {
                return Err("empty keys must be quoted")
            }
            i = end
        }
        if !str_eq(yaml_at(chars, i), ":") {
            return Err("expected ':' after a key in {}")
        }
        if str_eq(key, "<<") {
            return Err("merge keys are not supported")
        }
        if seen.has(key) {
            return Err(str_concat("duplicate key: ", key))
        }
        seen.set(key, true)
        let value = yaml_flow(chars, i + 1, depth + 1)?
        if count > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, json_raw_field_raw(key, value.json))
        count = count + 1
        i = yaml_skip_gap(chars, value.next)
        let ch = yaml_at(chars, i)
        if str_eq(ch, ",") {
            i = yaml_skip_gap(chars, i + 1)
        } else if !str_eq(ch, "}") {
            return Err("{} must end on the same line")
        }
    }
    return Ok(YamlNode { json: str_concat(out, "}"), next: i + 1 })
}

fn yaml_index(s: str, needle: str) -> i64 {
    let parts = str_split(s, needle)
    return str_len(parts[0])
}

fn yaml_comment_start(s: str) -> i64 {
    if !str_contains(s, "#") {
        return str_len(s)
    }
    let space = yaml_index(s, " #")
    let tab = yaml_index(s, "\t#")
    let mut at = space
    if tab < space {
        at = tab
    }
    if at < str_len(s) {
        return at + 1
    }
    return at
}

// Column of the first ':' that ends a plain key, or the length of `s`.
fn yaml_key_end(s: str) -> i64 {
    let space = yaml_index(s, ": ")
    let tab = yaml_index(s, ":\t")
    let mut at = space
    if tab < space {
        at = tab
    }
    if at == str_len(s) && str_ends_with(s, ":") {
        return at - 1
    }
    return at
}

// A value that fits on one line. `s` has no leading spaces.
fn yaml_inline(s: str, depth: i64) -> res[str, str] {
    let first = yaml_char(s, 0)
    if str_len(first) == 1 && str_contains("\"'[{", first) {
        let chars = yaml_chars(s)
        let node = yaml_flow(chars, 0, depth)?
        if !yaml_only_comment(s, node.next) {
            return Err("unexpected text after the value")
        }
        return Ok(node.json)
    }
    let _ok = yaml_reject_indicator(first)?
    if str_eq(first, "]") || str_eq(first, "}") || str_eq(first, ",") {
        return Err("a plain value can't start with this character")
    }
    let text = yaml_trim_end(str_slice(s, 0, yaml_comment_start(s)))
    if str_contains(text, ": ") || str_ends_with(text, ":") {
        return Err("quote a value that contains ': '")
    }
    if str_eq(text, "-") || str_starts_with(text, "- ") {
        return Err("a list must start on its own line")
    }
    return yaml_plain(text)
}

// Splits "key: rest". `offset` is where `rest` starts inside `s`.
fn yaml_split_key(s: str) -> res[YamlKey, str] {
    let none = YamlKey { found: false, name: "", rest: "", offset: 0 }
    let first = yaml_char(s, 0)
    let mut name = ""
    let mut i = 0
    if str_eq(first, "\"") || str_eq(first, "'") {
        let chars = yaml_chars(s)
        let quoted = yaml_quoted(chars, 0)?
        i = yaml_skip_spaces(s, quoted.next)
        if !str_eq(yaml_char(s, i), ":") {
            return Ok(none)
        }
        name = yaml_decode(quoted.json)?
    } else {
        if str_eq(first, "[") || str_eq(first, "{") {
            return Ok(none)
        }
        if str_eq(first, ",") || str_eq(first, "]") || str_eq(first, "}") {
            return Err("a plain value can't start with this character")
        }
        let end = yaml_comment_start(s)
        i = yaml_key_end(s)
        if i >= end {
            return Ok(none)
        }
        name = yaml_trim_end(str_slice(s, 0, i))
        if str_len(name) == 0 {
            return Err("empty keys must be quoted")
        }
        let _ok = yaml_reject_indicator(first)?
        if str_eq(name, "?") || str_starts_with(name, "? ") {
            return Err("only plain and quoted keys are supported")
        }
        if str_eq(name, "<<") {
            return Err("merge keys are not supported")
        }
    }
    let after = yaml_char(s, i + 1)
    if str_len(after) > 0 && !yaml_is_space(after) {
        return Err("put a space after ':'")
    }
    let offset = yaml_skip_spaces(s, i + 1)
    let mut rest = str_slice(s, offset, str_len(s))
    if str_starts_with(rest, "#") {
        rest = ""
    }
    return Ok(YamlKey { found: true, name: name, rest: rest, offset: offset })
}

fn yaml_is_dash(s: str) -> bool {
    return str_eq(s, "-") || str_starts_with(s, "- ") || str_starts_with(s, "-\t")
}

// "|" and ">" strings. Every line must be indented more than `parent`.
fn yaml_block_text(lines: vec[str], at: i64, header: str, parent: i64) -> res[YamlNode, YamlError] {
    let folded = str_starts_with(header, ">")
    let mut chomp = ""
    let mut width = 0
    let mut h = 1
    while h < 3 {
        let ch = yaml_char(header, h)
        if str_eq(ch, "-") || str_eq(ch, "+") {
            if str_len(chomp) > 0 {
                return Err(yaml_fail(at, "bad block string header"))
            }
            chomp = ch
        } else if yaml_is_digit(ch) && !str_eq(ch, "0") && width == 0 {
            width = yaml_find("0123456789", ch)
        } else {
            break
        }
        h = h + 1
    }
    if !yaml_only_comment(header, h) {
        return Err(yaml_fail(at, "bad block string header"))
    }
    let mut indent = 0
    if width > 0 {
        indent = width
        if parent > 0 {
            indent = parent + width
        }
    }
    let mut text = ""
    let mut breaks = 0
    let mut started = false
    let mut last_more = false
    let mut i = at + 1
    while i < lines.len() {
        let line = lines[i]
        let spaces = yaml_indent(line)
        if spaces == str_len(line) && (indent == 0 || spaces <= indent) {
            breaks = breaks + 1
        } else {
            if indent == 0 {
                if spaces <= parent {
                    break
                }
                indent = spaces
            }
            if spaces < indent {
                break
            }
            if spaces == 0 && (yaml_is_marker(line, "---") || yaml_is_marker(line, "...")) {
                break
            }
            let body = str_slice(line, indent, str_len(line))
            let more = yaml_is_space(yaml_char(body, 0))
            if folded && started && !last_more && !more {
                if breaks == 1 {
                    text = str_concat(text, " ")
                }
                breaks = breaks - 1
            }
            while breaks > 0 {
                text = str_concat(text, "\n")
                breaks = breaks - 1
            }
            text = str_concat(text, body)
            breaks = 1
            started = true
            last_more = more
        }
        i = i + 1
    }
    // The last split item has no line ending of its own.
    if i == lines.len() {
        breaks = breaks - 1
    }
    if str_len(chomp) == 0 && started && breaks > 1 {
        breaks = 1
    }
    if str_eq(chomp, "-") || (str_len(chomp) == 0 && !started) {
        breaks = 0
    }
    while breaks > 0 {
        text = str_concat(text, "\n")
        breaks = breaks - 1
    }
    return Ok(YamlNode { json: json_quote(text), next: i })
}

fn yaml_value(
    lines: vec[str],
    at: i64,
    rest: str,
    indent: i64,
    in_map: bool,
    depth: i64,
) -> res[YamlNode, YamlError] {
    if str_len(rest) == 0 {
        let next = yaml_next(lines, at + 1)
        if next < lines.len() {
            let line = lines[next]
            let inner = yaml_indent(line)
            let body = str_slice(line, inner, str_len(line))
            if inner > indent || (in_map && inner == indent && yaml_is_dash(body)) {
                return yaml_block(lines, next, inner, body, depth + 1)
            }
        }
        return Ok(YamlNode { json: "null", next: at + 1 })
    }
    if str_starts_with(rest, "|") || str_starts_with(rest, ">") {
        return yaml_block_text(lines, at, rest, indent)
    }
    match yaml_inline(rest, depth) {
        Ok(json) => return Ok(YamlNode { json: json, next: at + 1 }),
        Err(message) => return Err(yaml_fail(at, message)),
    }
}

// Moves to the next line of the same collection, or returns -1 at its end.
fn yaml_sibling(lines: vec[str], from: i64, indent: i64) -> res[i64, YamlError] {
    let next = yaml_next(lines, from)
    if next >= lines.len() {
        return Ok(-1)
    }
    let line = lines[next]
    let found = yaml_indent(line)
    if str_eq(yaml_char(line, found), "\t") {
        return Err(yaml_fail(next, "tabs can't be used for indentation"))
    }
    if found > indent {
        return Err(yaml_fail(next, "unexpected indentation"))
    }
    if found < indent || yaml_is_marker(line, "---") || yaml_is_marker(line, "...") {
        return Ok(-1)
    }
    return Ok(next)
}

// Parses the value whose first line is `head`, found at column `indent` of
// line `at`. For "- a: 1" the head is the text after the dash.
fn yaml_block(
    lines: vec[str],
    at: i64,
    indent: i64,
    head: str,
    depth: i64,
) -> res[YamlNode, YamlError] {
    if depth > yaml_max_depth() {
        return Err(yaml_fail(at, "nesting is too deep"))
    }
    if str_starts_with(head, "\t") {
        return Err(yaml_fail(at, "tabs can't be used for indentation"))
    }
    if yaml_is_dash(head) {
        return yaml_seq(lines, at, indent, head, depth)
    }
    match yaml_split_key(head) {
        Ok(key) => {
            if key.found {
                return yaml_map(lines, at, indent, head, depth)
            }
        }
        Err(message) => return Err(yaml_fail(at, message)),
    }
    // Deeper text would continue a multi-line plain value.
    return yaml_value(lines, at, head, indent - 1, false, depth)
}

fn yaml_seq(
    lines: vec[str],
    at: i64,
    indent: i64,
    head: str,
    depth: i64,
) -> res[YamlNode, YamlError] {
    let mut out = "["
    let mut content = head
    let mut i = at
    let mut count = 0
    let mut last = at
    while i >= 0 {
        let offset = yaml_skip_spaces(content, 1)
        let mut rest = str_slice(content, offset, str_len(content))
        if str_starts_with(rest, "#") {
            rest = ""
        }
        let mut item = YamlNode { json: "null", next: i + 1 }
        if str_len(rest) == 0 || str_starts_with(rest, "|") || str_starts_with(rest, ">") {
            item = yaml_value(lines, i, rest, indent, false, depth)?
        } else {
            item = yaml_block(lines, i, indent + offset, rest, depth + 1)?
        }
        if count > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, item.json)
        count = count + 1
        last = item.next
        i = yaml_sibling(lines, last, indent)?
        if i >= 0 {
            let line = lines[i]
            content = str_slice(line, indent, str_len(line))
            if !yaml_is_dash(content) {
                // "key:" may hold a list at its own column, so the map goes on.
                i = -1
            }
        }
    }
    return Ok(YamlNode { json: str_concat(out, "]"), next: last })
}

fn yaml_map(
    lines: vec[str],
    at: i64,
    indent: i64,
    head: str,
    depth: i64,
) -> res[YamlNode, YamlError] {
    let mut out = "{"
    let mut seen = map[str, bool]()
    let mut content = head
    let mut i = at
    let mut count = 0
    let mut last = at
    while i >= 0 {
        let mut key = YamlKey { found: false, name: "", rest: "", offset: 0 }
        match yaml_split_key(content) {
            Ok(found) => key = found,
            Err(message) => return Err(yaml_fail(i, message)),
        }
        if !key.found || yaml_is_dash(content) {
            return Err(yaml_fail(i, "expected 'key: value'"))
        }
        if seen.has(key.name) {
            return Err(yaml_fail(i, str_concat("duplicate key: ", key.name)))
        }
        if count >= yaml_max_keys() {
            return Err(yaml_fail(i, "map has too many keys"))
        }
        seen.set(key.name, true)
        let value = yaml_value(lines, i, key.rest, indent, true, depth)?
        if count > 0 {
            out = str_concat(out, ",")
        }
        out = str_concat(out, json_raw_field_raw(key.name, value.json))
        count = count + 1
        last = value.next
        i = yaml_sibling(lines, last, indent)?
        if i >= 0 {
            let line = lines[i]
            content = str_slice(line, indent, str_len(line))
        }
    }
    return Ok(YamlNode { json: str_concat(out, "}"), next: last })
}

// Converts one YAML document to compact JSON. Anything outside the supported
// subset is an error; nothing is guessed or dropped.
pub fn yaml_to_json(source: str) -> res[str, YamlError] {
    if str_len(source) > 1048576 {
        return Err(yaml_fail(0, "document is larger than 1 MiB"))
    }
    let mut text = str_replace(source, "\r\n", "\n")
    match yaml_decode("\"\\ufeff\"") {
        Ok(bom) => {
            if str_starts_with(text, bom) {
                text = str_slice(text, str_len(bom), str_len(text))
            }
        }
        Err(_) => {}
    }
    let lines = str_split(text, "\n")
    let mut n = 0
    while n < lines.len() {
        if str_len(lines[n]) > 16384 {
            return Err(yaml_fail(n, "line is longer than 16 KiB"))
        }
        n = n + 1
    }
    let mut i = yaml_next(lines, 0)
    if i < lines.len() && str_starts_with(lines[i], "%") {
        return Err(yaml_fail(i, "directives are not supported"))
    }
    if i < lines.len() && yaml_is_marker(lines[i], "---") {
        if !yaml_only_comment(lines[i], 3) {
            return Err(yaml_fail(i, "put the document on the line after '---'"))
        }
        i = yaml_next(lines, i + 1)
    }
    let mut json = "null"
    if i < lines.len() && !yaml_is_marker(lines[i], "---") && !yaml_is_marker(lines[i], "...") {
        let line = lines[i]
        let indent = yaml_indent(line)
        let node = yaml_block(lines, i, indent, str_slice(line, indent, str_len(line)), 0)?
        json = node.json
        i = yaml_next(lines, node.next)
    }
    if i < lines.len() && yaml_is_marker(lines[i], "...") {
        i = yaml_next(lines, i + 1)
    }
    if i < lines.len() {
        if yaml_is_marker(lines[i], "---") {
            return Err(yaml_fail(i, "only one document is supported"))
        }
        return Err(yaml_fail(i, "unexpected text; quote or join multi-line values"))
    }
    return Ok(json)
}

pub fn yaml_error_text(error: YamlError) -> str {
    let head = str_concat(str_concat("line ", i64_to_str(error.line)), ": ")
    return str_concat(head, error.message)
}
