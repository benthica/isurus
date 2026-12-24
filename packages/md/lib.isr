mod md

pub struct MdHeading {
    level: i64,
    text: str,
    line: i64,
}

pub struct MdCodeBlock {
    lang: str,
    code: str,
    line: i64,
}

pub struct MdFrontMatter {
    found: bool,
    yaml: str,
    body: str,
}

struct MdFence {
    open: bool,
    ch: str,
    width: i64,
    indent: i64,
    info: str,
}

struct MdMarker {
    found: bool,
    ordered: bool,
    ch: str,
    start: str,
    offset: i64,
}

struct MdLink {
    found: bool,
    url: str,
    end: i64,
}

fn md_max_depth() -> i64 {
    return 16
}

// Longer runs of text are escaped but not parsed for emphasis or links.
fn md_max_inline() -> i64 {
    return 8192
}

fn md_char(s: str, i: i64) -> str {
    return str_slice(s, i, i + 1)
}

fn md_rest(s: str, from: i64) -> str {
    return str_slice(s, from, str_len(s))
}

fn md_lines(source: str) -> vec[str] {
    return str_split(str_replace(source, "\r\n", "\n"), "\n")
}

fn md_is_blank(line: str) -> bool {
    return str_len(str_trim(line)) == 0
}

fn md_indent(line: str) -> i64 {
    let wide = "                                                                "
    let mut i = 0
    while str_eq(str_slice(line, i, i + 64), wide) {
        i = i + 64
    }
    while str_eq(md_char(line, i), " ") {
        i = i + 1
    }
    return i
}

fn md_run(s: str, from: i64, ch: str) -> i64 {
    let mut i = from
    while str_eq(md_char(s, i), ch) {
        i = i + 1
    }
    return i - from
}

fn md_fence_open(line: str) -> MdFence {
    let none = MdFence { open: false, ch: "", width: 0, indent: 0, info: "" }
    let indent = md_indent(line)
    let ch = md_char(line, indent)
    if indent > 3 || (!str_eq(ch, "`") && !str_eq(ch, "~")) {
        return none
    }
    let width = md_run(line, indent, ch)
    let info = str_trim(md_rest(line, indent + width))
    if width < 3 || (str_eq(ch, "`") && str_contains(info, "`")) {
        return none
    }
    return MdFence { open: true, ch: ch, width: width, indent: indent, info: info }
}

fn md_fence_closes(line: str, fence: MdFence) -> bool {
    let indent = md_indent(line)
    let width = md_run(line, indent, fence.ch)
    return indent <= 3 && width >= fence.width && md_is_blank(md_rest(line, indent + width))
}

// Returns 0 when `line` is not a "# heading".
fn md_heading_level(line: str) -> i64 {
    let indent = md_indent(line)
    let level = md_run(line, indent, "#")
    if indent > 3 || level < 1 || level > 6 {
        return 0
    }
    let after = md_char(line, indent + level)
    if str_len(after) == 0 || str_eq(after, " ") || str_eq(after, "\t") {
        return level
    }
    return 0
}

fn md_heading_text(line: str) -> str {
    let level = md_heading_level(line)
    let text = str_trim(md_rest(line, md_indent(line) + level))
    let mut end = str_len(text)
    while end > 0 && str_eq(md_char(text, end - 1), "#") {
        end = end - 1
    }
    if end == 0 {
        return ""
    }
    if end < str_len(text) && str_eq(md_char(text, end - 1), " ") {
        return str_trim(str_slice(text, 0, end))
    }
    return text
}

// Level of a line that underlines the paragraph above it, or 0.
fn md_underline_level(line: str) -> i64 {
    let text = str_trim(line)
    if md_indent(line) > 3 || str_len(text) == 0 {
        return 0
    }
    if md_run(text, 0, "=") == str_len(text) {
        return 1
    }
    if md_run(text, 0, "-") == str_len(text) {
        return 2
    }
    return 0
}

fn md_is_rule(line: str) -> bool {
    if md_indent(line) > 3 {
        return false
    }
    let text = str_replace(str_replace(line, " ", ""), "\t", "")
    let ch = md_char(text, 0)
    if !str_eq(ch, "-") && !str_eq(ch, "*") && !str_eq(ch, "_") {
        return false
    }
    return str_len(text) >= 3 && md_run(text, 0, ch) == str_len(text)
}

fn md_marker(line: str) -> MdMarker {
    let none = MdMarker { found: false, ordered: false, ch: "", start: "", offset: 0 }
    let indent = md_indent(line)
    if indent > 3 || md_is_rule(line) {
        return none
    }
    let mut at = indent
    while str_len(md_char(line, at)) == 1 && str_contains("0123456789", md_char(line, at)) {
        at = at + 1
    }
    let ordered = at > indent
    let start = str_slice(line, indent, at)
    let ch = md_char(line, at)
    if ordered {
        if str_len(start) > 9 || (!str_eq(ch, ".") && !str_eq(ch, ")")) {
            return none
        }
    } else if !str_eq(ch, "-") && !str_eq(ch, "*") && !str_eq(ch, "+") {
        return none
    }
    let spaces = md_run(line, at + 1, " ")
    let mut offset = at + 1 + spaces
    if str_len(line) == at + 1 + spaces || spaces > 4 {
        offset = at + 2
    } else if spaces == 0 {
        return none
    }
    return MdMarker { found: true, ordered: ordered, ch: ch, start: start, offset: offset }
}

fn md_is_quote(line: str) -> bool {
    let indent = md_indent(line)
    return indent <= 3 && str_eq(md_char(line, indent), ">")
}

fn md_starts_block(line: str) -> bool {
    if md_is_blank(line) || md_heading_level(line) > 0 || md_is_rule(line) || md_is_quote(line) {
        return true
    }
    let fence = md_fence_open(line)
    let marker = md_marker(line)
    return fence.open || (marker.found && (!marker.ordered || str_eq(marker.start, "1")))
}

// Number of lines taken by front matter, or 0.
fn md_front_lines(lines: vec[str]) -> i64 {
    if !str_eq(lines[0], "---") {
        return 0
    }
    let mut i = 1
    while i < lines.len() {
        if str_eq(lines[i], "---") || str_eq(lines[i], "...") {
            return i + 1
        }
        i = i + 1
    }
    return 0
}

fn md_join(lines: vec[str], from: i64, to: i64) -> str {
    let mut part: vec[str] = []
    let mut i = from
    while i < to {
        part.push(lines[i])
        i = i + 1
    }
    return str_join(part, "\n")
}

pub fn md_front_matter(source: str) -> MdFrontMatter {
    let lines = md_lines(source)
    let taken = md_front_lines(lines)
    if taken == 0 {
        return MdFrontMatter { found: false, yaml: "", body: source }
    }
    return MdFrontMatter {
        found: true,
        yaml: md_join(lines, 1, taken - 1),
        body: md_join(lines, taken, lines.len()),
    }
}

// Top-level headings. Text inside code blocks and front matter is ignored.
pub fn md_headings(source: str) -> vec[MdHeading] {
    let mut found: vec[MdHeading] = []
    let lines = md_lines(source)
    let mut fence = MdFence { open: false, ch: "", width: 0, indent: 0, info: "" }
    let mut para = -1
    let mut i = md_front_lines(lines)
    while i < lines.len() {
        let line = lines[i]
        if fence.open {
            if md_fence_closes(line, fence) {
                fence = MdFence { open: false, ch: "", width: 0, indent: 0, info: "" }
            }
        } else if para >= 0 && md_underline_level(line) > 0 {
            found.push(MdHeading {
                level: md_underline_level(line),
                text: str_trim(md_join(lines, para, i)),
                line: para + 1,
            })
            para = -1
        } else if md_heading_level(line) > 0 {
            found.push(MdHeading {
                level: md_heading_level(line),
                text: md_heading_text(line),
                line: i + 1,
            })
            para = -1
        } else {
            fence = md_fence_open(line)
            if md_starts_block(line) {
                para = -1
                let marker = md_marker(line)
                if marker.found || md_is_quote(line) {
                    // Skip lazy continuation lines of the list or quote.
                    while i + 1 < lines.len() && !md_starts_block(lines[i + 1]) {
                        i = i + 1
                    }
                }
            } else if para < 0 && md_indent(line) <= 3 {
                para = i
            }
        }
        i = i + 1
    }
    return found
}

// Text under the first heading named `title`, up to the next heading of the
// same or a higher level.
pub fn md_section(source: str, title: str) -> opt[str] {
    let lines = md_lines(source)
    let headings = md_headings(source)
    let mut h = 0
    while h < headings.len() {
        let heading = headings[h]
        if str_eq(heading.text, title) {
            let mut from = heading.line
            if md_heading_level(lines[from - 1]) == 0 {
                while md_underline_level(lines[from]) == 0 {
                    from = from + 1
                }
                from = from + 1
            }
            let mut to = lines.len()
            let mut k = h + 1
            while k < headings.len() && to == lines.len() {
                let next = headings[k]
                if next.level <= heading.level {
                    to = next.line - 1
                }
                k = k + 1
            }
            return Some(str_trim(md_join(lines, from, to)))
        }
        h = h + 1
    }
    return None
}

fn md_strip_indent(line: str, width: i64) -> str {
    let mut cut = md_indent(line)
    if cut > width {
        cut = width
    }
    return md_rest(line, cut)
}

// Top-level fenced code blocks. `lang` is the first word after the fence.
pub fn md_code_blocks(source: str) -> vec[MdCodeBlock] {
    let mut found: vec[MdCodeBlock] = []
    let lines = md_lines(source)
    let mut i = md_front_lines(lines)
    while i < lines.len() {
        let fence = md_fence_open(lines[i])
        if fence.open {
            let start = i
            let mut code = ""
            i = i + 1
            while i < lines.len() && !md_fence_closes(lines[i], fence) {
                if i < lines.len() - 1 || str_len(lines[i]) > 0 {
                    code = str_concat(code, str_concat(md_strip_indent(lines[i], fence.indent), "\n"))
                }
                i = i + 1
            }
            found.push(MdCodeBlock { lang: md_lang(fence.info), code: code, line: start + 1 })
        }
        i = i + 1
    }
    return found
}

fn md_lang(info: str) -> str {
    let words = str_split(str_replace(info, "\t", " "), " ")
    return words[0]
}

pub fn md_escape_html(text: str) -> str {
    let mut out = str_replace(text, "&", "&amp;")
    out = str_replace(out, "<", "&lt;")
    out = str_replace(out, ">", "&gt;")
    out = str_replace(out, "\"", "&quot;")
    return str_replace(out, "'", "&#39;")
}

fn md_lower(s: str) -> str {
    let upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    let lower = "abcdefghijklmnopqrstuvwxyz"
    let mut out = s
    let mut i = 0
    while i < 26 {
        out = str_replace(out, md_char(upper, i), md_char(lower, i))
        i = i + 1
    }
    return out
}

// Allows http, https and mailto links and relative ones.
pub fn md_url_allowed(url: str) -> bool {
    if str_len(url) == 0 || str_len(url) > 2048 || str_contains(url, " ") {
        return false
    }
    // json_quote escapes control characters, quotes and backslashes. Browsers
    // drop some of these, so "java\tscript:" would become a scheme.
    if str_contains(json_quote(url), "\\") {
        return false
    }
    let path = str_split(str_replace(str_replace(url, "?", "/"), "#", "/"), "/")
    let head = path[0]
    if !str_contains(head, ":") {
        return true
    }
    let parts = str_split(head, ":")
    let scheme = md_lower(parts[0])
    return str_eq(scheme, "http") || str_eq(scheme, "https") || str_eq(scheme, "mailto")
}

// str_slice reads the whole string, so long text is cut in two steps.
fn md_chars(text: str) -> vec[str] {
    let mut out: vec[str] = []
    let size = str_len(text)
    let mut at = 0
    while at < size {
        let block = str_slice(text, at, at + 128)
        let width = str_len(block)
        let mut i = 0
        while i < width {
            out.push(md_char(block, i))
            i = i + 1
        }
        at = at + width
    }
    return out
}

fn md_at(chars: vec[str], i: i64, from: i64, to: i64) -> str {
    if i < from || i >= to {
        return " "
    }
    return chars[i]
}

fn md_text(chars: vec[str], from: i64, to: i64) -> str {
    let mut part: vec[str] = []
    let mut i = from
    while i < to {
        part.push(chars[i])
        i = i + 1
    }
    return str_join(part, "")
}

fn md_is_gap(ch: str) -> bool {
    return str_eq(ch, " ") || str_eq(ch, "\n") || str_eq(ch, "\t")
}

fn md_is_punct(ch: str) -> bool {
    return str_contains("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", ch)
}

fn md_run_at(chars: vec[str], from: i64, to: i64, ch: str) -> i64 {
    let mut i = from
    while i < to && str_eq(chars[i], ch) {
        i = i + 1
    }
    return i - from
}

// Finds the closing run of `width` `ch` characters, or -1. Backslash escapes
// and code spans are skipped for emphasis.
fn md_find_run(chars: vec[str], from: i64, to: i64, ch: str, width: i64) -> i64 {
    let code = str_eq(ch, "`")
    let mut i = from
    while i < to {
        if !code && str_eq(chars[i], "\\") {
            i = i + 2
        } else if str_eq(chars[i], ch) {
            let run = md_run_at(chars, i, to, ch)
            if code {
                if run == width {
                    return i
                }
            } else if run >= width && !md_is_gap(chars[i - 1]) {
                let after = md_at(chars, i + run, from, to)
                let closes = str_eq(ch, "*") || md_is_gap(after) || md_is_punct(after)
                if closes && (run == width || run == 3) {
                    return i + run - width
                }
            }
            i = i + run
        } else if !code && str_eq(chars[i], "`") {
            let run = md_run_at(chars, i, to, "`")
            let close = md_find_run(chars, i + run, to, "`", run)
            if close >= 0 {
                i = close + run
            } else {
                i = i + run
            }
        } else {
            i = i + 1
        }
    }
    return -1
}

fn md_find_link_mid(chars: vec[str], from: i64, to: i64) -> i64 {
    let mut i = from
    while i + 1 < to {
        if str_eq(chars[i], "\\") {
            i = i + 2
        } else if str_eq(chars[i], "]") && str_eq(chars[i + 1], "(") {
            return i
        } else {
            i = i + 1
        }
    }
    return to
}

fn md_link_at(chars: vec[str], mid: i64, to: i64) -> MdLink {
    let mut i = mid + 2
    while i < to && i < mid + 2051 {
        if md_is_gap(chars[i]) {
            break
        }
        if str_eq(chars[i], ")") {
            let url = md_text(chars, mid + 2, i)
            return MdLink { found: md_url_allowed(url), url: url, end: i + 1 }
        }
        i = i + 1
    }
    return MdLink { found: false, url: "", end: mid }
}

fn md_wrap(tag: str, body: str) -> str {
    let open = str_concat(str_concat("<", tag), ">")
    let close = str_concat(str_concat("</", tag), ">")
    return str_concat(str_concat(open, body), close)
}

fn md_inline(chars: vec[str], from: i64, to: i64, depth: i64) -> str {
    if depth > 8 {
        return md_escape_html(md_text(chars, from, to))
    }
    let mut out = ""
    let mut i = from
    let mut link_mid = -1
    // A failed search stays failed for the rest of the text, which keeps
    // unmatched markers from being rescanned.
    let mut dead = map[str, bool]()
    while i < to {
        let ch = chars[i]
        let mut next = i + 1
        let mut piece = ch
        if md_is_punct(ch) {
            piece = md_escape_html(ch)
        }
        if str_eq(ch, "\\") && i + 1 < to && md_is_punct(chars[i + 1]) {
            piece = md_escape_html(chars[i + 1])
            next = i + 2
        } else if str_eq(ch, "`") {
            let run = md_run_at(chars, i, to, "`")
            next = i + run
            piece = md_text(chars, i, next)
            let key = str_concat("`", i64_to_str(run))
            if !dead.has(key) {
                let close = md_find_run(chars, next, to, "`", run)
                if close >= 0 {
                    piece = md_wrap("code", md_escape_html(str_trim(md_text(chars, next, close))))
                    next = close + run
                } else {
                    dead.set(key, true)
                }
            }
        } else if str_eq(ch, "*") || str_eq(ch, "_") {
            let run = md_run_at(chars, i, to, ch)
            next = i + run
            piece = md_text(chars, i, next)
            let before = md_at(chars, i - 1, from, to)
            let after = md_at(chars, next, from, to)
            let opens = !md_is_gap(after) && (str_eq(ch, "*") || md_is_gap(before) || md_is_punct(before))
            let key = str_concat(ch, i64_to_str(run))
            if opens && run <= 3 && !dead.has(key) {
                let mut width = run
                if run == 3 {
                    width = 2
                }
                let start = i + width
                let mut close = -1
                if run == 3 {
                    close = md_find_run(chars, next, to, ch, 3)
                    if close >= 0 {
                        close = close + 1
                    }
                } else {
                    close = md_find_run(chars, start, to, ch, width)
                }
                if close > start {
                    let body = md_inline(chars, start, close, depth + 1)
                    if width == 2 {
                        piece = md_wrap("strong", body)
                    } else {
                        piece = md_wrap("em", body)
                    }
                    next = close + width
                } else {
                    dead.set(key, true)
                }
            }
        } else if str_eq(ch, "[") || (str_eq(ch, "!") && str_eq(md_at(chars, i + 1, from, to), "[")) {
            let mut start = i + 1
            if str_eq(ch, "!") {
                start = i + 2
            }
            if link_mid < start {
                link_mid = md_find_link_mid(chars, start, to)
            }
            if link_mid < to {
                let link = md_link_at(chars, link_mid, to)
                if link.found {
                    // An image loads by itself, so it could leak data in its
                    // URL. It becomes a link that somebody has to click.
                    let label = md_inline(chars, start, link_mid, 9)
                    let head = str_concat(str_concat("<a href=\"", md_escape_html(link.url)), "\" rel=\"nofollow noopener noreferrer\">")
                    piece = str_concat(str_concat(head, label), "</a>")
                    next = link.end
                }
            }
        }
        out = str_concat(out, piece)
        i = next
    }
    return out
}

fn md_inline_html(text: str) -> str {
    if str_len(text) > md_max_inline() {
        return md_escape_html(text)
    }
    let chars = md_chars(text)
    return md_inline(chars, 0, chars.len(), 0)
}

fn md_paragraph(lines: vec[str], from: i64, to: i64) -> str {
    let mut part: vec[str] = []
    let mut i = from
    while i < to {
        part.push(str_trim(lines[i]))
        i = i + 1
    }
    return md_inline_html(str_join(part, "\n"))
}

fn md_heading_html(level: i64, body: str) -> str {
    return str_concat(md_wrap(str_concat("h", i64_to_str(level)), body), "\n")
}

fn md_code_html(lang: str, code: str) -> str {
    let mut open = "<pre><code>"
    if str_len(lang) > 0 {
        open = str_concat(str_concat("<pre><code class=\"language-", md_escape_html(lang)), "\">")
    }
    return str_concat(str_concat(open, md_escape_html(code)), "</code></pre>\n")
}

fn md_list_html(items: vec[str], tight: bool, marker: MdMarker, depth: i64) -> str {
    let mut out = "<ul>\n"
    if marker.ordered {
        out = "<ol>\n"
        let start = match json_parse_i64(marker.start) {
            Ok(n) => n,
            Err(_) => 1,
        }
        if start != 1 {
            out = str_concat(str_concat("<ol start=\"", i64_to_str(start)), "\">\n")
        }
    }
    let mut i = 0
    while i < items.len() {
        let inner = str_split(items[i], "\n")
        let body = str_trim(md_blocks(inner, 0, tight, depth + 1))
        out = str_concat(out, str_concat(md_wrap("li", body), "\n"))
        i = i + 1
    }
    if marker.ordered {
        return str_concat(out, "</ol>\n")
    }
    return str_concat(out, "</ul>\n")
}

fn md_blocks(lines: vec[str], from: i64, tight: bool, depth: i64) -> str {
    if depth > md_max_depth() {
        return str_concat(md_wrap("p", md_escape_html(md_join(lines, from, lines.len()))), "\n")
    }
    let mut out = ""
    let mut i = from
    while i < lines.len() {
        let line = lines[i]
        let fence = md_fence_open(line)
        let marker = md_marker(line)
        let start = i
        i = i + 1
        if md_is_blank(line) {
            // Blank lines only separate blocks.
        } else if md_indent(line) > 3 {
            let mut code = str_concat(md_rest(line, 4), "\n")
            while i < lines.len() && md_indent(lines[i]) > 3 && !md_is_blank(lines[i]) {
                code = str_concat(code, str_concat(md_rest(lines[i], 4), "\n"))
                i = i + 1
            }
            out = str_concat(out, md_code_html("", code))
        } else if fence.open {
            let mut code = ""
            while i < lines.len() && !md_fence_closes(lines[i], fence) {
                if i < lines.len() - 1 || str_len(lines[i]) > 0 {
                    code = str_concat(code, str_concat(md_strip_indent(lines[i], fence.indent), "\n"))
                }
                i = i + 1
            }
            i = i + 1
            out = str_concat(out, md_code_html(md_lang(fence.info), code))
        } else if md_heading_level(line) > 0 {
            out = str_concat(out, md_heading_html(md_heading_level(line), md_inline_html(md_heading_text(line))))
        } else if md_is_rule(line) {
            out = str_concat(out, "<hr />\n")
        } else if md_is_quote(line) {
            let mut inner: vec[str] = []
            i = start
            while i < lines.len() && (md_is_quote(lines[i]) || (i > start && !md_starts_block(lines[i]))) {
                let mut text = lines[i]
                if md_is_quote(text) {
                    text = md_rest(text, md_indent(text) + 1)
                    if str_starts_with(text, " ") {
                        text = md_rest(text, 1)
                    }
                }
                inner.push(text)
                i = i + 1
            }
            let body = md_blocks(inner, 0, false, depth + 1)
            out = str_concat(out, str_concat("<blockquote>\n", str_concat(body, "</blockquote>\n")))
        } else if marker.found {
            let mut items: vec[str] = []
            let mut item: vec[str] = [md_rest(line, marker.offset)]
            let mut offset = marker.offset
            let mut loose = false
            let mut blank = false
            while i < lines.len() {
                let text = lines[i]
                let sibling = md_marker(text)
                if md_is_blank(text) {
                    blank = true
                    item.push("")
                } else if md_indent(text) >= offset {
                    if blank { loose = true }
                    blank = false
                    item.push(md_rest(text, offset))
                } else if sibling.found && sibling.ordered == marker.ordered && str_eq(sibling.ch, marker.ch) {
                    if blank { loose = true }
                    blank = false
                    items.push(str_join(item, "\n"))
                    item = [md_rest(text, sibling.offset)]
                    offset = sibling.offset
                } else if blank || md_starts_block(text) {
                    break
                } else {
                    item.push(str_trim(text))
                }
                i = i + 1
            }
            items.push(str_join(item, "\n"))
            out = str_concat(out, md_list_html(items, !loose, marker, depth))
        } else {
            let mut level = 0
            while i < lines.len() && level == 0 {
                level = md_underline_level(lines[i])
                if level == 0 {
                    if md_starts_block(lines[i]) { break }
                    i = i + 1
                }
            }
            let body = md_paragraph(lines, start, i)
            if level > 0 {
                i = i + 1
                out = str_concat(out, md_heading_html(level, body))
            } else if tight {
                out = str_concat(out, str_concat(body, "\n"))
            } else {
                out = str_concat(out, str_concat(md_wrap("p", body), "\n"))
            }
        }
    }
    return out
}

// Renders Markdown from an untrusted source. Raw HTML is shown as text, links
// need an allowed scheme and images become links.
pub fn md_to_html(source: str) -> str {
    let lines = md_lines(source)
    return md_blocks(lines, md_front_lines(lines), false, 0)
}
