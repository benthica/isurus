mod diff

pub struct DiffStats {
    added: i64,
    removed: i64,
}

// `op` is " ", "-" or "+". `text` keeps its line ending, so a missing final
// newline counts as a change.
struct DiffLine {
    op: str,
    text: str,
}

struct DiffRange {
    start: i64,
    count: i64,
}

struct DiffHunkHeader {
    old_range: DiffRange,
    new_range: DiffRange,
}

// Above this many comparisons the changed region is replaced as a whole.
fn diff_max_cells() -> i64 {
    return 4000000
}

fn diff_lines(text: str) -> vec[str] {
    let mut lines: vec[str] = []
    let parts = str_split(text, "\n")
    let last = parts.len() - 1
    let mut i = 0
    while i < last {
        lines.push(str_concat(parts[i], "\n"))
        i = i + 1
    }
    if str_len(parts[last]) > 0 {
        lines.push(parts[last])
    }
    return lines
}

// Appends the longest-common-subsequence edit of old[from..old_end] and
// new[from..new_end].
fn diff_middle(
    out: vec[DiffLine],
    old: vec[str],
    new: vec[str],
    from: i64,
    old_end: i64,
    new_end: i64,
) -> vec[DiffLine] {
    let mut lines = out
    let rows = old_end - from
    let cols = new_end - from
    let mut i = from
    let mut j = from
    if rows > 0 && cols > 0 && rows <= diff_max_cells() / cols {
        // cells[r * width + c] is the common length of the last r old lines
        // and the last c new lines.
        let width = cols + 1
        let mut cells: vec[i64] = []
        let mut r = 0
        while r <= rows {
            let mut c = 0
            while c <= cols {
                if r == 0 || c == 0 {
                    cells.push(0)
                } else if str_eq(old[old_end - r], new[new_end - c]) {
                    let common = cells[(r - 1) * width + c - 1]
                    cells.push(common + 1)
                } else {
                    let up = cells[(r - 1) * width + c]
                    let left = cells[r * width + c - 1]
                    if up >= left { cells.push(up) } else { cells.push(left) }
                }
                c = c + 1
            }
            r = r + 1
        }
        while i < old_end && j < new_end {
            if str_eq(old[i], new[j]) {
                lines.push(DiffLine { op: " ", text: old[i] })
                i = i + 1
                j = j + 1
            } else if cells[(old_end - i - 1) * width + new_end - j] >= cells[(old_end - i) * width + new_end - j - 1] {
                lines.push(DiffLine { op: "-", text: old[i] })
                i = i + 1
            } else {
                lines.push(DiffLine { op: "+", text: new[j] })
                j = j + 1
            }
        }
    }
    while i < old_end {
        lines.push(DiffLine { op: "-", text: old[i] })
        i = i + 1
    }
    while j < new_end {
        lines.push(DiffLine { op: "+", text: new[j] })
        j = j + 1
    }
    return lines
}

fn diff_script(old: vec[str], new: vec[str]) -> vec[DiffLine] {
    let mut lines: vec[DiffLine] = []
    let mut from = 0
    while from < old.len() && from < new.len() && str_eq(old[from], new[from]) {
        lines.push(DiffLine { op: " ", text: old[from] })
        from = from + 1
    }
    let mut old_end = old.len()
    let mut new_end = new.len()
    while old_end > from && new_end > from && str_eq(old[old_end - 1], new[new_end - 1]) {
        old_end = old_end - 1
        new_end = new_end - 1
    }
    lines = diff_middle(lines, old, new, from, old_end, new_end)
    while old_end < old.len() {
        lines.push(DiffLine { op: " ", text: old[old_end] })
        old_end = old_end + 1
    }
    return lines
}

fn diff_range_text(before: i64, count: i64) -> str {
    let mut start = before
    if count > 0 {
        start = before + 1
    }
    if count == 1 {
        return i64_to_str(start)
    }
    return str_concat(str_concat(i64_to_str(start), ","), i64_to_str(count))
}

fn diff_render_line(line: DiffLine) -> str {
    let body = str_concat(line.op, line.text)
    if str_ends_with(line.text, "\n") {
        return body
    }
    return str_concat(body, "\n\\ No newline at end of file\n")
}

// Returns "" when both texts are equal.
pub fn diff_unified(old: str, new: str, old_name: str, new_name: str, context: i64) -> str {
    if str_eq(old, new) {
        return ""
    }
    let old_lines = diff_lines(old)
    let new_lines = diff_lines(new)
    let script = diff_script(old_lines, new_lines)
    let mut margin = context
    if margin < 0 {
        margin = 0
    }
    let mut out = str_concat(str_concat("--- ", diff_clean_name(old_name)), "\n")
    out = str_concat(out, str_concat(str_concat("+++ ", diff_clean_name(new_name)), "\n"))
    let mut old_at = 0
    let mut new_at = 0
    let mut i = 0
    while i < script.len() {
        // Find the next change, then walk back over its leading context.
        let mut first = i
        while first < script.len() && str_eq(script[first].op, " ") {
            first = first + 1
        }
        if first == script.len() {
            return out
        }
        let mut begin = i
        if first - margin > i {
            begin = first - margin
        }
        old_at = old_at + begin - i
        new_at = new_at + begin - i
        let mut end = first
        let mut last_change = first
        while end < script.len() && end - last_change <= margin * 2 + 1 {
            if !str_eq(script[end].op, " ") {
                last_change = end
            }
            end = end + 1
        }
        end = last_change + 1
        while end < script.len() && end <= last_change + margin {
            end = end + 1
        }
        let mut body = ""
        let mut old_count = 0
        let mut new_count = 0
        let mut k = begin
        while k < end {
            let line = script[k]
            if !str_eq(line.op, "+") {
                old_count = old_count + 1
            }
            if !str_eq(line.op, "-") {
                new_count = new_count + 1
            }
            body = str_concat(body, diff_render_line(line))
            k = k + 1
        }
        out = str_concat(out, str_concat("@@ -", diff_range_text(old_at, old_count)))
        out = str_concat(out, str_concat(" +", diff_range_text(new_at, new_count)))
        out = str_concat(out, " @@\n")
        out = str_concat(out, body)
        old_at = old_at + old_count
        new_at = new_at + new_count
        i = end
    }
    return out
}

// A line break in a file name could forge patch lines.
fn diff_clean_name(name: str) -> str {
    return str_replace(str_replace(name, "\n", " "), "\r", " ")
}

pub fn diff_stats(old: str, new: str) -> DiffStats {
    let old_lines = diff_lines(old)
    let new_lines = diff_lines(new)
    let script = diff_script(old_lines, new_lines)
    let mut added = 0
    let mut removed = 0
    let mut i = 0
    while i < script.len() {
        let op = script[i].op
        if str_eq(op, "+") {
            added = added + 1
        } else if str_eq(op, "-") {
            removed = removed + 1
        }
        i = i + 1
    }
    return DiffStats { added: added, removed: removed }
}

fn diff_parse_range(text: str) -> res[DiffRange, str] {
    let parts = str_split(text, ",")
    if parts.len() > 2 {
        return Err("bad hunk range")
    }
    let start = json_parse_i64(parts[0])?
    let mut count = 1
    if parts.len() == 2 {
        count = json_parse_i64(parts[1])?
    }
    if start < 0 || count < 0 || (start == 0 && count > 0) {
        return Err("bad hunk range")
    }
    return Ok(DiffRange { start: start, count: count })
}

fn diff_parse_header(line: str) -> res[DiffHunkHeader, str] {
    let parts = str_split(line, " ")
    if parts.len() < 4 {
        return Err("bad hunk header")
    }
    let old_text = parts[1]
    let new_text = parts[2]
    if !str_eq(parts[0], "@@") || !str_eq(parts[3], "@@") {
        return Err("bad hunk header")
    }
    if !str_starts_with(old_text, "-") || !str_starts_with(new_text, "+") {
        return Err("bad hunk header")
    }
    let old_range = diff_parse_range(str_slice(old_text, 1, str_len(old_text)))?
    let new_range = diff_parse_range(str_slice(new_text, 1, str_len(new_text)))?
    return Ok(DiffHunkHeader { old_range: old_range, new_range: new_range })
}

fn diff_error(line: i64, message: str) -> str {
    let head = str_concat(str_concat("patch line ", i64_to_str(line + 1)), ": ")
    return str_concat(head, message)
}

fn diff_text(line: str, no_newline: bool) -> str {
    let body = str_slice(line, 1, str_len(line))
    if no_newline {
        return body
    }
    return str_concat(body, "\n")
}

// Applies a one-file unified diff. Every hunk must match at its stated line,
// so a stale patch is refused instead of landing in the wrong place.
pub fn diff_apply(text: str, patch: str) -> res[str, str] {
    if str_len(patch) == 0 {
        return Ok(text)
    }
    let old = diff_lines(text)
    let lines = str_split(patch, "\n")
    let mut out = ""
    let mut out_lines = 0
    let mut at = 0
    let mut hunks = 0
    let mut i = 0
    if lines.len() > 1 && str_starts_with(lines[0], "--- ") && str_starts_with(lines[1], "+++ ") {
        i = 2
    }
    while i < lines.len() {
        if i == lines.len() - 1 && str_len(lines[i]) == 0 {
            break
        }
        if !str_starts_with(lines[i], "@@ ") {
            return Err(diff_error(i, "expected a hunk header"))
        }
        let mut old_left = 0
        let mut new_left = 0
        let mut begin = 0
        let mut new_begin = 0
        match diff_parse_header(lines[i]) {
            Ok(header) => {
                let from = header.old_range
                let to = header.new_range
                old_left = from.count
                new_left = to.count
                begin = from.start
                new_begin = to.start
                if from.count > 0 { begin = begin - 1 }
                if to.count > 0 { new_begin = new_begin - 1 }
            }
            Err(_) => return Err(diff_error(i, "bad hunk header")),
        }
        if begin < at || begin > old.len() {
            return Err(diff_error(i, "hunk is out of range"))
        }
        while at < begin {
            out = str_concat(out, old[at])
            out_lines = out_lines + 1
            at = at + 1
        }
        if new_begin != out_lines {
            return Err(diff_error(i, "hunk line numbers do not add up"))
        }
        i = i + 1
        while old_left > 0 || new_left > 0 {
            if i >= lines.len() {
                return Err(diff_error(i, "hunk ends early"))
            }
            let line = lines[i]
            let no_newline = i + 1 < lines.len() && str_starts_with(lines[i + 1], "\\ ")
            let op = str_slice(line, 0, 1)
            let body = diff_text(line, no_newline)
            let keeps = str_eq(op, " ")
            if !keeps && !str_eq(op, "-") && !str_eq(op, "+") {
                return Err(diff_error(i, "expected a space, - or +"))
            }
            if !str_eq(op, "+") {
                if old_left == 0 {
                    return Err(diff_error(i, "hunk has too many old lines"))
                }
                if at >= old.len() || !str_eq(old[at], body) {
                    return Err(diff_error(i, "text does not match"))
                }
                at = at + 1
                old_left = old_left - 1
            }
            if !str_eq(op, "-") {
                if new_left == 0 {
                    return Err(diff_error(i, "hunk has too many new lines"))
                }
                if str_len(out) > 0 && !str_ends_with(out, "\n") {
                    return Err(diff_error(i, "line added after a missing final newline"))
                }
                out = str_concat(out, body)
                out_lines = out_lines + 1
                new_left = new_left - 1
            }
            i = i + 1
            if no_newline {
                i = i + 1
            }
        }
        hunks = hunks + 1
    }
    if hunks == 0 {
        return Err("patch has no hunks")
    }
    while at < old.len() {
        if str_len(out) > 0 && !str_ends_with(out, "\n") {
            return Err("patch removes a newline in the middle of the text")
        }
        out = str_concat(out, old[at])
        at = at + 1
    }
    return Ok(out)
}
