mod test_html_safe
import lib

pub fn test_html_escape_and_tag() -> bool {
    let escaped = html_escape("<script>alert(1)</script>")
    if str_contains(escaped, "<script>") { return false }
    if !str_contains(escaped, "&lt;script&gt;") { return false }
    let el = html_tag("p", "", "hello")
    return str_contains(el, "hello")
}
