mod html_safe

// Zero-capability (`allow = []`) typed HTML escaping & safe template builder.
// Enforces XSS safety at compile time: `untrusted[str]` cannot be passed
// directly to `html_tag` or `html_render_safe` (rejected by `E223_UNTRUSTED_SINK`),
// and must be sanitized through `html_escape_untrusted` first.
fn escape_char(ch: str) -> str {
    if str_eq(ch, "&") {
        return "&amp;"
    }
    if str_eq(ch, "<") {
        return "&lt;"
    }
    if str_eq(ch, ">") {
        return "&gt;"
    }
    if str_eq(ch, "\"") {
        return "&quot;"
    }
    if str_eq(ch, "'") {
        return "&#39;"
    }
    return ch
}

pub fn html_escape(raw: str) -> str
    post (r) => !str_contains(r, "<") && !str_contains(r, ">")
{
    let n = str_len(raw)
    let mut out = ""
    let mut i: i64 = 0
    while i < n {
        let ch = str_slice(raw, i, i + 1)
        out = str_concat(out, escape_char(ch))
        i = i + 1
    }
    return out
}

pub fn html_escape_untrusted(raw: untrusted[str]) -> str
    post (r) => !str_contains(r, "<") && !str_contains(r, ">")
{
    let validated = trust(raw)
    return html_escape(validated)
}

pub fn html_tag(tag: str, attrs: str, body: str) -> str {
    let mut open = str_concat("<", tag)
    if str_len(attrs) > 0 {
        open = str_concat(open, " ")
        open = str_concat(open, attrs)
    }
    open = str_concat(open, ">")
    let close = str_concat("</", str_concat(tag, ">"))
    return str_concat(open, str_concat(body, close))
}

pub fn html_render_safe(title: str, body: str) -> str {
    let safe_title = html_escape(title)
    let head = html_tag("head", "", html_tag("title", "", safe_title))
    let body_el = html_tag("body", "", body)
    let doc = html_tag("html", "", str_concat(head, body_el))
    return str_concat("<!DOCTYPE html>", doc)
}

pub fn test_html_escape_basic() -> bool {
    let input = "<script>alert(\"xss\" & '1')</script>"
    let escaped = html_escape(input)
    let expected = "&lt;script&gt;alert(&quot;xss&quot; &amp; &#39;1&#39;)&lt;/script&gt;"
    return str_eq(escaped, expected)
}

pub fn test_html_escape_untrusted_xss() -> bool {
    let user_input: untrusted[str] = untrusted("<img src=x onerror='alert(1)'>")
    let safe = html_escape_untrusted(user_input)
    return !str_contains(safe, "<") && !str_contains(safe, ">") && str_eq(safe, "&lt;img src=x onerror=&#39;alert(1)&#39;&gt;")
}

pub fn test_html_tag_and_render_safe() -> bool {
    let u: untrusted[str] = untrusted("<b>Bob</b>")
    let safe_name = html_escape_untrusted(u)
    let p = html_tag("p", "class=\"greeting\"", str_concat("Hello, ", safe_name))
    let page = html_render_safe("Home & <News>", p)
    return str_contains(page, "<!DOCTYPE html>") && str_contains(page, "<title>Home &amp; &lt;News&gt;</title>") && str_contains(page, "<p class=\"greeting\">Hello, &lt;b&gt;Bob&lt;/b&gt;</p>")
}
