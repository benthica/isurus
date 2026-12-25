mod test_md

import lib

pub fn test_front_matter() {
    let doc = md_front_matter("---\ntitle: a\n---\n# T\n")
    assert(doc.found)
    assert_str_eq(doc.yaml, "title: a")
    assert_str_eq(doc.body, "# T\n")
    let plain = md_front_matter("# T\n---\n")
    assert(!plain.found)
    assert_str_eq(plain.body, "# T\n---\n")
}

pub fn test_headings() {
    let found = md_headings("---\n# no: 1\n---\n# One #\ntext\n```\n# not a heading\n```\n#nope\n\nTwo\n---\n### Three\n")
    assert_eq(found.len(), 3)
    let one = found[0]
    let two = found[1]
    let three = found[2]
    assert_str_eq(one.text, "One")
    assert_eq(one.level, 1)
    assert_eq(one.line, 4)
    assert_str_eq(two.text, "Two")
    assert_eq(two.level, 2)
    assert_eq(two.line, 11)
    assert_eq(three.level, 3)
}

pub fn test_section() {
    let source = "# A\nintro\n## B\none\n### C\ntwo\n## D\nthree\n\nE\n===\nfour\n"
    match md_section(source, "B") {
        Some(text) => assert_str_eq(text, "one\n### C\ntwo"),
        None => assert(false),
    }
    match md_section(source, "E") {
        Some(text) => assert_str_eq(text, "four"),
        None => assert(false),
    }
    match md_section(source, "missing") {
        Some(_) => assert(false),
        None => {}
    }
}

pub fn test_code_blocks() {
    let found = md_code_blocks("a\n```isr run\nfn f\n\n  x\n```\n~~~\n```\n~~~\n")
    assert_eq(found.len(), 2)
    let first = found[0]
    let second = found[1]
    assert_str_eq(first.lang, "isr")
    assert_str_eq(first.code, "fn f\n\n  x\n")
    assert_eq(first.line, 2)
    assert_str_eq(second.lang, "")
    assert_str_eq(second.code, "```\n")
}

pub fn test_html_blocks() {
    assert_str_eq(
        md_to_html("# T\n\np *a* **b** `c<d`\n\n- x\n- y\n  1. z\n\n> q\n\n---\n"),
        "<h1>T</h1>\n<p>p <em>a</em> <strong>b</strong> <code>c&lt;d</code></p>\n<ul>\n<li>x</li>\n<li>y\n<ol>\n<li>z</li>\n</ol></li>\n</ul>\n<blockquote>\n<p>q</p>\n</blockquote>\n<hr />\n",
    )
    assert_str_eq(
        md_to_html("```js\n<b>\n```\n"),
        "<pre><code class=\"language-js\">&lt;b&gt;\n</code></pre>\n",
    )
}

pub fn test_raw_html_is_shown_as_text() {
    assert_str_eq(md_to_html("<script>x</script>"), "<p>&lt;script&gt;x&lt;/script&gt;</p>\n")
    assert(!str_contains(md_to_html("```\"><img>\nx\n```"), "<img"))
}

pub fn test_links() {
    assert_str_eq(
        md_to_html("[a](https://h/p?x=1&y=\"2\")"),
        "<p>[a](https://h/p?x=1&amp;y=&quot;2&quot;)</p>\n",
    )
    assert_str_eq(
        md_to_html("[a](https://h/?x=1&y=2)"),
        "<p><a href=\"https://h/?x=1&amp;y=2\" rel=\"nofollow noopener noreferrer\">a</a></p>\n",
    )
    assert(!str_contains(md_to_html("[a](javascript:alert(1))"), "<a"))
    assert(md_url_allowed("docs/a.md#b:c"))
    assert(md_url_allowed("HTTPS://h"))
    assert(!md_url_allowed("JavaScript:x"))
    assert(!md_url_allowed("java\tscript:x"))
    assert(!md_url_allowed("data:text/html,x"))
}

pub fn test_images_do_not_load() {
    let html = md_to_html("![chart](https://h/leak?d=1)")
    assert(!str_contains(html, "<img"))
    assert(str_contains(html, ">chart</a>"))
}

pub fn test_deep_nesting_is_bounded() {
    let mut quotes = ""
    let mut i = 0
    while i < 2000 {
        quotes = str_concat(quotes, "> ")
        i = i + 1
    }
    assert(str_contains(md_to_html(str_concat(quotes, "x")), "&gt;"))
}
