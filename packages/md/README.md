# `md`: Markdown reading and safe HTML

Finds headings, sections, code blocks and front matter in Markdown, and renders Markdown from untrusted sources to HTML.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

## Example

```isurus
print(md_to_html("Hello **you** <script>x</script>"))
```

This prints `<p>Hello <strong>you</strong> &lt;script&gt;x&lt;/script&gt;</p>`.

## API

| Function | Behavior |
| --- | --- |
| `md_front_matter(source) -> MdFrontMatter` | Splits the `---` block from the body. Use the [`yaml`](../yaml/README.md) package to read it. |
| `md_headings(source) -> vec[MdHeading]` | Lists headings with level, text and line. |
| `md_section(source, title) -> opt[str]` | Returns the text under a heading. |
| `md_code_blocks(source) -> vec[MdCodeBlock]` | Lists fenced code blocks with language, code and line. |
| `md_to_html(source) -> str` | Renders HTML. |
| `md_url_allowed(url) -> bool` | True for `http`, `https`, `mailto` and relative links. |
| `md_escape_html(text) -> str` | Escapes text for HTML. |

## How `md_to_html` stays safe

- Raw HTML is shown as text.
- A link with another scheme, such as `javascript:`, stays plain text.
- An image becomes a link. A browser loads images by itself, so an image address can leak data.

## Limits

- It renders the common part of CommonMark: headings, paragraphs, lists, quotes, code, rules, links, `*em*` and `**strong**`. Reference links, tables, entities, autolinks and hard line breaks are not supported.
- Link text is not parsed for emphasis.
- A paragraph longer than 8 KiB is escaped, but its inline markup is not parsed.
- `md_headings` and `md_code_blocks` skip content inside lists and quotes.
