# pagination

Zero-capability (`allow = []`) pure cursor and offset pagination helpers with an RFC 8288 `Link` header builder for Isurus.

## Safety Guarantees

- **Zero capabilities**: manifest declares `[policy] allow = []` and every function has `uses []`.
- **Overflow-safe math**: `compute_offset` guards `(page - 1) * limit` against `i64` overflow, and `total_pages` uses `((total_items - 1) / limit) + 1`.
- **Strict limit clamping**: `clamp_limit` enforces `min_limit..=max_limit` (normalizing `min_limit >= 1` and `max_limit >= min_limit`).
- **Cursor token validation**: `validate_cursor` rejects empty tokens, CRLF characters, oversized tokens (`> max_len`), and any non-URL-safe ASCII characters (allows only `A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `~`, `=`).
- **Header injection guards**: `is_safe_base_url` rejects empty URLs, CRLF, `<`, `>`, `"`, `,`, `;`, spaces, and tabs before emitting RFC 8288 `Link` headers.

## API

- **Limits & Offsets** (`OffsetResult`):
  - `clamp_limit(limit, min_limit, max_limit) -> i64`
  - `compute_offset(page, limit, min_limit, max_limit) -> OffsetResult`
  - `total_pages(total_items, limit) -> i64`
- **Cursors** (`CursorResult`):
  - `default_max_cursor_len() -> i64`
  - `validate_cursor(cursor, max_len) -> CursorResult`
  - `is_valid_cursor(cursor, max_len) -> bool`
- **Metadata** (`PageMeta`):
  - `build_page_meta(page, limit, min_limit, max_limit, total_items) -> PageMeta`
- **RFC 8288 Link Headers** (`LinkBuildResult`):
  - `has_crlf(s) -> bool`
  - `is_safe_base_url(url) -> bool`
  - `build_page_url(base_url, page, limit) -> str`
  - `build_cursor_url(base_url, cursor, limit) -> str`
  - `build_link_header_value(base_url, meta) -> LinkBuildResult`
  - `format_link_header(base_url, meta) -> LinkBuildResult`
  - `build_cursor_link_header_value(base_url, prev_cursor, next_cursor, limit, max_cursor_len) -> LinkBuildResult`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
