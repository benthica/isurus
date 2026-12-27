# mime_sniff

Zero-capability (`allow = []`) safe upload MIME allowlist, `X-Content-Type-Options: nosniff` policy validator, and `Content-Disposition` filename sanitizer for Isurus.

## Types

- `MimeLookupResult { ok: bool, mime: str, error: str }`
- `MimeCheckResult { ok: bool, mime: str, error: str }`
- `DispositionResult { ok: bool, filename: str, header_value: str, error: str }`
- `NosniffResult { ok: bool, value: str, error: str }`

## API

- MIME allowlist & active-content denial:
  - `lookup_mime_by_ext(ext) -> MimeLookupResult` (case-insensitive lookup with or without leading `.`; explicitly denies active content extensions such as `.html`, `.htm`, `.xhtml`, `.svg`, `.js`, `.xml`)
  - `lookup_mime_for_filename(filename) -> MimeLookupResult` (strips path prefixes, extracts final extension, rejects CRLF/control chars)
  - `is_dangerous_mime(mime) -> bool` (checks normalized base MIME against dangerous active content types including `text/html`, `application/xhtml+xml`, `image/svg+xml`, `application/javascript`, `text/javascript`)
  - `validate_upload_mime(mime) -> MimeCheckResult` (rejects CRLF, control chars, invalid syntax, dangerous active types, and non-allowlisted types)
  - `is_safe_upload(filename, declared_mime) -> MimeCheckResult` (validates both extension and declared MIME type and enforces an exact match)
- `Content-Disposition` filename sanitization:
  - `sanitize_filename(raw) -> str` (strips path prefixes, `/`, `\`, `..`, quotes, semicolons, control chars, CRLF, and non-allowlisted chars; trims edge spaces/dots; caps length at 128 chars)
  - `content_disposition_attachment(raw_filename) -> DispositionResult` (builds `attachment; filename="..."` or fails closed with `empty_filename` / `no_safe_chars`)
- `X-Content-Type-Options: nosniff`:
  - `nosniff_header_value() -> str` (returns `"nosniff"`)
  - `check_nosniff(header_value) -> NosniffResult` (case-insensitive validation rejecting missing, invalid, control-char, or CRLF values)
  - `is_nosniff_valid(header_value) -> bool`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
