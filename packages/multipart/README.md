# multipart

Zero-capability (`allow = []`) `multipart/form-data` (RFC 7578 / RFC 2046) upload parser for Isurus.

## Types

- `MultipartLimits { max_body_bytes, max_parts, max_header_bytes, max_part_bytes, max_name_bytes, max_filename_bytes: i64 }`
- `UploadPart { name: str, filename: str, content_type: str, data: str }`
- `MultipartParseResult { ok: bool, parts: vec[UploadPart], error: str }`

## API

- `multipart_default_limits() -> MultipartLimits`
- `is_valid_boundary(boundary) -> bool` (RFC 2046 boundary syntax, 1..=70 chars, no trailing space)
- `multipart_boundary(content_type) -> opt[str]` extracts a boundary from a `Content-Type` header (quoted or token form)
- `multipart_parse(body, boundary, limits) -> MultipartParseResult` parses preamble, parts, and epilogue

## Behavior

- Tolerates preamble and epilogue; requires strict CRLF delimiters.
- Parses `Content-Disposition: form-data` parameters with quoted-string escapes, plus optional `filename` and part `Content-Type`.
- Rejects malformed headers, missing closing boundary, control characters, duplicate `Content-Disposition` headers, and path separators / traversal in filenames.
- Enforces body, part-count, header, part-body, field-name, and filename limits.
- Body data that looks like a boundary but is not a real delimiter line is preserved.

## Limitation

Isurus `str` is NUL-terminated, so part bodies are text (UTF-8, or base64-encoded binary) and cannot contain literal NUL bytes.

## Capabilities

None (`allow = []`). Pure RFC 7578/2046 multipart parser.
