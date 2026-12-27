# sse

Zero-capability (`allow = []`) Server-Sent Events (`text/event-stream`) formatter and parser for Isurus.

## Types

- `SseEvent { event: str, data: str, id: str, retry_ms: i64 }`
- `SseLimits { max_bytes, max_events, max_line_bytes, max_data_bytes, max_id_bytes, max_event_bytes: i64 }`
- `SseFormatResult { ok: bool, text: str, error: str }`
- `SseParseResult { ok: bool, events: vec[SseEvent], last_event_id: str, error: str }`

## API

- `sse_default_limits() -> SseLimits`
- `sse_event(event, data, id, retry_ms) -> SseEvent`
- `sse_content_type() -> str` (`"text/event-stream"`)
- `sse_response_headers() -> str` (SSE content type plus no-cache/no-buffer headers)
- `sse_heartbeat() -> str` comment heartbeat line (`: keep-alive`) with trailing blank line
- `sse_format_comment(text) -> SseFormatResult` formats a comment line, rejecting CR/LF
- `sse_format_event(e) -> SseFormatResult` formats an event (`event:`, multi-line `data:`, optional `id:`/`retry:`), rejecting CR/LF/NUL in header-like fields and invalid retry values
- `sse_parse_stream(raw, limits) -> SseParseResult` parses a stream with CRLF/LF/CR normalization, multi-line data joining, comment lines, `Last-Event-ID` persistence, and size/count limits
- `parse_last_event_id(raw) -> opt[str]` extracts the last persisted event ID

## Notes

- Isurus `str` is NUL-terminated; literal NUL bytes cannot appear in source or parsed text.
- Limits bound input size, line length, event count, accumulated data size, and ID/event field lengths.
- Marker strings in data that are not at line start do not start fields.

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
