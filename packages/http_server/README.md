# http_server

Types and pure helpers for the `httpd_*` built-ins: `Request`, `Response`,
`ServerConfig`, replies and routing. The compiler embeds `lib.isr`, so
`import http_server` needs no manifest entry.

See "Concurrent HTTP server" in `SPEC.md` and `examples/v34_http_json_api.isr`.

## API

See package source (`lib.isr` / `src/lib.isr`) for exported functions and types.

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
