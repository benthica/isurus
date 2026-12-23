# v32_rest_api — REST JSON API Starter

A minimal, least-privilege HTTP/1.1 JSON API starter using Isurus's built-in
socket, HTTP parsing, route matching, and JSON escaping primitives.

## Design

- **`#[no_heap]` pure scalar helpers** (`is_valid_port`, `is_error_status`,
  `status_for_route`) with `pre`/`post` contracts verified by `isurus prove`.
  Note: Isurus treats `str` as heap/RC-allocated, so string and JSON builders
  remain capability-pure functions without `#[no_heap]`.
- **Least-privilege capabilities**:
  - `serve_once` declares `uses [Net.Listen]` only.
  - `main` is the only function holding `uses [IO]`.
  - All routing, path validation, and JSON/HTTP formatting functions are pure.
- **JSON & safety helpers**:
  - `json_ok`, `json_item`, and `json_error` escape dynamic strings with
    `json_escape`.
  - `is_unsafe_path` rejects non-root paths, `..`, backslashes, and encoded
    traversal sequences (`%2e`, `%2f`, `%5c`, `%00`) with `400 Bad Request`
    (complementing `http_route_match`'s built-in traversal guard).
  - Non-`GET` requests on known routes return `405 Method Not Allowed`; unknown
    routes return `404 Not Found`.

## Routes

| Method | Path | Status | Response |
| --- | --- | --- | --- |
| `GET` | `/health` | `200` | `{"status":"ok","service":"isurus-rest-api","message":"healthy"}` |
| `GET` | `/api/v1/info` | `200` | `{"status":"ok","service":"isurus-rest-api","message":"v32 starter"}` |
| `GET` | `/api/v1/items/:id` | `200` | `{"status":"ok","id":"<escaped>"}` |
| Any | unsafe / traversal path | `400` | `{"status":"error","code":400,"error":"invalid or unsafe path"}` |
| Non-`GET` | known route | `405` | `{"status":"error","code":405,"error":"method not allowed"}` |
| Any | unknown route | `404` | `{"status":"error","code":404,"error":"route not found"}` |

## Commands

```sh
ISURUS=/tmp/v31_base/isurus/target/release/isurus
SRC=examples/v32_rest_api.isr

# Type, capability, and #[no_heap] check
"$ISURUS" check --no-manifest "$SRC"

# Formal contract verification (SMT)
"$ISURUS" prove --no-manifest "$SRC"

# Capability & safety audit
"$ISURUS" audit --no-manifest "$SRC"

# Build & run (executes route self-checks + ephemeral loopback bind test)
"$ISURUS" build --no-manifest --no-cache "$SRC" -o /tmp/v32_rest_api
/tmp/v32_rest_api

# Optional: inspect or strictly compile the emitted C99 code
"$ISURUS" emit-c "$SRC" > /tmp/v32_rest_api.c
cc -std=c99 -O2 -Wall -Wextra -Werror /tmp/v32_rest_api.c -o /tmp/v32_rest_api_c99
```

To accept a real HTTP request, call `serve_once(18089, 5000)` from a wrapper
`main` (or loop around it) and hit `http://127.0.0.1:18089/health` with `curl`.

## TLS / Production Deployment Note

`serve_once` speaks plain HTTP/1.1 bound to loopback (`127.0.0.1`). In
production, terminate TLS in front of it with a reverse proxy (such as Caddy,
nginx, or Envoy) forwarding to `127.0.0.1:<port>`. Do not expose the loopback
listener directly to the public internet.
