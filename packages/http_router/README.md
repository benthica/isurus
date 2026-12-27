# `http_router`

Minimal HTTP/1.1 request routing, response formatting, middleware, WebSocket upgrade/echo, and reactor tarpit helpers for Isurus packages.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = ["Deception.Tarpit"]
```

All parsing, routing, response formatting, middleware, header, and WebSocket helpers are **pure** and require no capabilities. Only the three reactor tarpit functions (`reactor_tarpit_start`, `reactor_tarpit_step`, `reactor_tarpit_stop`) require `Deception.Tarpit`.

`IO` and `Net.Listen` are intentionally **not** granted to this package.

## API

### Types

- `HttpRequest { method: str, path: str, raw: str }`
- `HttpResponse { status: i64, content_type: str, body: str }`
- `Route { method: str, pattern: str, handler: fn(HttpRequest) -> HttpResponse }`

## Routing & Middleware Usage

```isurus
import lib

let get_user = fn(req: HttpRequest) -> HttpResponse {
    match http_route_param("/users/:id", req.path, "id") {
        Some(id) => { return response_json(200, str_concat("{\"id\":", str_concat(json_quote(id), "}"))) }
        None => { return response_json_error(400, "missing_id", "route parameter id is required") }
    }
}

let routes = [Route { method: "GET", pattern: "/users/:id", handler: get_user }]
let req = parse_request("GET /users/42 HTTP/1.1\r\nHost: localhost\r\n\r\n")
let resp = route_dispatch(routes, req)

let mw = fn(r: HttpRequest, next: fn(HttpRequest) -> HttpResponse) -> HttpResponse {
    return next(r)
}
let wrapped = apply_middleware(mw, get_user, req)
```

`route_dispatch` matches route patterns using `http_route_match`:
- Returns the matched handler's `HttpResponse` when both pattern and HTTP method match.
- Returns `405 Method Not Allowed` when a path matches at least one route pattern but no method matches.
- Returns `404 Not Found` when no route pattern matches.

## Response & Header Helpers

| Function | Description |
| --- | --- |
| `parse_request(raw: str) -> HttpRequest` | Parse HTTP method and path from a raw request string. |
| `response_text(status: i64, body: str) -> HttpResponse` | Construct a `text/plain; charset=utf-8` response. |
| `response_json(status: i64, body: str) -> HttpResponse` | Construct an `application/json` response. |
| `response_json_error(status: i64, code: str, message: str) -> HttpResponse` | Build an escaped JSON error response `{"error":"...","message":"...","status":...}`. |
| `cors_headers(origin: str, methods: str, headers: str) -> str` | Format CRLF-delimited `Access-Control-Allow-*` header lines. |
| `security_headers() -> str` | Format CRLF-delimited baseline security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`). |
| `encode_response(resp: HttpResponse) -> str` | Serialize an `HttpResponse` to an HTTP/1.1 wire string. |
| `encode_response_with_headers(resp: HttpResponse, extra_headers: str) -> str` | Serialize an `HttpResponse` and insert extra header lines before the first `\r\n\r\n` boundary without mutating the body. |

## Middleware Helper

| Function | Description |
| --- | --- |
| `apply_middleware(mw, next, req) -> HttpResponse` | Invoke middleware `mw(req, next)` to compose auth, logging, or error handling around a route handler. |

## WebSocket Helpers

| Function | Description |
| --- | --- |
| `ws_handshake_or_bad_request(raw_req: str) -> str` | Return the `101 Switching Protocols` response for a valid upgrade request, or a `400 Invalid WebSocket Upgrade` response otherwise. |
| `ws_echo_text_frame(frame_hex: str) -> opt[str]` | Decode a WebSocket frame hex string and re-encode it as a text frame. |

## Reactor Tarpit Helpers (`uses [Deception.Tarpit]`)

| Function | Description |
| --- | --- |
| `reactor_tarpit_start(fd, max_duration_ms, drip_interval_ms, max_bytes) -> i64` | Start a tarpit handle for a file descriptor. |
| `reactor_tarpit_step(handle: i64) -> i64` | Advance the tarpit state machine by one tick. |
| `reactor_tarpit_stop(handle: i64) -> unit` | Close and release the tarpit handle. |

## Pure Production Route Matcher & Middleware Policy (`uses []`)

| Function | Description |
| --- | --- |
| `normalize_route_path(path: str) -> str` | Strip query/fragment, ensure leading `/`, collapse trailing `/` (except root). |
| `split_path_segments(path: str) -> vec[str]` | Split a normalized path into non-empty segments. |
| `match_route_pattern(pattern: str, path: str) -> RouteMatch` | Pure matcher supporting static paths, `:param` extraction, and trailing `*wildcard` capture. |
| `route_param_get(params: vec[RouteParam], name: str) -> opt[str]` | Look up an extracted path parameter by name. |
| `build_allow_header(specs: vec[RouteSpec], path: str) -> str` | Compute the deduplicated comma-separated `Allow` header value for a path. |
| `route_match_dispatch(specs: vec[RouteSpec], method: str, path: str) -> RouteDispatchResult` | Dispatch method+path with `200`, `405` (with `Allow` header), or `404`. |
| `format_method_not_allowed_response(allow_header: str) -> str` | Format an `HTTP/1.1 405 Method Not Allowed` response including `Allow`. |
| `is_valid_request_id(req_id: str) -> bool` | Validate request IDs (`1..=128` chars, ASCII `[A-Za-z0-9._:-]`). |
| `sanitize_request_id(candidate: str, fallback: str) -> str` | Return `candidate` if valid, otherwise `fallback` if valid, else `""`. |
| `default_security_header_policy() -> SecurityHeaderPolicy` | Baseline HSTS, `X-Frame-Options: DENY`, `Referrer-Policy`, `nosniff`, and CSP policy. |
| `format_security_response_headers(policy: SecurityHeaderPolicy) -> str` | Format CRLF-delimited security headers, omitting unsafe CR/LF values. |
| `timeout_policy_new(default_ms, min_ms, max_ms) -> TimeoutPolicy` | Construct a normalized timeout budget policy. |
| `clamp_timeout_budget_ms(requested_ms: i64, policy: TimeoutPolicy) -> i64` | Clamp a requested timeout budget into `[min_ms, max_ms]`, using `default_ms` for `<= 0`. |

## Verification

```sh
isurus check --manifest isurus.toml lib.isr
isurus fmt --check lib.isr test_http_router.isr
isurus audit --manifest isurus.toml lib.isr
isurus test --manifest isurus.toml test_http_router.isr
```
