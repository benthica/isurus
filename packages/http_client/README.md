# `http_client`

Pure, zero-capability HTTP/1.1 request builder and response parser for Isurus backends calling external webhooks, microservices, and auth providers.

## Capabilities

`[policy] allow = []` — no network, filesystem, or runtime capabilities are required. Combine the generated wire bytes with your own socket/TLS transport layer.

## API

### Types

- `pub struct HttpClientResponse { status_code: i64, body: str, raw: str }`

### Functions

- `has_crlf(s: str) -> bool`  
  Returns `true` if `s` contains `\r` or `\n`.

- `build_get_request(host: str, path: str, bearer_token: str) -> res[str, str]`  
  Builds an HTTP/1.1 `GET` request with `Host` and `Connection: close`.  
  - Empty `path` defaults to `"/"`.  
  - Non-empty `bearer_token` adds `Authorization: Bearer <token>`.  
  - Returns `Err(...)` if `host` is empty or if `host`, `path`, or `bearer_token` contains CR/LF.

- `build_post_json_request(host: str, path: str, json_body: str, bearer_token: str) -> res[str, str]`  
  Builds an HTTP/1.1 `POST` request with `Host`, optional `Authorization: Bearer <token>`, `Content-Type: application/json`, exact byte `Content-Length`, and `Connection: close`.  
  - Returns `Err(...)` if `host` is empty or if `host`, `path`, or `bearer_token` contains CR/LF.  
  - Newlines inside `json_body` are allowed and counted in `Content-Length`.

- `parse_status_code(raw_resp: str) -> opt[i64]`  
  Parses a 3-digit ASCII status code from an `HTTP/1.1` or `HTTP/1.0` status line, returning `None` for malformed responses.

- `parse_response_body(raw_resp: str) -> str`  
  Extracts everything after the first `\r\n\r\n` separator (preserving any `\r\n\r\n` sequences inside the body), or `""` if no separator is present.

- `parse_response(raw_resp: str) -> opt[HttpClientResponse]`  
  Parses status code and body into `HttpClientResponse`, returning `None` if the status line is invalid.

- `parse_response_header(raw_resp: str, header_name: str) -> opt[str]`  
  Performs an ASCII case-insensitive lookup in the response header section only (before `\r\n\r\n`) and returns the trimmed value of the first matching header, or `None`.

## CRLF-Injection Safety

HTTP/1.1 headers are delimited by `\r\n`. Any untrusted `\r` or `\n` inside the request target (`path`), `Host` header, or `Authorization` token can inject arbitrary headers or split the request stream (HTTP request smuggling). Both `build_get_request` and `build_post_json_request` validate `host`, `path`, and `bearer_token` with `has_crlf` before constructing any output.
