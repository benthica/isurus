# http_problem

Zero-capability (`allow = []`) pure RFC 9457 (`application/problem+json`) structured error builder, status helpers, and safe JSON serializer for Isurus.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in this package are **pure** (`uses []`) and require zero capabilities.

## Types & Constants

- `content_type_problem_json() -> str` — returns `"application/problem+json"`
- `default_type_uri() -> str` — returns `"about:blank"`
- `ProblemDetails { type_uri: str, title: str, status: i64, detail: str, instance: str }`

## API

- Constructors & builders:
  - `problem_new(type_uri, title, status, detail, instance)` (defaults empty `type_uri` to `"about:blank"`, empty `title` to `status_title(status)`)
  - `problem_simple(status, title, detail)`
  - `with_type_uri(p, type_uri)`, `with_detail(p, detail)`, `with_instance(p, instance)`
- Status helpers:
  - `bad_request(detail)` (`400`)
  - `unauthorized(detail)` (`401`)
  - `forbidden(detail)` (`403`)
  - `not_found(detail)` (`404`)
  - `conflict(detail)` (`409`)
  - `unprocessable_entity(detail)` (`422`)
  - `too_many_requests(detail)` (`429`)
  - `internal_server_error(detail)` (`500`)
  - `service_unavailable(detail)` (`503`)
  - `status_title(status)`, `is_client_error(status)`, `is_server_error(status)`
- Escaping & serialization:
  - `escape_json(s)` (wraps runtime `json_escape` for quotes, backslashes, CR/LF, tab, backspace, form feed, and `0x00..0x1F` control chars as `\u00XX`)
  - `json_quote(s)`
  - `to_json(p)` (emits `type`, `title`, `status`, plus `detail` and `instance` when non-empty)
  - `to_http_response(p)` (formats an `HTTP/1.1` response with `Content-Type: application/problem+json` and `Content-Length`)

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```
