# cors_policy

Zero-capability (`allow = []`) strict CORS policy and preflight (`OPTIONS`) validator for Isurus.

## Types

- `CorsPolicy { allowed_origins: str, allowed_methods: str, allowed_headers: str, allow_credentials: bool, max_age_secs: i64 }`
- `CorsDecision { allowed: bool, status: i64, allow_origin: str, allow_credentials: bool, allow_methods: str, allow_headers: str, vary: str, max_age_secs: i64, reason: str }`

## API

- Policy construction & checks:
  - `cors_policy_new(allowed_origins, allowed_methods, allowed_headers, allow_credentials, max_age_secs)`
  - `is_policy_valid(policy)` (fails closed on CRLF in any field or `*` in `allowed_origins` when `allow_credentials == true`)
  - `policy_has_wildcard_origin(policy)`
- Input validation:
  - `is_safe_token(s)` (non-empty, rejects CR, LF, space, tab)
  - `is_valid_origin(origin)` (requires `http://` or `https://`, rejects `*`, CR/LF/whitespace, and trailing `/`)
- Matching:
  - `match_allowed_origin(policy, origin) -> str`
  - `origin_allowed(policy, origin) -> bool`
  - `method_allowed(policy, method) -> bool` (exact case-sensitive match)
  - `header_allowed(policy, header) -> bool` (ASCII case-insensitive match)
  - `all_request_headers_allowed(policy, req_headers) -> bool`
- Decisions & formatting:
  - `validate_preflight(policy, origin, req_method, req_headers) -> CorsDecision` (`204` Allow / `403` Deny)
  - `validate_request(policy, origin, method) -> CorsDecision` (`200` Allow / `403` Deny)
  - `format_response_headers(decision) -> str` (always emits `Vary: Origin`; omits all `Access-Control-Allow-*` headers on deny)
  - `format_preflight_response(decision) -> str` (formats `HTTP/1.1 204 No Content` or `HTTP/1.1 403 Forbidden`)

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

Pure package (`allow = []`, zero runtime capabilities required). All public functions are deterministic and perform no filesystem, network, process, or FFI I/O.
