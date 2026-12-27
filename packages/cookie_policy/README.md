# cookie_policy

Zero-capability (`allow = []`) pure `Set-Cookie` builder and `Cookie` request header parser for Isurus.

## Types

- `Header { name: str, value: str }`
- `BuildResult { ok: bool, value: str, err: str }`
- `CookiePair { name: str, value: str }`
- `SetCookieOptions { name: str, value: str, path: str, domain: str, max_age: opt[i64], secure: bool, http_only: bool, same_site: str }`

## API

- Injection & attribute validation:
  - `has_crlf(s) -> bool`
  - `has_injection(s) -> bool` (CR, LF, or `;`)
  - `is_valid_cookie_name(name) -> bool` (non-empty RFC 6265 token)
  - `is_valid_cookie_value(val) -> bool` (allows empty string; rejects CR/LF, `;`, `,`, `"`, `\`, space, tab)
  - `is_valid_path(path) -> bool` (empty or starts with `/`, free of CR/LF and `;`)
  - `is_valid_domain(domain) -> bool` (empty or `[A-Za-z0-9.-]`, no leading/trailing `-`, not `.` or `..`)
  - `is_valid_same_site(same_site) -> bool` (`""`, `"Strict"`, `"Lax"`, or `"None"`)
- Constructors:
  - `cookie_options_new(name, value, path, domain, max_age, secure, http_only, same_site) -> SetCookieOptions`
  - `session_cookie_options(name, value) -> SetCookieOptions` (`Path=/`, `HttpOnly`, `Secure`, `SameSite=Strict`)
  - `host_session_cookie_options(name, value) -> SetCookieOptions` (ensures `__Host-` prefix, `Path=/`, no `Domain`, `HttpOnly`, `Secure`, `SameSite=Strict`)
  - `delete_cookie_options(name, path, domain, secure, http_only, same_site) -> SetCookieOptions` (`value=""`, `Max-Age=0`)
- `Set-Cookie` builder:
  - `build_set_cookie_value(opts) -> BuildResult`
    - Enforces `Secure` when `SameSite=None` (`samesite_none_requires_secure`)
    - Enforces `Secure` for `__Secure-` prefix (`secure_prefix_requires_secure`)
    - Enforces `__Host-` prefix rules: `Secure` (`host_prefix_requires_secure`), `Path=/` (`host_prefix_requires_root_path`), no `Domain` (`host_prefix_forbids_domain`)
    - Rejects negative `Max-Age` (`invalid_max_age`)
    - Rejects CRLF/semicolon/invalid characters in name, value, path, and domain
  - `set_cookie_header(opts) -> opt[Header]` (`Set-Cookie`)
  - `format_header_line(h) -> str`
- `Cookie` header parser & lookup:
  - `parse_cookie_header(header_value) -> vec[CookiePair]` (fails closed on CR/LF; skips malformed segments and invalid names; preserves `=` inside values)
  - `get_cookie_from_pairs(pairs, name) -> opt[str]`
  - `get_cookie(header_value, name) -> opt[str]`
  - `has_cookie(header_value, name) -> bool`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

Pure package (`allow = []`, zero runtime capabilities required). All public functions are deterministic and perform no filesystem, network, process, or FFI I/O.
