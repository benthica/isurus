# url_ssrf_guard

Zero-capability (`allow = []`) outbound HTTP URL SSRF safety validator for Isurus.

## Types

- `SsrfPolicy { max_length: i64, allow_http: bool, allow_https: bool, allowed_ports: vec[i64] }`
- `UrlCheckResult { ok: bool, scheme: str, host: str, port: i64, error: str }`

## API

- Policies:
  - `ssrf_policy_default() -> SsrfPolicy` (`max_length: 2048`, `http`/`https`, ports `[80, 443]`)
  - `ssrf_policy_https_only() -> SsrfPolicy` (`max_length: 2048`, `https` only, port `[443]`)
  - `ssrf_policy_new(max_length, allow_http, allow_https, allowed_ports) -> SsrfPolicy` (clamps negative `max_length` to `0`)
- Validation:
  - `validate_outbound_url(raw) -> UrlCheckResult`
  - `validate_outbound_url_with_policy(raw, policy) -> UrlCheckResult`
  - `is_safe_outbound_url(raw) -> bool`
- Helpers:
  - `is_blocked_host(host) -> bool` (`localhost`, `.localhost`, `.local`, `.internal`, `metadata.google.internal`, `metadata.goog`, `metadata`)
  - `is_blocked_ipv4(host) -> bool` (`0.*`, `10.*`, `127.*`, `169.254.*`, `172.16-31.*`, `192.168.*`)
  - `is_obfuscated_ipv4(host) -> bool` (decimal integer, `0x` hex, leading-zero octal, 2/3-part shorthand, out-of-range numeric octets)
  - `is_port_allowed(port, allowed_ports) -> bool`

## Security Checks

- Enforces length cap and rejects empty URLs.
- Rejects literal CR/LF, non-printable/control bytes, and percent-encoded `%0D`, `%0A`, `%00`.
- Allowlists `http` and `https` schemes only (rejects `file`, `gopher`, `ftp`, `javascript`, `data`, etc.).
- Rejects backslashes (`\`) and userinfo (`@`, `%40`) in authority.
- Rejects blocked hostnames (case-insensitive, trailing dots stripped).
- Rejects obfuscated IPv4 literals (decimal, hex, octal, shorthand) and private/loopback/link-local/unspecified IPv4 ranges.
- Rejects loopback, unspecified, link-local, unique-local, and IPv4-mapped IPv6 literals.
- Enforces port allowlist (default `[80, 443]`).

## Notes

- Pure syntactic/static validation matching zero-capability Isurus (`uses []`). Callers should additionally validate DNS-resolved IPs at connect time to defend against DNS rebinding.

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

Pure package (`allow = []`, zero runtime capabilities required). All public functions are deterministic and perform no filesystem, network, process, or FFI I/O.
