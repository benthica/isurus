# zero_trust_edge_kit

Zero-capability (`[policy] allow = []`) integration example composing Wave H packages (`http_forwarded`, `circuit_breaker`, `csrf_policy`, `tenant_isolation`, `mime_sniff`, `structured_log`) plus `http_problem`.

## Pipeline

`evaluate_edge_request(cfg, breaker_snap, req)` executes a pure (`uses []`) zero-trust edge request gate:

1. **Client IP extraction (`http_forwarded`)**: resolves the client IP using `trusted_proxy_hops` from RFC 7239 `Forwarded` (preferred when configured and present) or `X-Forwarded-For` (`extract_forwarded_client` / `extract_xff_client`). Missing or invalid headers fail closed with `400 Bad Request` (`application/problem+json`).
2. **Circuit breaker gate (`circuit_breaker`)**: checks `breaker_allow` against the current snapshot and `now_ms`. Open breakers or exhausted half-open probes fail closed with `503 Service Unavailable`.
3. **CSRF validation (`csrf_policy`)**: checks `validate_csrf_request` (safe method bypass, `Sec-Fetch-Site`, exact `Origin` / `Referer` fallback, constant-time double-submit token). Failures return `403 Forbidden`.
4. **Tenant isolation (`tenant_isolation`)**: enforces `authorize_tenant_access` (tenant ID format, actor/resource tenant match, role/scope checks, optional audited break-glass). Failures return `403 Forbidden`.
5. **Upload MIME & filename validation (`mime_sniff`)**: when `upload_filename` or `upload_mime` is present, validates `Content-Disposition: attachment; filename="..."` and `is_safe_upload`, returning `400 Bad Request` for malformed/CRLF inputs or `415 Unsupported Media Type` for denied active content, non-allowlisted types, unknown extensions, or extension/MIME mismatches. Always sets `X-Content-Type-Options: nosniff`.
6. **Redacted audit log (`structured_log`)**: emits a JSON audit log via `log_add_str_with_config` and `emit_log`, automatically redacting sensitive keys (`authorization`, `token`, etc.) to `[REDACTED]`.
7. **RFC 9457 errors (`http_problem`)**: serializes all rejections as `application/problem+json` (`problem_json` and `http_response`).

## Public Namespace Collisions Found

Across the 7 imported packages, the following flat-namespace symbol collisions exist:

- **Public (`pub fn`)**:
  - `escape_json`: `structured_log` (L283) vs `http_problem` (L29)
  - `has_control_chars`: `structured_log` (L205) vs `http_forwarded` (L177)
  - `has_crlf`: `structured_log` (L180), `http_forwarded` (L171), `tenant_isolation` (L134) (private in `csrf_policy` L68, `mime_sniff` L41)
  - `json_quote`: `http_problem` (L36, pub) vs `structured_log` (L289, priv)
  - `to_lower_ascii`: `structured_log` (L123, pub) vs `http_forwarded` (L245, priv), `mime_sniff` (L183, priv)
- **Private (`fn`)**:
  - `ascii_char_lower`: `csrf_policy` (L90), `structured_log` (L90)
  - `is_ascii_digit`: `csrf_policy` (L155), `tenant_isolation` (L153)
  - `is_valid_host_char`: `csrf_policy` (L308), `http_forwarded` (L620)
  - `is_valid_port`: `csrf_policy` (L288), `http_forwarded` (L301)
  - `trim_ows`: `http_forwarded` (L198), `mime_sniff` (L212)

`zero_trust_edge_kit` does not call any of the colliding helper functions directly.

## Verification

Run from a scratch mirror linking `packages -> /tmp/isurus_320/packages`:

```sh
/tmp/isurus_320/target/release/isurus lock
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```
