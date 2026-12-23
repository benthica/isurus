# `ffi_tls` — Curated TLS FFI Wrapper

Capability-gated Isurus wrapper for TLS using scoped `FFI("tls")`.

## Capabilities

- Primary: `FFI("tls")`
- Secondary: `Net.Https` (mapped from the spec's `Net.Outbound` to Isurus's current `VALID_CAPS` registry)

## Hardening Rules

- Certificate verification is enabled by default (`tls_default_config()` sets `verify_peer: true`, `min_version: 772` / TLS 1.3).
- Linear handle: `TlsSession` is a `linear struct` and must be closed via `tls_close`.
- Secret typing: key material parameters use `secret[bytes[32]]` at the wrapper boundary.

## Policy Example

```toml
[policy]
allow = ["FFI(\"tls\")", "Net.Https"]
allow_ffi = ["tls"]
```
