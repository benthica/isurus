# `ffi_tls` — Curated TLS FFI Wrapper

Capability-gated Isurus wrapper for TLS using scoped `FFI("tls")`.

## Runtime Backing

The `extern fn isurus_tls_*` symbols are implemented directly in `runtime/isurus_rt.h`:

- **OpenSSL mode** (`-DISURUS_TLS_ENABLE_OPENSSL` linked with `-lssl -lcrypto`): full TLS 1.3 handshake, peer verification, and encrypted read/write.
- **Default mode**: fails closed (`isurus_tls_connect` returns `0`, mutating calls return `-1`, `isurus_tls_recv` returns `""`).
- **Loopback mock mode** (`-DISURUS_TLS_MOCK_LOOPBACK=1`): deterministic loopback echo testing (remote hosts still fail closed).

See `tests/http2_tls_pool.rs` for C99 unit tests covering fail-closed and loopback mock modes.

## API

- `tls_default_config() -> TlsConfig`: returns TLS 1.3 (`min_version: 772`) with `verify_peer: true` and `handshake_timeout_ms: 10000`.
- `tls_connect(host: str, port: i64, cfg: TlsConfig) -> TlsSession`: opens a linear TLS session handle (`pre 1 <= port <= 65535`).
- `tls_send(session: i64, data: str) -> i64`: writes data on an open session (`pre session != 0`).
- `tls_recv(session: i64, max_bytes: i64) -> str`: reads up to `max_bytes` from an open session (`pre session != 0`, `pre max_bytes > 0`).
- `tls_verify_status(session: i64) -> i64`: returns `0` when peer certificate verification succeeded (`pre session != 0`).
- `tls_bind_psk_key(session: i64, _key: secret[bytes[32]]) -> i64`: records the compile-time PSK length (`32`) via `isurus_tls_set_psk_len` while keeping raw `secret[bytes[32]]` key material opaque at the wrapper boundary so secret bytes never cross C FFI or get logged.
- `tls_close(session: TlsSession) -> i64`: consumes the linear handle and closes the session.

## Capabilities

- Primary: `FFI("tls")`
- Secondary: `Net.Https` (mapped from the spec's `Net.Outbound` to Isurus's current `VALID_CAPS` registry)

## Policy Example

```toml
[policy]
allow = ["FFI(\"tls\")", "Net.Https"]
allow_ffi = ["tls"]
```

## Verification

```sh
isurus test --manifest packages/ffi_tls/isurus.toml packages/ffi_tls/test_ffi_tls.isr
cargo test --test http2_tls_pool
```
