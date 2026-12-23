mod ffi_tls

// Curated TLS FFI wrapper gated by FFI("tls").
// Hardening:
//   - Certificate verification is enabled by default in tls_default_config().
//   - Session handles are linear structs and must be explicitly closed.
//   - Pre-shared key material is typed secret[bytes[32]] so it cannot leak.

pub linear struct TlsSession {
    handle: i64,
}

pub struct TlsConfig {
    verify_peer: bool,
    min_version: i64,
    handshake_timeout_ms: i64,
}

extern fn isurus_tls_connect(host: str, port: i64, verify_peer: bool, min_version: i64) -> i64 uses [FFI("tls")]
extern fn isurus_tls_close(session: i64) -> i64 uses [FFI("tls")]
extern fn isurus_tls_send(session: i64, data: str) -> i64 uses [FFI("tls")]
extern fn isurus_tls_recv(session: i64, max_bytes: i64) -> str uses [FFI("tls")]
extern fn isurus_tls_verify_status(session: i64) -> i64 uses [FFI("tls")]
extern fn isurus_tls_set_psk_len(session: i64, key_len: i64) -> i64 uses [FFI("tls")]

pub fn tls_default_config() -> TlsConfig {
    // TLS 1.3 (0x0304 = 772), certificate verification enabled by default.
    return TlsConfig {
        verify_peer: true,
        min_version: 772,
        handshake_timeout_ms: 10000,
    }
}

pub fn tls_connect(host: str, port: i64, cfg: TlsConfig) -> TlsSession
    uses [FFI("tls"), Net.Https]
    pre port >= 1
    pre port <= 65535
{
    let h: i64 = isurus_tls_connect(host, port, cfg.verify_peer, cfg.min_version)
    return TlsSession { handle: h }
}

pub fn tls_send(session: i64, data: str) -> i64
    uses [FFI("tls"), Net.Https]
    pre session != 0
{
    return isurus_tls_send(session, data)
}

pub fn tls_recv(session: i64, max_bytes: i64) -> str
    uses [FFI("tls"), Net.Https]
    pre session != 0
    pre max_bytes > 0
{
    return isurus_tls_recv(session, max_bytes)
}

pub fn tls_verify_status(session: i64) -> i64
    uses [FFI("tls")]
    pre session != 0
{
    return isurus_tls_verify_status(session)
}

pub fn tls_bind_psk_key(session: i64, _key: secret[bytes[32]]) -> i64
    uses [FFI("tls")]
    pre session != 0
{
    // Key bytes stay typed as secret[bytes[32]] at the wrapper boundary and
    // are never logged or declassified.
    return isurus_tls_set_psk_len(session, 32)
}

pub fn tls_close(session: TlsSession) -> i64
    uses [FFI("tls")]
{
    return isurus_tls_close(session.handle)
}
