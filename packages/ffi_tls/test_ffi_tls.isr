mod test_ffi_tls
import lib

pub fn test_default_config() -> bool {
    let cfg: TlsConfig = tls_default_config()
    if !cfg.verify_peer {
        return false
    }
    if cfg.min_version != 772 {
        return false
    }
    if cfg.handshake_timeout_ms != 10000 {
        return false
    }
    return true
}

pub fn test_fail_closed_connect_and_close() -> bool uses [FFI("tls"), Net.Https] {
    let cfg: TlsConfig = tls_default_config()
    let sess: TlsSession = tls_connect("example.com", 443, cfg)
    // Without ISURUS_TLS_ENABLE_OPENSSL (or when peer verification fails),
    // the runtime shim fails closed and returns handle 0.
    let rc: i64 = tls_close(sess)
    return rc == -1
}
