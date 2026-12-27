mod test_isurus_h2_tls
import lib

pub fn test_alpn_and_h2_window() -> bool {
    let offers: vec[str] = ["h2", "http/1.1"]
    let chosen = negotiate_alpn(offers, true)
    if !str_eq(alpn_name(chosen), "h2") { return false }
    let win = h2_default_window()
    return win.conn_window > 0 && win.stream_window > 0
}
