mod test_url_ssrf_guard

import lib

pub fn test_allows_safe_http_and_https_urls() -> bool uses [] {
    let r1 = validate_outbound_url("https://api.example.com/v1/items?limit=10")
    let r2 = validate_outbound_url("http://example.org/health")
    let r3 = validate_outbound_url("HTTPS://API.EXAMPLE.COM:443/data#top")
    let r4 = validate_outbound_url("http://93.184.216.34:80/index.html")
    let r5 = validate_outbound_url("https://172.32.0.1/ok")
    let r6 = validate_outbound_url("https://192.169.0.1/ok")

    return r1.ok && str_eq(r1.scheme, "https") && str_eq(r1.host, "api.example.com") && r1.port == 443 && str_eq(r1.error, "")
        && r2.ok && str_eq(r2.scheme, "http") && str_eq(r2.host, "example.org") && r2.port == 80
        && r3.ok && str_eq(r3.scheme, "https") && str_eq(r3.host, "api.example.com") && r3.port == 443
        && r4.ok && str_eq(r4.host, "93.184.216.34") && r4.port == 80
        && r5.ok
        && r6.ok
        && is_safe_outbound_url("https://example.com")
}

pub fn test_scheme_allowlist_and_https_only_policy() -> bool uses [] {
    let s_file = validate_outbound_url("file:///etc/passwd")
    let s_gopher = validate_outbound_url("gopher://127.0.0.1:6379/_INFO")
    let s_ftp = validate_outbound_url("ftp://example.com/file")
    let s_js = validate_outbound_url("javascript:alert(1)")
    let s_data = validate_outbound_url("data:text/html,<script>alert(1)</script>")
    let s_none = validate_outbound_url("example.com/path")
    let s_http_strict = validate_outbound_url_with_policy("http://example.com", ssrf_policy_https_only())
    let s_https_strict = validate_outbound_url_with_policy("https://example.com", ssrf_policy_https_only())

    return !s_file.ok && str_eq(s_file.error, "disallowed_scheme")
        && !s_gopher.ok && str_eq(s_gopher.error, "disallowed_scheme")
        && !s_ftp.ok && str_eq(s_ftp.error, "disallowed_scheme")
        && !s_js.ok && str_eq(s_js.error, "disallowed_scheme")
        && !s_data.ok && str_eq(s_data.error, "disallowed_scheme")
        && !s_none.ok && str_eq(s_none.error, "missing_scheme")
        && !s_http_strict.ok && str_eq(s_http_strict.error, "disallowed_scheme")
        && s_https_strict.ok
}

pub fn test_rejects_userinfo_and_backslash_authority() -> bool uses [] {
    let u1 = validate_outbound_url("https://user:pass@example.com/path")
    let u2 = validate_outbound_url("https://example.com@127.0.0.1/")
    let u3 = validate_outbound_url("https://example.com%40127.0.0.1/")
    let u4 = validate_outbound_url("https://example.com\\@127.0.0.1/")

    return !u1.ok && str_eq(u1.error, "userinfo_not_allowed")
        && !u2.ok && str_eq(u2.error, "userinfo_not_allowed")
        && !u3.ok && str_eq(u3.error, "userinfo_not_allowed")
        && !u4.ok && str_eq(u4.error, "invalid_authority")
}

pub fn test_rejects_blocked_hostnames() -> bool uses [] {
    let h1 = validate_outbound_url("http://localhost/")
    let h2 = validate_outbound_url("https://LOCALHOST./api")
    let h3 = validate_outbound_url("http://sub.localhost/test")
    let h4 = validate_outbound_url("http://printer.local/")
    let h5 = validate_outbound_url("http://service.internal/secret")
    let h6 = validate_outbound_url("http://metadata.google.internal/computeMetadata/v1/")
    let h7 = validate_outbound_url("http://metadata.google.internal./")
    let h8 = validate_outbound_url("http://metadata.goog/")

    return !h1.ok && str_eq(h1.error, "blocked_host")
        && !h2.ok && str_eq(h2.error, "blocked_host")
        && !h3.ok && str_eq(h3.error, "blocked_host")
        && !h4.ok && str_eq(h4.error, "blocked_host")
        && !h5.ok && str_eq(h5.error, "blocked_host")
        && !h6.ok && str_eq(h6.error, "blocked_host")
        && !h7.ok && str_eq(h7.error, "blocked_host")
        && !h8.ok && str_eq(h8.error, "blocked_host")
}

pub fn test_rejects_private_loopback_link_local_ipv4() -> bool uses [] {
    let ip1 = validate_outbound_url("http://127.0.0.1/")
    let ip2 = validate_outbound_url("http://127.255.255.254/")
    let ip3 = validate_outbound_url("http://10.0.0.1/")
    let ip4 = validate_outbound_url("http://10.255.0.5/")
    let ip5 = validate_outbound_url("http://192.168.1.1/")
    let ip6 = validate_outbound_url("http://172.16.0.1/")
    let ip7 = validate_outbound_url("http://172.31.255.255/")
    let ip8 = validate_outbound_url("http://169.254.169.254/latest/meta-data/")
    let ip9 = validate_outbound_url("http://0.0.0.0/")
    let ip10 = validate_outbound_url("http://0.1.2.3/")

    return !ip1.ok && str_eq(ip1.error, "blocked_ip")
        && !ip2.ok && str_eq(ip2.error, "blocked_ip")
        && !ip3.ok && str_eq(ip3.error, "blocked_ip")
        && !ip4.ok && str_eq(ip4.error, "blocked_ip")
        && !ip5.ok && str_eq(ip5.error, "blocked_ip")
        && !ip6.ok && str_eq(ip6.error, "blocked_ip")
        && !ip7.ok && str_eq(ip7.error, "blocked_ip")
        && !ip8.ok && str_eq(ip8.error, "blocked_ip")
        && !ip9.ok && str_eq(ip9.error, "blocked_ip")
        && !ip10.ok && str_eq(ip10.error, "blocked_ip")
}

pub fn test_rejects_obfuscated_ipv4_literals() -> bool uses [] {
    let o1 = validate_outbound_url("http://2130706433/")
    let o2 = validate_outbound_url("http://0x7f000001/")
    let o3 = validate_outbound_url("http://0X7F000001/")
    let o4 = validate_outbound_url("http://017700000001/")
    let o5 = validate_outbound_url("http://0177.0.0.1/")
    let o6 = validate_outbound_url("http://0x7f.0x0.0x0.0x1/")
    let o7 = validate_outbound_url("http://127.1/")
    let o8 = validate_outbound_url("http://127.0.1/")
    let o9 = validate_outbound_url("http://0/")
    let o10 = validate_outbound_url("http://127.0.0.999/")

    return !o1.ok && str_eq(o1.error, "obfuscated_ip")
        && !o2.ok && str_eq(o2.error, "obfuscated_ip")
        && !o3.ok && str_eq(o3.error, "obfuscated_ip")
        && !o4.ok && str_eq(o4.error, "obfuscated_ip")
        && !o5.ok && str_eq(o5.error, "obfuscated_ip")
        && !o6.ok && str_eq(o6.error, "obfuscated_ip")
        && !o7.ok && str_eq(o7.error, "obfuscated_ip")
        && !o8.ok && str_eq(o8.error, "obfuscated_ip")
        && !o9.ok && str_eq(o9.error, "obfuscated_ip")
        && !o10.ok && str_eq(o10.error, "obfuscated_ip")
        && !is_obfuscated_ipv4("api.example.com")
        && !is_obfuscated_ipv4("123.example.com")
        && !is_obfuscated_ipv4("93.184.216.34")
}

pub fn test_rejects_blocked_ipv6_literals() -> bool uses [] {
    let v1 = validate_outbound_url("http://[::1]/")
    let v2 = validate_outbound_url("http://[::]/")
    let v3 = validate_outbound_url("http://[fe80::1]/")
    let v4 = validate_outbound_url("http://[fc00::1]/")
    let v5 = validate_outbound_url("http://[fd12:3456::1]/")
    let v6 = validate_outbound_url("http://[::ffff:127.0.0.1]/")
    let v7 = validate_outbound_url("https://[2606:2800:220:1:248:1893:25c8:1946]/")

    return !v1.ok && str_eq(v1.error, "blocked_ip")
        && !v2.ok && str_eq(v2.error, "blocked_ip")
        && !v3.ok && str_eq(v3.error, "blocked_ip")
        && !v4.ok && str_eq(v4.error, "blocked_ip")
        && !v5.ok && str_eq(v5.error, "blocked_ip")
        && !v6.ok && str_eq(v6.error, "blocked_ip")
        && v7.ok && v7.port == 443
}

pub fn test_port_allowlist_and_invalid_ports() -> bool uses [] {
    let p1 = validate_outbound_url("https://example.com:8443/")
    let p2 = validate_outbound_url("http://example.com:22/")
    let p3 = validate_outbound_url("http://example.com:65536/")
    let p4 = validate_outbound_url("http://example.com:0/")
    let p5 = validate_outbound_url("http://example.com:abc/")
    let p6 = validate_outbound_url("http://example.com:/")

    let mut custom_ports: vec[i64] = []
    custom_ports.push(443)
    custom_ports.push(8443)
    let policy = ssrf_policy_new(2048, false, true, custom_ports)
    let p7 = validate_outbound_url_with_policy("https://example.com:8443/ok", policy)

    return !p1.ok && str_eq(p1.error, "disallowed_port")
        && !p2.ok && str_eq(p2.error, "disallowed_port")
        && !p3.ok && str_eq(p3.error, "invalid_port")
        && !p4.ok && str_eq(p4.error, "invalid_port")
        && !p5.ok && str_eq(p5.error, "invalid_port")
        && !p6.ok && str_eq(p6.error, "invalid_port")
        && p7.ok && p7.port == 8443
}

pub fn test_length_cap_and_crlf_control_rejection() -> bool uses [] {
    let mut ports: vec[i64] = []
    ports.push(443)
    let short_policy = ssrf_policy_new(20, false, true, ports)

    let empty = validate_outbound_url("")
    let too_long = validate_outbound_url_with_policy("https://api.example.com/v1/long", short_policy)
    let crlf1 = validate_outbound_url("https://example.com/a\r\nX-Injected: 1")
    let crlf2 = validate_outbound_url("https://example.com/a\nX-Injected: 1")
    let crlf3 = validate_outbound_url("https://example.com/a%0D%0AX-Injected:1")
    let ctl1 = validate_outbound_url("https://example.com/a\tb")
    let ctl2 = validate_outbound_url("https://example.com/a%00b")

    return !empty.ok && str_eq(empty.error, "empty_url")
        && !too_long.ok && str_eq(too_long.error, "url_too_long")
        && !crlf1.ok && str_eq(crlf1.error, "crlf_injection")
        && !crlf2.ok && str_eq(crlf2.error, "crlf_injection")
        && !crlf3.ok && str_eq(crlf3.error, "crlf_injection")
        && !ctl1.ok && str_eq(ctl1.error, "control_char")
        && !ctl2.ok && str_eq(ctl2.error, "control_char")
}
