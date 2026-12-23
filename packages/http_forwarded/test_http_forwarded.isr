mod test_http_forwarded

import lib

pub fn test_validate_ipv4_valid_and_invalid() -> bool {
    let ok1 = validate_ipv4("192.0.2.1")
    let ok2 = validate_ipv4("0.0.0.0")
    let ok3 = validate_ipv4("255.255.255.255")

    let bad_empty = validate_ipv4("")
    let bad_octets = validate_ipv4("192.0.2")
    let bad_extra = validate_ipv4("192.0.2.1.5")
    let bad_overflow = validate_ipv4("256.0.0.1")
    let bad_leading_zero = validate_ipv4("01.2.3.4")
    let bad_double_zero = validate_ipv4("192.00.2.1")
    let bad_char = validate_ipv4("192.0.2.a")
    let bad_space = validate_ipv4(" 192.0.2.1")

    return ok1.ok && ok1.version == 4 && str_eq(ok1.ip, "192.0.2.1")
        && ok2.ok && ok3.ok
        && !bad_empty.ok
        && !bad_octets.ok
        && !bad_extra.ok
        && !bad_overflow.ok && str_eq(bad_overflow.error, "ipv4_octet_overflow")
        && !bad_leading_zero.ok && str_eq(bad_leading_zero.error, "leading_zero_octet")
        && !bad_double_zero.ok
        && !bad_char.ok
        && !bad_space.ok
}

pub fn test_validate_ipv6_bare_and_bracketed() -> bool {
    let ok1 = validate_ipv6_bare("2001:db8:cafe::17")
    let ok2 = validate_ipv6_bare("::1")
    let ok3 = validate_ipv6_bare("::ffff:192.0.2.1")
    let ok4 = validate_ipv6_bare("2001:0db8:0000:0000:0000:0000:0000:0001")
    let br1 = validate_bracketed_ipv6("[2001:db8::1]")
    let br2 = validate_bracketed_ipv6("[::1]")

    let bad_multi_dbl = validate_ipv6_bare("2001::db8::1")
    let bad_triple = validate_ipv6_bare("2001:::1")
    let bad_too_long_grp = validate_ipv6_bare("2001:db800::1")
    let bad_too_many = validate_ipv6_bare("1:2:3:4:5:6:7:8:9")
    let bad_no_colon = validate_ipv6_bare("192.0.2.1")
    let bad_zone = validate_ipv6_bare("fe80::1%eth0")
    let bad_unbracketed = validate_bracketed_ipv6("2001:db8::1")

    return ok1.ok && ok1.version == 6
        && ok2.ok && ok3.ok && ok4.ok
        && br1.ok && br1.version == 6 && str_eq(br1.ip, "2001:db8::1")
        && br2.ok
        && !bad_multi_dbl.ok && str_eq(bad_multi_dbl.error, "multiple_ipv6_compressions")
        && !bad_triple.ok
        && !bad_too_long_grp.ok
        && !bad_too_many.ok
        && !bad_no_colon.ok
        && !bad_zone.ok
        && !bad_unbracketed.ok
}

pub fn test_validate_node_ip_with_ports() -> bool {
    let v4 = validate_node_ip("192.0.2.43")
    let v4p = validate_node_ip("192.0.2.43:4711")
    let v6 = validate_node_ip("[2001:db8:cafe::17]")
    let v6p = validate_node_ip("[2001:db8:cafe::17]:4711")

    let bad_unbr = validate_node_ip("2001:db8::1")
    let bad_port0 = validate_node_ip("192.0.2.1:0")
    let bad_port_hi = validate_node_ip("192.0.2.1:70000")
    let bad_port_str = validate_node_ip("192.0.2.1:abc")
    let bad_unclosed = validate_node_ip("[2001:db8::1")

    return v4.ok && v4.version == 4
        && v4p.ok && v4p.version == 4 && str_eq(v4p.ip, "192.0.2.43")
        && v6.ok && v6.version == 6 && str_eq(v6.ip, "2001:db8:cafe::17")
        && v6p.ok && v6p.version == 6 && str_eq(v6p.ip, "2001:db8:cafe::17")
        && !bad_unbr.ok && str_eq(bad_unbr.error, "unbracketed_ipv6_node")
        && !bad_port0.ok && str_eq(bad_port0.error, "invalid_port")
        && !bad_port_hi.ok && str_eq(bad_port_hi.error, "invalid_port")
        && !bad_port_str.ok && str_eq(bad_port_str.error, "invalid_port")
        && !bad_unclosed.ok && str_eq(bad_unclosed.error, "unclosed_ipv6_bracket")
}

pub fn test_xff_right_to_left_hop_peeling_and_spoof_guard() -> bool {
    let single = extract_xff_client("198.51.100.17", 1)
    let two_hops = extract_xff_client("198.51.100.17, 10.0.0.1", 2)
    // Attacker spoofs leftmost IP; 2 trusted proxies appended attacker and proxy1.
    let spoofed = extract_xff_client("203.0.113.99, 198.51.100.17, 10.0.0.1", 2)
    let ipv6 = extract_xff_client("2001:db8::9, [2001:db8::1], 10.0.0.2", 2)

    return single.ok && single.hop_count == 1 && str_eq(single.client_ip, "198.51.100.17")
        && two_hops.ok && two_hops.hop_count == 2 && str_eq(two_hops.client_ip, "198.51.100.17")
        && spoofed.ok && spoofed.hop_count == 3 && str_eq(spoofed.client_ip, "198.51.100.17")
        && ipv6.ok && ipv6.ip_version == 6 && str_eq(ipv6.client_ip, "2001:db8::1")
}

pub fn test_xff_fail_closed_cases() -> bool {
    let zero_trust = extract_xff_client("198.51.100.17", 0)
    let neg_trust = extract_xff_client("198.51.100.17", -1)
    let insuff = extract_xff_client("198.51.100.17", 2)
    let empty = extract_xff_client("", 1)
    let empty_hop = extract_xff_client("198.51.100.17, , 10.0.0.1", 1)
    let bad_hop = extract_xff_client("spoofed, 10.0.0.1", 1)
    let crlf = extract_xff_client("198.51.100.17\r\nX-Evil: 1", 1)
    let ctl = extract_xff_client("198.51.100.17\n", 1)

    return !zero_trust.ok && str_eq(zero_trust.error, "invalid_trusted_hops")
        && !neg_trust.ok && str_eq(neg_trust.error, "invalid_trusted_hops")
        && !insuff.ok && str_eq(insuff.error, "insufficient_hops")
        && !empty.ok && str_eq(empty.error, "empty_header")
        && !empty_hop.ok && str_eq(empty_hop.error, "empty_hop")
        && !bad_hop.ok
        && !crlf.ok && str_eq(crlf.error, "control_char_rejected")
        && !ctl.ok && str_eq(ctl.error, "control_char_rejected")
}

pub fn test_forwarded_parse_basic_and_quoted_ipv6() -> bool {
    let r = parse_forwarded("for=192.0.2.43;proto=https;host=example.com, FOR=\"[2001:db8:cafe::17]:4711\";Proto=HTTP;Host=\"api.example.com:8443\"")
    if !r.ok || r.count != 2 {
        return false
    }
    let e0 = parse_forwarded_element(r.elements[0])
    let e1 = parse_forwarded_element(r.elements[1])
    return e0.ok
        && str_eq(e0.for_ip, "192.0.2.43")
        && e0.for_version == 4
        && str_eq(e0.proto, "https")
        && str_eq(e0.host, "example.com")
        && e1.ok
        && str_eq(e1.for_ip, "2001:db8:cafe::17")
        && e1.for_version == 6
        && str_eq(e1.proto, "http")
        && str_eq(e1.host, "api.example.com:8443")
}

pub fn test_forwarded_extract_client_hop_peeling() -> bool {
    let hdr = "for=203.0.113.99;proto=http, for=198.51.100.17;proto=https;host=app.example.com, for=10.0.0.1;proto=http"
    let c = extract_forwarded_client(hdr, 2)
    let bad_insuff = extract_forwarded_client(hdr, 4)
    let bad_zero = extract_forwarded_client(hdr, 0)
    let missing_for = extract_forwarded_client("proto=https;host=example.com", 1)

    return c.ok
        && c.element_count == 3
        && str_eq(c.client_ip, "198.51.100.17")
        && c.ip_version == 4
        && str_eq(c.proto, "https")
        && str_eq(c.host, "app.example.com")
        && !bad_insuff.ok && str_eq(bad_insuff.error, "insufficient_hops")
        && !bad_zero.ok && str_eq(bad_zero.error, "invalid_trusted_hops")
        && !missing_for.ok && str_eq(missing_for.error, "missing_for_param")
}

pub fn test_forwarded_rejects_bad_proto_crlf_duplicates_and_host() -> bool {
    let bad_proto_ftp = parse_forwarded("for=192.0.2.1;proto=ftp")
    let bad_proto_js = parse_forwarded("for=192.0.2.1;proto=javascript")
    let bad_proto_empty = parse_forwarded("for=192.0.2.1;proto=\"\"")
    let crlf = parse_forwarded("for=192.0.2.1;proto=https\r\nX-Injected: 1")
    let lf = parse_forwarded("for=192.0.2.1\n;proto=https")
    let dup_for = parse_forwarded("for=192.0.2.1;for=10.0.0.1")
    let unclosed = parse_forwarded("for=\"[2001:db8::1]")
    let bad_host = parse_forwarded("for=192.0.2.1;host=evil.com/path")
    let bad_host_at = parse_forwarded("for=192.0.2.1;host=user@evil.com")
    let bad_for_unbr = parse_forwarded("for=2001:db8::1;proto=https")
    let empty_elem = parse_forwarded("for=192.0.2.1, ")

    return !bad_proto_ftp.ok && str_eq(bad_proto_ftp.error, "invalid_proto")
        && !bad_proto_js.ok && str_eq(bad_proto_js.error, "invalid_proto")
        && !bad_proto_empty.ok
        && !crlf.ok && str_eq(crlf.error, "control_char_rejected")
        && !lf.ok && str_eq(lf.error, "control_char_rejected")
        && !dup_for.ok && str_eq(dup_for.error, "duplicate_param:for")
        && !unclosed.ok && str_eq(unclosed.error, "unclosed_quote")
        && !bad_host.ok && str_eq(bad_host.error, "invalid_host")
        && !bad_host_at.ok && str_eq(bad_host_at.error, "invalid_host")
        && !bad_for_unbr.ok
        && !empty_elem.ok && str_eq(empty_elem.error, "empty_element")
}

pub fn test_proto_allowlist_and_control_guards() -> bool {
    return is_allowed_proto("http")
        && is_allowed_proto("HTTP")
        && is_allowed_proto("https")
        && is_allowed_proto("HtTpS")
        && !is_allowed_proto("ws")
        && !is_allowed_proto("wss")
        && !is_allowed_proto("ftp")
        && !is_allowed_proto("")
        && has_crlf("a\rb")
        && has_crlf("a\nb")
        && !has_crlf("a\tb")
        && has_control_chars("a\rb")
        && has_control_chars("a\nb")
        && !has_control_chars("for=192.0.2.1;\tproto=https")
}
